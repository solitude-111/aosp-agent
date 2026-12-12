"""Reuse the Git checks of an unchanged, leased product checkout.

Read the physical tree through a directory opened before mounting the private
view. A record is single-use: a crash or an unverified restore cannot leave a
new case relying on the interrupted attempt.
"""
import hashlib
import json
import os
from pathlib import Path
import stat
from struct import Struct
import time

from .execution_budget import ACTIVE_EXECUTION
from .lifecycle import ACTIVE_SOURCE_LEASE, RecoveryBlocked
from .server_config import effective_source_guard_timeout


_DIRECTORY = os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
_ENTRY = Struct('>IQQIqqq')


def checkout_stamp(fd, deadline, projects=None):
    """Hash metadata, including nested files, Git objects and untracked paths.

    Never follow symlinks or read file contents. Exclude atime, which changes
    even on reads. A root directory timestamp alone misses in-place edits.
    """
    result = hashlib.sha256()
    root = os.fstat(fd)
    result.update(f'{root.st_dev}:{root.st_ino}:{root.st_mode}'.encode())
    count = 0

    def visit(directory, relative):
        nonlocal count
        with os.scandir(directory) as entries:
            children = sorted(entries, key=lambda e: e.name)
        for entry in children:
            if count % 4096 == 0 and time.monotonic() >= deadline:
                raise TimeoutError('checkout metadata scan timed out')
            count += 1
            if projects is not None and entry.name == '.git':
                projects.add(relative)
            info = entry.stat(follow_symlinks=False)
            name = os.fsencode(entry.name)
            result.update(_ENTRY.pack(len(name), info.st_dev, info.st_ino, info.st_mode,
                                      info.st_size, info.st_mtime_ns, info.st_ctime_ns))
            result.update(name)
            if stat.S_ISDIR(info.st_mode):
                child = os.open(entry.name, _DIRECTORY, dir_fd=directory)
                try:
                    visit(child, relative + '/' + entry.name if relative else entry.name)
                finally:
                    os.close(child)
        result.update(bytes(4))  # Zero-length name terminates this directory.

    visit(fd, '')
    return result.hexdigest()


class CheckoutBaseline:
    """A source lease serializes consumption and publication across batches."""

    def __init__(self, prepared):
        self.prepared = prepared
        self.root = Path(prepared.manager.config['source_root'])
        self.fd = self.path = None
        self.expected = None
        self.projects = set()
        self.additions = set()
        self.inventory = None
        self.manifest_matches = None
        self.timeout = effective_source_guard_timeout(prepared.manager.config)
        self.hit = False
        self.validated = False
        self.disabled = False
        self.report = prepared.record['source_baseline'] = {'mode': 'full', 'published': False}

    def open(self):
        from .preparation import digest
        config = self.prepared.manager.config
        build = config['build']
        self.lease = ACTIVE_SOURCE_LEASE.get()
        if not self.lease:
            self.disable('no_source_lease')
            return
        self.lease.require(root=self.root)
        path = Path(build['baseline_cache']) / 'source-checkouts' / (digest(str(self.root)) + '.json')
        try:
            if path.parent.is_symlink():
                self.disable('cache_unavailable')
                return
            self.path = path
            if self.prepared.task is not None and os.path.lexists(
                    Path(self.prepared.record['layer_root']) / 'source/upper'):
                self.disable('existing_private_layer')
                return
            self.fd = os.open(self.root, _DIRECTORY)
            out = Path(build['output_root']).stat()
            self.output = (out.st_dev, out.st_ino)
        except OSError:
            self.disable('checkout_unavailable')

    def close(self):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None

    def disable(self, reason):
        self.disabled = True
        self.report.setdefault('disabled_reason', reason)
        self.close()
        if self.path is not None:
            try:
                self.path.unlink(missing_ok=True)
            except OSError:
                pass

    def _consume(self):
        try:
            fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            return None
        with os.fdopen(fd, 'rb') as stream:
            info = os.fstat(fd)
            self.path.unlink()
            if (stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                    and not info.st_mode & 0o077 and info.st_size <= 4096):
                try:
                    return json.loads(stream.read(4097))
                except (ValueError, RecursionError):
                    pass
        return None

    def check(self):
        """Only the first send to the product builder needs a physical scan."""
        from .preparation import digest
        if self.disabled or self.expected is not None:
            return
        case = self.prepared
        manager = case.manager
        config = manager.config
        build = config['build']
        self.lease.require(root=self.root)
        frozen = case.record['frozen']
        manifest = frozen['provenance']
        key = digest({'root': str(self.root), 'projects': frozen['projects'],
                      'manifest': manifest['manifest_commit'], 'revision': case.record['target_revision'],
                      'origin': config['manifest_origin'], 'name': config['manifest_name'],
                      'allowed': config['allowed_upstreams'], 'files': frozen.get('manifest_files', []),
                      'output': self.output, 'product': {k: build[k] for k in
                          ('product', 'variant', 'arch', 'output_root', 'build_system', 'toolchain')}})
        manager._resources()
        limit = min(self.timeout, manager.policy['max_seconds'] - manager.seconds_used)
        if manager.batch_budget is not None:
            limit = min(limit, manager.batch_budget.remaining_seconds())
        execution = ACTIVE_EXECUTION.get()
        if execution is not None:
            limit = min(limit, execution.remaining_seconds())
        started = time.monotonic()
        try:
            previous = self._consume()
            if case.task is None:
                self.disable('resumed_view')
                return
            stamp = checkout_stamp(self.fd, started + limit, self.projects)
            self.projects.intersection_update(case.catalog.projects)
            self.report['private_projects'] = sorted(set(case.catalog.projects) - self.projects)
        except (OSError, RecursionError):
            self.disable('metadata_or_cache_unavailable')
            return
        finally:
            self.close()
            elapsed = time.monotonic() - started
            self.report['scan_seconds'] = round(elapsed, 3)
            manager.seconds_used += elapsed
            manager._save_accounting()
        manager._resources()
        self.expected = {'version': 1, 'identity': key, 'stamp': stamp}
        self.hit = previous == self.expected
        self.report.update(mode='reuse' if self.hit else 'full', identity=key, stamp=stamp)

    def same_manifest_additions(self):
        """A first checkout is an incremental input, never a version switch.

        Only freshly absent paths may differ. Require independent proof of
        the physical inventory and manifest before attaching a warm lower.
        """
        case = self.prepared
        if (self.disabled or not self.expected or not self.projects
                or self.inventory != self.projects or not self.additions
                or set(case.catalog.projects) - self.projects != self.additions
                or not self.additions <= case.materialized):
            return False
        if self.manifest_matches is None:
            from .project_catalog import catalog_from_checkout
            repo = self.root / '.repo/manifests'
            self.manifest_matches = False
            if not (repo / '.git').exists() or not (repo / '.git').resolve().is_relative_to(self.root):
                return False
            try:
                physical = catalog_from_checkout(self.root)
            except (OSError, ValueError):
                return False
            if not physical or set(physical.projects) != set(case.catalog.projects):
                return False
            selected = 'manifests/' + case.catalog.provenance['manifest_name']
            metadata = physical.provenance['metadata_sha256']
            if selected not in metadata or any(name.startswith('local_manifests/') for name in metadata):
                return False
            if any(physical.projects[k].name != project.name for k, project in case.catalog.projects.items()):
                return False
            head = case.manager._git(repo, 'rev-parse', '--verify', 'HEAD')
            if head.returncode or head.stdout.strip() != case.catalog.provenance['manifest_commit']:
                return False
            status = case.manager._git(repo, '-c', 'core.fsmonitor=false', 'status', '--porcelain=v1')
            self.manifest_matches = not status.returncode and not status.stdout
        return self.manifest_matches

    def finish(self):
        """Called only after all private mounts have been released."""
        from .preparation import write_receipt
        if self.disabled or self.expected is None or not self.validated:
            return
        self.lease.require(root=self.root)
        started = time.monotonic()
        try:
            fd = os.open(self.root, _DIRECTORY)
            try:
                stamp = checkout_stamp(fd, started + self.timeout)
            finally:
                os.close(fd)
            out = Path(self.prepared.manager.config['build']['output_root']).stat()
        except (OSError, RecursionError) as exc:
            raise RecoveryBlocked('cannot recheck physical checkout after release') from exc
        self.report['restore_scan_seconds'] = round(time.monotonic() - started, 3)
        if stamp != self.expected['stamp'] or self.output != (out.st_dev, out.st_ino):
            raise RecoveryBlocked('physical checkout or output root changed during validation')
        try:
            write_receipt(self.path, self.expected)
        except OSError:
            self.disable('cache_write_failed')
        else:
            self.report['published'] = True
