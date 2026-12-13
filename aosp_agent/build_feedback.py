"""Bounded, current-product diagnostics for the next candidate write."""
import os
from pathlib import Path
import re
import stat

from .build_environment import classify_build_failure


def _output(command, run_dir, stream, invocation):
    # The controller keeps only the final 10k inline. Load its retained output
    # by invocation, never a path supplied by a builder or an earlier attempt.
    tail = command.get(stream, '')
    if not invocation:
        return tail
    name = f'joint-validation-{invocation[1]}-{invocation[2]}.{stream}'
    if command.get(stream + '_log') != name:
        return tail
    try:
        fd = os.open(Path(run_dir) / name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, 'rb') as log:
            info = os.fstat(fd)
            if stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size <= 2 * 1024 * 1024:
                data = log.read(2 * 1024 * 1024).decode(errors='replace')
                if data.endswith(tail):
                    return data
    except OSError:
        pass
    return tail


_LOCATION = re.compile(r'(?:(e|error):\s+)?(?:file://)?([\w./$+-]+):\s*\(?(\d{1,8})'
                       r'(?:[:,]\s*(\d{1,8}))?\)?:?\s*(.*)')
_ERROR = re.compile(r'(?:(?:ld\.lld|clang\+*|ninja|javac):\s+)?(?:fatal )?error(?:\[\w+\])?:\s*', re.I)
_SENSITIVE = re.compile(r'\b(?:\w*(?:token|password|secret|api[_-]?key)|authorization)\s*[:=]|\bbearer\s|'
                        r'\bsk-[\w-]{12,}|(?:https?|ssh)://', re.I)


def _diagnostics(output):
    fallback = None
    lines = output.splitlines()
    for index, raw in enumerate(lines):
        line = re.sub(r'\x1b\[[\d;]*m', '', raw[:2048]).strip()
        if _SENSITIVE.search(line):
            continue
        location = _LOCATION.fullmatch(line)
        text = location[5] if location else line
        if not (_ERROR.match(text) or (location and location[1])):
            continue
        # Do not forward the compiler command, absolute paths or source excerpts.
        message = re.sub(r'(?<![\w.])/[^\s\'"]+', '<path>', text)[:500]
        if location:
            # javac puts the missing identifier after the source and caret.
            if 'cannot find symbol' in message:
                for detail in lines[index + 1:index + 6]:
                    symbol = re.match(r'\s*symbol:\s+(\w+\s+[\w.$]+)(?:\(|\s*$)', detail)
                    if symbol:
                        message += ' (' + symbol[1][:120] + ')'
                        break
            path = Path(location[2])
            yield {'file': path.as_posix(), 'line': int(location[3]),
                   **({'column': int(location[4])} if location[4] else {}), 'error': message}
        else:
            fallback = fallback or message
    yield {'error': fallback or 'No compiler diagnostic in the retained output.'}


def _diagnostic(output, targets=None):
    """Prefer diagnostics on edited files, then uniquely identified writable paths.

    Only the controller's allowlist supplies canonical paths. Ambiguous names
    and unknown absolute paths cannot select a repository.
    """
    aliases, full = {}, {}
    for key, (allowed, changed) in (targets or {}).items():
        for path in allowed:
            name = key + '/' + path
            entry = (key, name, path in changed)
            full[name] = entry
            for alias in (path, Path(path).name):
                if aliases.setdefault(alias, entry) != entry:
                    aliases[alias] = None

    groups, fallback = {}, None
    for row in _diagnostics(output):
        if 'file' not in row:
            fallback = fallback or row
            break
        path = Path(row['file'])
        owner = None
        if '..' not in path.parts:
            if path.is_absolute():
                # Keep only a recognized suffix, never a private host prefix.
                owner = next((full[suffix] for i in range(1, len(path.parts))
                              if (suffix := '/'.join(path.parts[i:])) in full), None)
            else:
                owner = full.get(row['file']) or aliases.get(row['file'])
        if path.is_absolute() or '..' in path.parts:
            row['file'] = path.name
        if targets is None:
            return row
        fallback = fallback or row
        if owner:
            key, name, changed = owner
            row['file'] = name
            group = groups.setdefault((changed, key), [])
            if len(group) < 3 and row not in group:
                group.append(row)
    if not targets:
        return fallback
    if not groups:
        if len(targets) == 1:
            return {**fallback, 'repository': next(iter(targets)), 'attribution': 'single_repository'}
        return {**fallback, 'attribution': 'AMBIGUOUS_REPAIR_REPOSITORY'}

    _, key = max(groups, key=lambda pair: pair[0])
    rows = (groups.get((True, key), []) + groups.get((False, key), []))[:3]
    return {**rows[0], 'repository': key, 'related_diagnostics': rows[1:]}


def environment_issue(command):
    """Keep setup failures and host resource exhaustion out of model retries."""
    if command.get('product_build_returncode') == 0:
        return None
    status = classify_build_failure(command, phase='candidate')['status']
    if status in ('HOST_RESOURCE_BLOCKED', 'BUILD_INTERRUPTED'):
        return status
    output = command.get('stdout', '') + '\n' + command.get('stderr', '')
    if re.search(r'out of memory', output, re.I):
        return 'HOST_RESOURCE_BLOCKED'
    if command.get('product_build_returncode') is None or re.search(
            r'error while loading shared libraries|read-only file system', output, re.I):
        return 'BUILD_ENVIRONMENT_BLOCKED'
    return None


def build_feedback(result, run_dir, *, targets=None):
    """Only a restored, failed product invocation can request a code repair."""
    if result.get('status') != 'FAIL' or result.get('blocked_by') or result.get('pause_batch'):
        return None
    command = next((c for c in result.get('commands', ()) if c.get('stage') == 'android_module_build'
                    and c.get('build_scope') == 'default_product'), None)
    if (not command or not result.get('bundle_sha256') or result['bundle_sha256'] != command.get('bundle_sha256')
            or command.get('source_restoration') != 'PASS'):
        return None
    nonce = command.get('validation_id') or ''
    invocation = re.fullmatch(re.escape(result['bundle_sha256']) + r':([1-9]\d*):([1-9]\d*)', nonce)
    if nonce and not invocation:
        return None
    rc = command.get('product_build_returncode')
    # 117 / 120 are runner setup exits before m. Exclude signals, timeouts
    # and transaction statuses that don't describe this candidate's build.
    if type(rc) is not int or not 0 < rc < 124 or rc in (117, 120) or rc != command.get('returncode'):
        return None
    streams = {key: _output(command, run_dir, key, invocation) for key in ('stdout', 'stderr')}
    if environment_issue({**command, **streams}):
        return None
    return {'returncode': rc, **_diagnostic(streams['stdout'] + '\n' + streams['stderr'], targets)}
