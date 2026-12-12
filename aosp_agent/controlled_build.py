"""Validate exact candidates on the configured product and source vector."""
from contextlib import contextmanager, nullcontext
from pathlib import Path
from uuid import uuid4

from .build_environment import (BuildEnvironmentBlocked, build_contract_environment,
    environment_identity)


def managed_build(controller):
    prepared = getattr(controller, 'prepared_case', None)
    runner = getattr(controller, 'build_runner', None)
    from .case import product_runner
    return bool(prepared or runner and product_runner(runner))


@contextmanager
def full_source_audit(identity, directory):
    from .build_environment import _source_snapshot
    from .lifecycle import RecoveryBlocked
    audit_id = uuid4().hex
    before = _source_snapshot(identity, receipt_path=directory / f'source-before-{audit_id}.json')
    try:
        yield
    finally:
        try:
            after = _source_snapshot(identity, receipt_path=directory / f'source-after-{audit_id}.json')
        except Exception as exc:
            raise RecoveryBlocked('product build left the source vector unverified') from exc
        if after != before:
            raise RecoveryBlocked('product build changed the source vector')


@contextmanager
def standalone_product_audit(source_root, run_dir, env):
    """Direct single-case callers have no disposable preparation mounts."""
    from .build_environment import canonical_hash
    from .project_catalog import catalog_from_checkout
    if not env.get('AOSP_AGENT_SOURCE_ROOT') or Path(env['AOSP_AGENT_SOURCE_ROOT']).resolve() != source_root:
        raise BuildEnvironmentBlocked('standalone product build requires the configured candidate source root')
    catalog = catalog_from_checkout(source_root)
    if catalog is None:
        raise BuildEnvironmentBlocked('standalone product build needs the checkout manifest for restoration')
    pins = {key: catalog.pin(key)['head'] for key in catalog.projects}
    identity = {'environment_id': canonical_hash(pins), 'source_root': str(source_root),
                'project_pins': pins, 'files': {}}
    with full_source_audit(identity, run_dir / 'build-environment'):
        try:
            yield
        finally:
            from .lifecycle import RecoveryBlocked
            try:
                restored = catalog_from_checkout(source_root)
            except (ValueError, OSError) as exc:
                raise RecoveryBlocked('standalone product build left the checkout manifest unreadable') from exc
            if restored is None or restored.provenance != catalog.provenance:
                raise RecoveryBlocked('standalone product build changed the checkout manifest')


class ControlledBuild:
    def __init__(self, controller, prepared, identity, config, *, private_build_layer):
        self.private_build_layer = private_build_layer
        self.controller, self.prepared, self.identity, self.config = controller, prepared, identity, config
        self.directory = controller.run_dir / 'build-environment'
        self.directory.mkdir(parents=True, exist_ok=True)
        from .diff_engine import _write
        _write(self.directory / 'identity.json', identity)
        controller.record['build_environment'] = {
            'environment_id': identity['environment_id'], 'identity': str(self.directory / 'identity.json'),
            'preparation_receipt': str(prepared.receipt_path), 'selection': identity['selection'],
            'differences': identity['differences'], 'source_scope': 'prepared_private_view',
            'validation_manifest_scope': 'derived' if identity['differences'] else 'original',
            'original_manifest_validated': False, 'build_scope': 'default_product'}

    def audit(self):
        self.controller._audit(validation_pins=self.identity['project_pins'])

    @contextmanager
    def candidate_environment(self):
        from .build_environment import verify_environment_identity
        verify_environment_identity(self.identity, self.config)
        audit = nullcontext() if self.private_build_layer else full_source_audit(self.identity, self.directory)
        with audit:
            yield build_contract_environment(self.identity, self.config, self.controller.run_dir)


@contextmanager
def controlled_build_session(controller):
    if not managed_build(controller):
        yield None
        return
    prepared = getattr(controller, 'prepared_case', None)
    if prepared is None:
        raise BuildEnvironmentBlocked('a configured prepared private build view is required; use the unattended entrypoint')
    config = prepared.manager.config['build']
    if not config.get('enabled'):
        raise BuildEnvironmentBlocked('controlled build verification is disabled')
    protected = {key: child.case.target_commit for key, child in controller.children.items() if child.case.files}
    from .preparation import PreparedCase, PreparationError
    try:
        if isinstance(prepared, PreparedCase):
            # A later compiler repair can introduce another repository. The
            # baseline only covers untouched repositories, never the patch.
            for key in protected:
                if key not in prepared.catalog.projects:
                    raise BuildEnvironmentBlocked('patch repository not in target manifest: ' + key)
                prepared.materialize(key)
        prepared.materialize_all()
    except PreparationError as exc:
        raise BuildEnvironmentBlocked('fixed build view cannot be prepared: ' + str(exc)) from exc
    # A product build always measures the candidate against the requested tree.
    pins = prepared.environment['project_pins']
    controller._audit()
    private = isinstance(prepared, PreparedCase)
    view = prepared.validation_view(pins, product_build=True) if private else nullcontext(prepared.environment)
    with view as environment:
        identity = environment_identity(environment, config, protected, fixed_product=True)
        yield ControlledBuild(controller, prepared, identity, config, private_build_layer=private)
