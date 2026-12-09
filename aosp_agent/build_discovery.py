"""Conservative Android.bp source ownership from pinned target blobs.

Supports bounded static variables/expressions, modules, globs and filegroup references. Unknown expressions,
conditional source lists, ambiguous names and source-bearing defaults remain
explicitly unresolved; this is not a replacement for the Soong evaluator.
"""
from pathlib import PurePosixPath
import re

from .blueprint_literals import parse_metadata
from .blueprint_glob import glob_matches
from .build_metadata import load_metadata

BUILDABLE = {'java_library', 'java_library_static', 'java_library_host', 'java_test', 'java_test_host',
             'android_library', 'android_app', 'android_test', 'android_robolectric_test',
             'cc_library', 'cc_library_static',
             'cc_library_shared', 'cc_binary', 'cc_test', 'rust_library', 'rust_binary'}
TEST_MODULES = {'java_test', 'java_test_host', 'android_test', 'android_robolectric_test', 'cc_test'}
CONDITIONAL = {'arch', 'target', 'product_variables', 'soong_config_variables'}
SOURCE_PROPERTIES = {'srcs', 'exclude_srcs', 'defaults', 'enabled', 'manifest'}


class MissingDefaults(ValueError):
    """A defaults name may resolve in the generated cross-project graph."""


def conditional_sources(properties):
    """Ignore compile/link flags only when no branch changes source membership."""
    return not isinstance(properties, dict) or bool(SOURCE_PROPERTIES.intersection(properties) or any(
        conditional_sources(value) for value in properties.values() if isinstance(value, dict)))


def parse_modules(text, path):
    modules, issues, _ = parse_metadata(text, path)
    return modules, issues


def discover_build(repo, paths, limit=2000):
    # The cold index includes sibling consumers. Subsequent calls at the same
    # pinned revision reuse parsed facts without traversing or reading the tree.
    metadata = load_metadata(repo, limit)
    if metadata['limit_exceeded']:
        return {'status': 'UNRESOLVED', 'modules': [], 'uncovered': sorted(paths),
                'issues': [{'reason': 'build file scan limit exceeded'}], 'production_uncovered': sorted(paths),
                'unresolved_consumers': [{'reason': 'build file scan limit exceeded'}], 'test_only_paths': []}
    modules, issues = metadata['modules'], list(metadata['issues'])
    metadata_inputs = metadata['metadata_inputs']
    by_name = {}
    for module in modules:
        by_name.setdefault(module['name'], []).append(module)
    def literals(properties, field):
        items = properties.get(field, [])
        if not isinstance(items, list) or not all(isinstance(s, str) for s in items):
            raise ValueError('non-literal ' + field)
        return items
    def default_sources(name, seen, allow_conditions):
        candidates = by_name.get(name, [])
        if not candidates:
            raise MissingDefaults('unresolved defaults: ' + name)
        if name in seen or len(candidates) != 1:
            raise ValueError('cyclic or unresolved defaults: ' + name)
        props = candidates[0]['properties']
        if any(key in props for key in ('exclude_srcs', 'enabled', 'manifest')):
            raise ValueError('source-bearing or conditional defaults: ' + name)
        if not allow_conditions and any(conditional_sources(props[key]) for key in CONDITIONAL.intersection(props)):
            raise ValueError('conditional source configuration: ' + name)
        sources = list(literals(props, 'srcs'))
        for inherited in literals(props, 'defaults'):
            sources.extend(default_sources(inherited, seen | {name}, allow_conditions))
        return sources

    def owns(module, path, seen, *, allow_conditions=False, declared_only=False):
        name, p = module['name'], module['properties']
        if name in seen or len(by_name[name]) != 1:
            raise ValueError('cyclic or ambiguous module: ' + name)
        if not allow_conditions and any(conditional_sources(p[key]) for key in CONDITIONAL.intersection(p)):
            raise ValueError('conditional source configuration: ' + name)
        if p.get('enabled', True) is not True:
            return False
        inherited_sources = []
        if not declared_only:
            for default in literals(p, 'defaults'):
                inherited_sources.extend(default_sources(default, seen | {name}, allow_conditions))
        directory = str(PurePosixPath(module['path']).parent)
        relative = path if directory == '.' else path.removeprefix(directory + '/')
        inside = directory == '.' or relative != path

        def matches(source):
            if not source.startswith(':'):
                return inside and glob_matches(source, relative)
            groups = by_name.get(source[1:], [])
            if len(groups) != 1 or groups[0]['kind'] != 'filegroup':
                raise ValueError('unresolved filegroup: ' + source)
            return owns(groups[0], path, seen | {name}, allow_conditions=allow_conditions,
                        declared_only=declared_only)

        if any(matches(source) for source in literals(p, 'exclude_srcs')):
            return False
        found, unresolved_source = False, None
        sources = literals(p, 'srcs') + inherited_sources
        if module['kind'] in ('android_app', 'android_test', 'android_library'):
            manifest = p.get('manifest', 'AndroidManifest.xml')
            if not isinstance(manifest, str):
                raise ValueError('non-literal manifest: ' + name)
            sources.append(manifest)
        for source in sources:
            try:
                found |= matches(source)
            except ValueError as exc:
                unresolved_source = unresolved_source or exc
        # srcs adds inputs. Once exclusions and defaults are known, an
        # unresolved generator cannot erase a positively matched source edge.
        if not found and unresolved_source is not None:
            raise unresolved_source
        return found
    def could_consume(module, path, seen=frozenset()):
        """Only prune a consumer when literal metadata proves no source edge.

        Look through every conditional branch and defaults; this does not
        evaluate the product configuration. Unknown references remain possible.
        Exclusions are ignored here, making this an over-approximation.
        """
        identity = (module['path'], module['name'])
        if identity in seen:
            return True
        directory = str(PurePosixPath(module['path']).parent)
        relative = path if directory == '.' else path.removeprefix(directory + '/')
        inside = directory == '.' or relative != path
        pending = [module['properties']]
        while pending:
            props = pending.pop()
            if not isinstance(props, dict):
                continue
            pending.extend(v for v in props.values() if isinstance(v, dict))
            if module['kind'] in ('android_app', 'android_test', 'android_library'):
                manifest = props.get('manifest', 'AndroidManifest.xml')
                if not isinstance(manifest, str) or inside and glob_matches(manifest, relative):
                    return True
            for field in ('srcs', 'defaults'):
                values = props.get(field, [])
                if not isinstance(values, list) or not all(isinstance(v, str) for v in values):
                    return True
                for value in values:
                    if field == 'defaults' or value.startswith(':'):
                        reference = value if field == 'defaults' else value[1:]
                        candidates = by_name.get(reference, [])
                        if field == 'defaults' and any(c['properties'].get('srcs') for c in candidates):
                            return True  # Defaults' relative paths belong to the consuming module.
                        if len(candidates) != 1 or could_consume(candidates[0], path, seen | {identity}):
                            return True
                    elif glob_matches(value, relative) and inside:
                        return True
        return False

    targets, covered, production_covered = [], set(), set()
    defaults_hints = {}
    # Opaque source-bearing modules/read failures may hide a consumer. Do not
    # turn a successful test or a second simple consumer into complete coverage.
    unresolved = [dict(issue) for issue in issues if 'kind' not in issue
                  or issue['kind'] in BUILDABLE | {'filegroup'} or issue['kind'].endswith('_defaults')
                  or issue.get('source_bearing')]
    uncertain_production = set()
    for issue in unresolved:
        # Paths underneath opaque metadata can have local consumers. Parsed
        # modules elsewhere are still checked by could_consume, including
        # references to unknown defaults or filegroups.
        directory = PurePosixPath(issue['path']).parent if issue.get('path') else None
        if issue.get('kind') not in TEST_MODULES:
            uncertain_production.update(path for path in paths
                                        if directory is None or directory in PurePosixPath(path).parents)

    def report_issue(module, exc, affected):
        if module['kind'] not in TEST_MODULES:
            uncertain_production.update(affected)
        issue = {'path': module['path'], 'module': module['name'], 'reason': str(exc)}
        if issue not in issues:
            issues.append(issue)
            if module['kind'] not in TEST_MODULES:
                unresolved.append(issue)

    for module in modules:
        if module['kind'] == 'filegroup' or module['kind'].endswith('_defaults'):
            continue
        possible = paths
        try:
            possible = [path for path in paths if could_consume(module, path)]
            if not possible:
                continue
            if module['kind'] not in BUILDABLE or not re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.+-]*', module['name']):
                raise ValueError('unsupported consumer kind or module name: ' + module['kind'])
            matched, conditional_paths = [], set()
            for path in possible:
                try:
                    if owns(module, path, set()):
                        matched.append(path)
                except ValueError as exc:
                    report_issue(module, exc, [path])
                    if isinstance(exc, MissingDefaults) and module['kind'] not in TEST_MODULES:
                        # Keep direct literal sources as scheduling hints until
                        # Soong resolves the real variant and inherited sources.
                        try:
                            if owns(module, path, set(), declared_only=True):
                                defaults_hints.setdefault(module['name'], set()).add(path)
                        except ValueError:
                            pass
                    # A partial build can ask Soong to evaluate this variant.
                    # Keep its literal edge outside confirmed production coverage.
                    if str(exc).startswith('conditional source configuration:'):
                        try:
                            if owns(module, path, set(), allow_conditions=True):
                                matched.append(path)
                                conditional_paths.add(path)
                        except ValueError as source_error:
                            report_issue(module, source_error, [path])
            if matched:
                targets.append({'name': module['name'], 'build_file': module['path'],
                                'kind': module['kind'], 'sources': sorted(matched),
                                **({'conditional_sources': sorted(conditional_paths)} if conditional_paths else {}),
                                'role': 'test' if module['kind'] in TEST_MODULES else 'production'})
                covered.update(matched)
                if module['kind'] not in TEST_MODULES:
                    production_covered.update(set(matched) - conditional_paths)
        except ValueError as exc:
            report_issue(module, exc, possible)
    test_only = {path for module in targets if module['role'] == 'test' for path in module['sources']}
    test_only -= production_covered | uncertain_production
    return {'status': 'RESOLVED' if paths and production_covered == set(paths) and not unresolved else 'UNRESOLVED',
            'modules': targets, 'uncovered': sorted(set(paths) - covered), 'issues': issues,
            'production_uncovered': sorted(set(paths) - production_covered), 'test_only_paths': sorted(test_only),
            'unresolved_consumers': unresolved,
            'defaults_discovery_hints': {name: sorted(paths) for name, paths in sorted(defaults_hints.items())},
            'retrieval_scope': 'project_build_files',
            'scope': 'static_source_ownership_not_product_reachability',
            'metadata_inputs': metadata_inputs,
            'metadata_index': metadata.get('index'),
            'expression_policy': 'bounded_blueprint_static_values_v1',
            'glob_policy': 'blueprint_posix_bounded_v1'}
