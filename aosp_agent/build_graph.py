"""Bounded evidence from a generated Ninja graph, never module-name inference.

Only an actual compiler command naming a source (directly or in an inspected
response file), its output and variant can provide compile-action credit.
Missing/unsupported graph edges remain explicit partial coverage.
"""
from collections import deque
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import struct

from .build_environment import _write, file_identity
from .case import validate_relative_path
from .validation_process import run_check


def ninja_log_checkpoint(path):
    path = Path(path)
    if not path.exists():
        return {'size': 0, 'prefix_sha256': hashlib.sha256(b'').hexdigest()}
    return {'size': path.stat().st_size, 'prefix_sha256': file_identity(path)['sha256']}


def _executed_outputs(path, checkpoint):
    if checkpoint is None:
        return None, 'No pre-build Ninja log checkpoint was supplied.'
    path = Path(path)
    if not path.is_file():
        return set(), 'Ninja execution log is missing.'
    size = checkpoint['size']; digest = hashlib.sha256(); remaining = size
    with path.open('rb') as stream:
        while remaining:
            data = stream.read(min(remaining, 1024 * 1024))
            if not data:
                break
            digest.update(data); remaining -= len(data)
        tail = stream.read(16 * 1024 * 1024 + 1)
    if remaining or digest.hexdigest() != checkpoint['prefix_sha256']:
        return set(), 'Ninja log was rotated or changed; this validation execution cannot be isolated.'
    if len(tail) > 16 * 1024 * 1024:
        return set(), 'Ninja execution receipt exceeds the bounded read scope.'
    outputs = set()
    for line in tail.decode(errors='replace').splitlines():
        if line.startswith('#'):
            continue
        parts = line.split('\t')
        if len(parts) >= 5 and parts[0].isdigit() and parts[1].isdigit():
            outputs.add(parts[3])
    return outputs, None


def _query_outputs(text):
    outputs, selected = [], False
    for line in text.splitlines():
        if line.strip() == 'outputs:':
            selected = True
        elif selected and line.startswith('    '):
            outputs.append(line.strip())
        elif selected and line.strip():
            break
    return outputs


def _module(output):
    parts = Path(output).parts
    if '.intermediates' not in parts:
        return None
    start = parts.index('.intermediates') + 1
    for index in range(start + 1, len(parts)):
        variant = parts[index]
        if re.fullmatch(r'(?:android|linux|darwin|windows)_[A-Za-z0-9_.-]+', variant):
            return {'module': parts[index - 1], 'variant': variant,
                    'build_path': '/'.join(parts[start:index - 1]),
                    'basis': 'generated_soong_compile_output'}
    return None


NATIVE_COMPILERS = ('clang', 'clang++', 'gcc', 'g++', 'cc', 'c++')
REQUIRED_KINDS = {'production_source', 'header'}
OUTPUT_LIMITS = {'query': 512 * 1024, 'commands': 1024 * 1024, 'deps': 1024 * 1024}


def build_path_kind(path, test_paths=()):
    suffix = Path(path).suffix.lower()
    if suffix in ('.bp', '.mk'):
        return 'build_description'
    if suffix in ('.h', '.hh', '.hpp', '.hxx', '.inc', '.inl', '.ipp', '.tpp'):
        return 'header'
    return 'test_source' if path in test_paths else 'production_source'


def _command_segments(command):
    try:
        lexer = shlex.shlex(command, posix=True, punctuation_chars=';&|()')
        lexer.whitespace_split = True
        segments, current = [], []
        for token in lexer:
            if token in ('&&', '||', ';', '|', '(', ')'):
                if current:
                    segments.append(current)
                    current = []
            else:
                current.append(token)
        if current:
            segments.append(current)
        return segments
    except ValueError:
        return []


def _commands_using(command, programs):
    for segment in _command_segments(command):
        offset = 0
        while offset < len(segment) and re.match(r'[A-Za-z_][A-Za-z0-9_]*=', segment[offset]):
            offset += 1
        # Only arguments of the selected executable can name its source.
        if offset < len(segment) and Path(segment[offset]).name in programs:
            yield segment[offset:]


def _ninja_explicit_inputs(text):
    lines = text.splitlines()
    if len(lines) < 2 or not lines[1].startswith('  input: '):
        return []
    inputs = []
    for line in lines[2:]:
        if not line.startswith('    ') or line.strip().startswith('|'):
            break
        inputs.append(line.strip())
    return inputs


def _soong_java_response(command, output, root):
    """Identify the retained input list of a known Soong Java-family action."""
    rsp = Path(str(output) + '.rsp')

    def path_is(value, expected):
        return _artifact_path(root, value) == expected

    def flag_values(tokens, flag):
        return [value for option, value in zip(tokens, tokens[1:]) if option == flag]

    segments = _command_segments(command)
    for index, tokens in enumerate(segments):
        program = Path(tokens[0]).name
        if (program == 'then' and len(tokens) >= 4 and index >= 2 and index + 1 < len(segments)
                and Path(tokens[1]).name == 'soong_javac_wrapper' and Path(tokens[2]).name == 'javac'
                and segments[index + 1] == ['fi']):
            # Soong's conditional wrapper has two exact input lists. The
            # srcjar list is recreated by zipsync and removed after compilation.
            response_args = [arg[1:] for arg in tokens[3:] if arg.startswith('@')]
            guards = segments[index - 2:index]
            if len(response_args) != 2 or any(len(guard) != size for guard, size in zip(guards, (5, 4))):
                continue
            transient = _artifact_path(root, response_args[1])
            if (guards[0][:3] != ['if', '[', '-s'] or guards[1][:2] != ['[', '-s']
                    or guards[0][-1] != ']' or guards[1][-1] != ']'
                    or not path_is(guards[0][3], transient) or not path_is(guards[1][2], rsp)
                    or not path_is(response_args[0], rsp) or transient.name != 'list'
                    or not transient.is_relative_to(output.parent)
                    or not any(len(action) == 3 and action[:2] == ['rm', '-rf']
                               and path_is(action[2], transient.parent) for action in segments[index + 2:])):
                continue
            return rsp, True
        if program == 'java':
            jars = flag_values(tokens, '-jar')
            outputs = flag_values(tokens, '--output')
            lists = flag_values(tokens, '--sources')
            if (len(jars) == len(outputs) == len(lists) == 1 and Path(jars[0]).name == 'turbine.jar'
                    and path_is(outputs[0], Path(str(output) + '.tmp'))
                    and lists[0].startswith('@') and path_is(lists[0][1:], rsp)):
                return rsp, False
        if program == 'gen-kotlin-build-file.py' and index + 1 < len(segments):
            lists = flag_values(tokens, '--srcs')
            build_files = flag_values(tokens, '--out')
            compiler = segments[index + 1]
            if (len(lists) == 2 and path_is(lists[0], rsp) and len(build_files) == 1
                    and Path(compiler[0]).name == 'kotlinc'
                    and any(arg.startswith('-Xbuild-file=') and
                            path_is(arg.split('=', 1)[1], _artifact_path(root, build_files[0]))
                            for arg in compiler[1:])):
                return rsp, True
    return None


def _action_input(command, source, root, output_root, programs):
    for tokens in _commands_using(command, programs):
        matches, responses, reason = _input_tokens(tokens, source, root, output_root)
        if matches:
            return matches, responses, reason
    return False, [], 'No supported action names this input in its own arguments.'


def _input_tokens(tokens, source, root, output_root):
    expanded, response_files = list(tokens), []
    for token in tokens:
        if not token.startswith('@'):
            continue
        response = Path(token[1:])
        if not response.is_absolute():
            response = root / response
        response = response.resolve()
        if (not response.is_relative_to(output_root) or not response.is_file()
                or response.stat().st_size > 4 * 1024 * 1024):
            return False, response_files, 'Response file is unavailable or outside the bounded output view.'
        data = response.read_bytes()
        try:
            expanded.extend(shlex.split(data.decode()))
        except (ValueError, UnicodeError):
            return False, response_files, 'Response file cannot be parsed without guessing.'
        response_files.append({'path': str(response), 'sha256': hashlib.sha256(data).hexdigest()})
    wanted = (root / source).resolve()
    for token in expanded:
        if token.startswith('-') or token in ('&&', '||', ';'):
            continue
        path = Path(token)
        if (path if path.is_absolute() else root / path).resolve() == wanted:
            return True, response_files, None
    return False, response_files, 'The direct compiler action does not name this source.'


def _source_in_command(command, source, root, output_root):
    return _action_input(command, source, root, output_root,
        (*NATIVE_COMPILERS, 'javac', 'kotlinc', 'rustc'))


def _artifact_path(root, path):
    artifact = Path(path)
    return (artifact if artifact.is_absolute() else root / artifact).resolve()


def _produces_native_object(command, output, root):
    for tokens in _commands_using(command, NATIVE_COMPILERS):
        if '-c' not in tokens or '-o' not in tokens:
            continue
        index = tokens.index('-o') + 1
        if index < len(tokens) and _artifact_path(root, tokens[index]) == output:
            return True
    return False


def _dependency_evidence(text, output, source, root):
    """Accept only the complete, current dependency record for this exact output."""
    lines = text.splitlines()
    if not lines:
        return None
    match = re.fullmatch(re.escape(output) + r': #deps (\d+), deps mtime (\d+) \(VALID\)', lines[0])
    if not match:
        return None
    dependencies = [line[4:] for line in lines[1:] if line.startswith('    ')]
    if len(dependencies) != int(match[1]):
        return None
    target = _artifact_path(root, source)
    dependency = next((name for name in dependencies if _artifact_path(root, name) == target), None)
    if dependency is None:
        return None
    return {'basis': 'ninja_deps_exact_path', 'path': source, 'dep_entry': dependency,
            'output_mtime': int(match[2]), 'deps_sha256': hashlib.sha256(text.encode()).hexdigest()}


def _header_candidates(path, sources, root, priority, limit):
    """Find reverse-edge hints in bounded pages of the Ninja v4 deps log.

    The binary log is only an index for scheduling tool queries. A current
    targeted Ninja deps response and a direct compilation action prove edges.
    """
    matches = {source: set() for source in sources}
    if not matches or path.is_symlink() or not path.is_file():
        return matches, None
    wanted = {}
    for source in matches:
        target = _artifact_path(root, source)
        wanted[str(target)] = source
        wanted[os.path.relpath(target, root)] = source
    # Limit total scanned bytes, record size, and retained target fanout.
    byte_limit = 128 * 1024 * 1024
    names, selected_ids = [], {}
    limited = False
    try:
        with path.open('rb', buffering=512 * 1024) as stream:
            if stream.read(16) != b'# ninjadeps\n\x04\0\0\0':
                return matches, 'Unsupported Ninja dependency log format.'
            while stream.tell() < byte_limit:
                size = stream.read(4)
                if not size:
                    break
                word, = struct.unpack('<I', size)
                length = word & 0x7fffffff
                if length < 4 or length % 4 or length > 512 * 1024:
                    raise ValueError('invalid dependency log record size')
                if stream.tell() + length > byte_limit:
                    limited = True
                    break
                data = stream.read(length)
                if len(data) != length:
                    raise ValueError('incomplete dependency log record')
                if word & 0x80000000:
                    if length < 12:
                        raise ValueError('incomplete dependency record')
                    output_id, = struct.unpack_from('<I', data)
                    if output_id >= len(names):
                        raise ValueError('unknown dependency output')
                    output = names[output_id]
                    if selected_ids and _module(output):
                        for dep_id, in struct.iter_unpack('<I', memoryview(data)[12:]):
                            source = selected_ids.get(dep_id)
                            if source is not None:
                                entries = matches[source]
                                entries.add(output)
                                if len(entries) == 2 * limit:
                                    matches[source] = set(sorted(entries, key=lambda value: priority(value, source))[:limit])
                                    limited = True
                else:
                    number, = struct.unpack_from('<I', data, length - 4)
                    if number != (~len(names) & 0xffffffff):
                        raise ValueError('invalid dependency path ID')
                    name = os.fsdecode(data[:-4].rstrip(b'\0'))
                    source = wanted.get(name)
                    if source is not None:
                        selected_ids[len(names)] = source
                    names.append(name)
            else:
                limited = True
    except (OSError, ValueError, struct.error):
        return matches, 'Ninja dependency index was incomplete; only observed hints were queried.'
    for source, targets in matches.items():
        if len(targets) > limit:
            matches[source] = set(sorted(targets, key=lambda value: priority(value, source))[:limit])
            limited = True
    return matches, 'Ninja dependency index reached its search or target limit.' if limited else None


def _module_hints(output_root, product):
    """Read optional module-info for query ordering only."""
    locations = [output_root / 'module-info.json']
    if product and Path(product).name == product:
        locations.append(output_root / 'target/product' / product / 'module-info.json')
    limit = 8 * 1024 * 1024
    for path in locations:
        try:
            if not path.resolve().is_relative_to(output_root) or not path.is_file():
                continue
            with path.open('rb') as stream:
                data = stream.read(limit + 1)
            if len(data) > limit:
                continue
            modules = json.loads(data)
            if not isinstance(modules, dict):
                continue
        except (OSError, ValueError, RecursionError):
            continue
        hints = {}
        for name, values in modules.items():
            paths = values.get('path', []) if isinstance(values, dict) else []
            if isinstance(paths, list):
                for directory in paths:
                    if isinstance(directory, str):
                        hints.setdefault(directory.rstrip('/'), set()).add(name)
        return hints
    return {}


def _test_coverage(entries):
    covered, uncovered = [], []
    for row in entries:
        if row['kind'] == 'test_source':
            target = covered if any(action['compile_credit'] for action in row['actions']) else uncovered
            target.append(row['path'])
    return {'compiled': covered, 'uncovered': uncovered, 'execution_proven': False}


def compiled_in_this_validation(graph):
    """Each required path must have actions credited to this invocation."""
    files = [entry for entry in graph.get('files', [])
             if entry.get('kind', 'production_source') in REQUIRED_KINDS]
    if graph.get('complete_for_requested_sources') is not True or graph.get('uncovered') or not files:
        return False
    return all(entry.get('actions') and all(action.get('compile_credit') is True for action in entry['actions'])
               for entry in files)


def collect_ninja_coverage(identity, config, ninja_file, changed_paths, run_dir, *,
                           build_receipt, before_log=None, require_executed=True,
                           max_queries=128, max_depth=4, runner=None, for_discovery=False,
                           planned_modules=(), test_modules=(), test_paths=(), preferred_owners=None):
    """Trace each required path through the same generated graph under one bound.

    The per-path queues take turns consuming queries. Candidate credit requires
    an action observed in the invocation's Ninja log, with the artifact still
    present under the configured output root.
    """
    root, output_root = Path(identity['source_root']).resolve(), Path(config['output_root']).resolve()
    graph = Path(ninja_file).resolve()
    paths = sorted({validate_relative_path(p) for p in changed_paths})
    entries = {path: {'path': path, 'kind': build_path_kind(path, test_paths), 'actions': [],
                      'unresolved': []} for path in paths}
    required = [row for row in entries.values() if row['kind'] in REQUIRED_KINDS]
    if (not config.get('ninja') or not graph.is_relative_to(output_root) or not graph.is_file()
            or build_receipt.get('environment_id') != identity['environment_id']
            or build_receipt.get('returncode') != 0 or not build_receipt.get('validation_id')):
        return {'status': 'GRAPH_UNAVAILABLE', 'coverage': 'partial', 'files': list(entries.values()),
                'uncovered': [row['path'] for row in required], 'query_cap_reached': False,
                'test_coverage': _test_coverage(entries.values()), 'reason': 'No matching successful generated build graph receipt.'}
    executed, log_issue = _executed_outputs(output_root / '.ninja_log', before_log)
    executed = executed or set()
    calls = 0
    cache = {}
    env = dict(config['environment'])
    run = runner or run_check
    hints = _module_hints(output_root, config.get('product'))
    hint_by_path = {path: set().union(*(hints.get(str(parent), set()) for parent in Path(path).parents))
                    for path in paths}
    planned_modules, test_modules = set(planned_modules), set(test_modules)
    preferred_owners = preferred_owners or {}

    def priority(output, source):
        module = (_module(output) or {}).get('module')
        rendered = output if os.path.isabs(output) else os.path.normpath(os.path.join(root, output))
        return (output not in executed and rendered not in executed,
                module not in preferred_owners.get(source, ()), module not in planned_modules,
                module not in hint_by_path[source], module is None, output)

    def tool(operation, value):
        nonlocal calls
        key = operation, value
        if key in cache:
            return cache[key]
        calls += 1
        args = [config['ninja'], '-f', str(graph), '-t', operation]
        if operation == 'commands':
            args.append('-s')
        args.append(value)
        out, err, code = run(args, str(root), env, timeout=config['graph_timeout'],
                             output_limit=OUTPUT_LIMITS[operation])
        marker = '\n[verifier output truncated:'
        if code == 0 and marker not in out:
            response = out, None
        elif operation == 'query' and (code == 0 and marker in out
                                       or code == 125 and 'output limit exceeded' in err):
            # Read a complete prefix of the adjacency listing. The observed
            # edges are real; the rest of the fanout is explicitly unaudited.
            prefix = out.split(marker, 1)[0].rpartition('\n')[0]
            response = prefix, 'Graph adjacency output was truncated; only its complete prefix was searched.'
        else:
            response = None, 'Graph ' + operation + ' failed: ' + err[-300:]
        cache[key] = response
        return response

    def note(entry, reason):
        if reason and reason not in entry['unresolved'] and len(entry['unresolved']) < 12:
            entry['unresolved'].append(reason)

    limit = max(1, max_queries)
    reverse, index_issue = _header_candidates(output_root / '.ninja_deps',
        [path for path in paths if entries[path]['kind'] == 'header'], root, priority, limit)

    def walk(entry):
        source = entry['path']
        is_header = entry['kind'] == 'header'
        frontier = deque([('query', source, source, 0, [], None)])
        if is_header:
            note(entry, index_issue)
            frontier.extendleft(reversed([('deps', output, source, 0, [], None)
                             for output in sorted(reverse[source], key=lambda value: priority(value, source))]))
        seen = set()
        while frontier:
            operation, node, compiler_input, depth, generators, dependency = frontier.popleft()
            key = operation, node, compiler_input
            if key in seen:
                continue
            seen.add(key)
            text, error = tool(operation, node)
            note(entry, error)
            if text is None:
                yield
                continue
            if operation == 'query':
                outputs = sorted(set(_query_outputs(text)), key=lambda value: priority(value, source))
                if len(outputs) > limit:
                    note(entry, 'Graph adjacency exceeded the per-path search window.')
                if (depth == 0 and not is_header and not outputs and error is None
                        and any(line.strip() == 'outputs:' for line in text.splitlines())):
                    entry['no_graph_consumers'] = True
                next_op = 'deps' if is_header else 'commands'
                frontier.extend((next_op, output, compiler_input, depth, generators, None)
                                for output in outputs[:limit])
            elif operation == 'deps':
                proof = _dependency_evidence(text, node, source, root)
                if proof:
                    frontier.appendleft(('commands', node, compiler_input, depth, generators, proof))
                else:
                    note(entry, 'No current exact-path dependency for an observed candidate consumer.')
            else:
                command = text
                module = _module(node)
                artifact = _artifact_path(root, node)
                did_execute = node in executed or str(artifact) in executed
                eligible = (artifact.is_relative_to(output_root) and
                            (for_discovery or artifact.is_file() and (did_execute or not require_executed)))
                if is_header:
                    matches = bool(dependency and artifact.suffix in ('.o', '.obj')
                                   and _produces_native_object(command, artifact, root))
                    responses = []
                    explanation = 'The exact header dependency was not bound to an eligible native compile action.'
                else:
                    matches, responses, explanation = _source_in_command(command, compiler_input, root, output_root)
                    response, compiles_bodies = (_soong_java_response(command, artifact, root) or (None, False)
                                                 if module and eligible else (None, False))
                    if response and for_discovery:
                        # The RSP is materialized by a build, not by m nothing.
                        # Ask the same graph for the output's explicit inputs.
                        if calls < max_queries or ('query', node) in cache:
                            edges, issue = tool('query', node)
                            matches = bool(edges and issue is None and any(
                                _artifact_path(root, path) == _artifact_path(root, compiler_input)
                                for path in _ninja_explicit_inputs(edges)))
                            note(entry, issue)
                        else:
                            matches = False
                        responses = []
                        explanation = 'No exact explicit input was found for this scheduled Soong action.'
                    elif compiles_bodies:
                        matches, responses, explanation = _input_tokens(
                            ['@' + str(response)], compiler_input, root, output_root)
                if (matches and module and eligible
                        and (entry['kind'] == 'test_source' or module['module'] not in test_modules)):
                    entry['actions'].append({**module,
                        'output': file_identity(artifact) if artifact.is_file() else {'path': str(artifact)},
                        'command_sha256': hashlib.sha256(command.encode()).hexdigest(),
                        'response_files': responses, 'executed_in_this_validation': did_execute,
                        'generators': generators, 'compile_credit': bool(not for_discovery and did_execute),
                        **({'header_dependency': dependency} if dependency else {})})
                elif not is_header and depth < max_depth:
                    generated, response, _ = _action_input(command, compiler_input, root, output_root,
                        ('aidl', 'protoc', 'bison', 'flex'))
                    if generated and eligible and artifact.suffix in ('.java', '.kt', '.cpp', '.cc', '.c', '.h', '.rs'):
                        receipt = {'input': compiler_input, 'output': str(artifact),
                            'command_sha256': hashlib.sha256(command.encode()).hexdigest(),
                            'response_files': response, 'executed_in_this_validation': did_execute}
                        frontier.append(('query', node, node, depth + 1, [*generators, receipt], None))
                    else:
                        frontier.append(('query', node, compiler_input, depth + 1, generators, None))
                else:
                    note(entry, explanation or 'Action/output/execution identity is not established.')
            yield

    for group in (required, [row for row in entries.values() if row['kind'] == 'test_source']):
        active = deque((entry, walk(entry)) for entry in group)
        while active and calls < max_queries:
            entry, traversal = active.popleft()
            try:
                next(traversal)
            except StopIteration:
                continue
            active.append((entry, traversal))
        for entry, _ in active:
            if not entry['actions']:
                note(entry, 'Graph query limit reached.')

    uncovered = [row['path'] for row in required if not row['actions']]
    complete = bool(required) and not uncovered
    query_cap_reached = calls == max_queries
    limitations = ['Does not establish all product variants, semantic correctness or overall complete validation.']
    if query_cap_reached:
        limitations.append('Graph query cap reached; evidence is limited to the actions observed.')
    for row in entries.values():
        if row['kind'] == 'build_description':
            note(row, 'Build-description changes require separate graph-regeneration evidence.')
    result = {'status': 'SOURCE_ACTIONS_GROUNDED' if complete else 'PARTIAL',
              'complete_for_requested_sources': complete,
              'environment_id': identity['environment_id'], 'validation_id': build_receipt['validation_id'],
              'patch_sha256': build_receipt.get('patch_sha256'), 'graph': file_identity(graph),
              'files': list(entries.values()), 'uncovered': uncovered, 'queries': calls,
              'test_coverage': _test_coverage(entries.values()),
              'query_cap_reached': query_cap_reached,
              'log_issue': log_issue, 'scope': 'observed_actions_for_one_product_and_variant',
              'purpose': 'scheduled_owner_discovery' if for_discovery else 'candidate_compile_evidence',
              'runtime_security_proven': False, 'limitations': limitations}
    result['coverage'] = 'complete' if compiled_in_this_validation(result) else 'partial'
    destination = Path(run_dir) / ('build-graph-' + build_receipt['validation_id'] + '.json')
    _write(destination, result)
    result['record'] = str(destination)
    return result
