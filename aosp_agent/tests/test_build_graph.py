"""Use a real tiny Ninja graph and benign compiler input, without AOSP or models."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from aosp_agent.build_graph import collect_ninja_coverage, ninja_log_checkpoint, _source_in_command


@unittest.skipUnless(shutil.which('ninja') and shutil.which('clang'), 'requires local Ninja and clang')
class BuildGraphTest(unittest.TestCase):
    def test_source_and_compiler_must_belong_to_the_same_action(self):
        root = Path('/fixture/source'); out = Path('/fixture/out')
        for command in ('echo clang repo/main.c', 'clang unrelated.c; echo repo/main.c',
                        'clang unrelated.c && echo repo/main.c'):
            self.assertFalse(_source_in_command(command, 'repo/main.c', root, out)[0], command)
        self.assertTrue(_source_in_command('PWD=/proc/self/cwd /tools/clang -c repo/main.c -o obj.o',
                                          'repo/main.c', root, out)[0])

    @unittest.skipUnless(shutil.which('bison'), 'requires local bison for a real generated-source action')
    def test_generated_source_chain_and_scheduled_owner_are_distinct_from_compilation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve(); source = root / 'source'; output = root / 'out'
            (source / 'repo').mkdir(parents=True); output.mkdir()
            (source / 'repo/parser.y').write_text('%{\nint yylex(void); void yyerror(const char*);\n%}\n%%\nstart: ;\n%%\n')
            generated = output / 'soong/.intermediates/repo/demo/android_x86_64/gen/parser.c'
            artifact = generated.parent.parent / 'obj/parser.o'
            generated.parent.mkdir(parents=True); artifact.parent.mkdir(parents=True)
            graph = output / 'build.ninja'
            graph.write_text('builddir = ' + str(output) + '\nrule gen\n  command = ' + shutil.which('bison')
                + ' -o $out $in\nrule cc\n  command = ' + shutil.which('clang') + ' -c $in -o $out\nbuild '
                + str(generated) + ': gen repo/parser.y\nbuild ' + str(artifact) + ': cc ' + str(generated) + '\n')
            config = {'ninja': shutil.which('ninja'), 'output_root': str(output),
                      'environment': {'PATH': os.defpath}, 'graph_timeout': 10}
            identity = {'environment_id': 'e'*64, 'source_root': str(source)}
            receipt = {'environment_id': identity['environment_id'], 'validation_id': 'generated', 'returncode': 0}
            planned = collect_ninja_coverage(identity, config, graph, ['repo/parser.y'], root / 'receipt',
                build_receipt=receipt, require_executed=False, for_discovery=True)
            self.assertEqual(planned['uncovered'], [])
            self.assertEqual(planned['purpose'], 'scheduled_owner_discovery')
            self.assertFalse(planned['files'][0]['actions'][0]['compile_credit'])
            self.assertEqual(planned['coverage'], 'partial')
            before = ninja_log_checkpoint(output / '.ninja_log')
            subprocess.run([config['ninja'], '-f', str(graph), str(artifact)], cwd=source,
                           check=True, capture_output=True)
            built = collect_ninja_coverage(identity, config, graph, ['repo/parser.y'], root / 'receipt',
                build_receipt={**receipt, 'validation_id': 'generated-built'}, before_log=before)
            action = built['files'][0]['actions'][0]
            self.assertTrue(action['compile_credit'])
            self.assertTrue(action['generators'][0]['executed_in_this_validation'])
            self.assertEqual(action['module'], 'demo')

    def test_soong_java_discovery_and_file_credit_have_distinct_inputs(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            output = root / 'out'
            artifact = output / 'soong/.intermediates/repo/demo/android_common/javac/demo.jar'
            artifact.parent.mkdir(parents=True)
            artifact.touch()
            graph = output / 'build.ninja'
            graph.touch()
            rsp = Path(str(artifact) + '.rsp')
            transient = artifact.parent / 'srcjars/list'
            javac = (f'(if [ -s {transient} ] || [ -s {rsp} ] ; then '
                     f'soong_javac_wrapper javac @{rsp} @{transient} ; fi ) && rm -rf {transient.parent}')
            kotlin_build = artifact.parent / 'kotlinc-build.xml'
            kotlinc = (f'gen-kotlin-build-file.py --srcs {rsp} --srcs {transient} --out {kotlin_build} '
                       f'&& kotlinc -Xbuild-file={kotlin_build}')
            turbine = f'java -jar turbine.jar --output {artifact}.tmp --sources @{rsp}'
            identity = {'environment_id': 'env', 'source_root': str(root)}
            config = {'ninja': 'ninja', 'output_root': str(output), 'environment': {}, 'graph_timeout': 10}
            receipt = {'environment_id': 'env', 'returncode': 0, 'validation_id': 'current'}
            log = output / '.ninja_log'
            log.write_text('# ninja log v5\n')
            before = ninja_log_checkpoint(log)
            with log.open('a') as stream:
                stream.write(f'0\t1\t1\t{artifact}\t1234\n')

            def collect(command, *, discovery=False):
                def run(args, *unused, **options):
                    if 'commands' in args:
                        return command, '', 0
                    if args[-1] == str(artifact):
                        return f'{artifact}:\n  input: java\n    repo/A.java\n    | repo/B.java\n  outputs:\n', '', 0
                    return f'{args[-1]}:\n  outputs:\n    {artifact}\n', '', 0

                return collect_ninja_coverage(identity, config, graph, ['repo/A.java', 'repo/B.java'], root / 'results',
                    build_receipt=receipt, before_log=before, for_discovery=discovery, max_depth=0, runner=run)

            for command in (javac, kotlinc, turbine):
                with self.subTest(command=command):
                    planned = collect(command, discovery=True)
                    self.assertEqual(planned['uncovered'], ['repo/B.java'])
                    self.assertFalse(planned['files'][0]['actions'][0]['compile_credit'])
                    self.assertEqual(collect(command)['uncovered'], ['repo/A.java', 'repo/B.java'])
            rsp.write_text('repo/A.java')
            for command in (javac, kotlinc):
                evidence = collect(command)
                self.assertEqual(evidence['uncovered'], ['repo/B.java'])
                self.assertTrue(evidence['files'][0]['actions'][0]['compile_credit'])
                self.assertEqual(evidence['files'][0]['actions'][0]['response_files'][0]['path'], str(rsp))
            self.assertEqual(collect(turbine)['uncovered'], ['repo/A.java', 'repo/B.java'])
            self.assertEqual(collect(f'echo soong_javac_wrapper javac @{rsp}')['uncovered'],
                             ['repo/A.java', 'repo/B.java'])

    def test_actual_action_is_required_and_old_artifacts_do_not_verify_a_new_candidate(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve(); source = root / 'source'; output = root / 'out'
            (source / 'repo').mkdir(parents=True); output.mkdir()
            (source / 'repo/main.c').write_text('int example(void) { return 7; }\n')
            artifact = output / 'soong/.intermediates/repo/demo/android_x86_64/obj/main.o'
            artifact.parent.mkdir(parents=True)
            graph = output / 'build.ninja'
            graph.write_text('builddir = ' + str(output) + '\nrule cc\n  command = '
                + shutil.which('clang') + ' -c $in -o $out\nbuild ' + str(artifact) + ': cc repo/main.c\n')
            config = {'ninja': shutil.which('ninja'), 'output_root': str(output),
                      'environment': {'PATH': os.defpath}, 'graph_timeout': 10}
            identity = {'environment_id': 'e' * 64, 'source_root': str(source)}
            before = ninja_log_checkpoint(output / '.ninja_log')
            subprocess.run([config['ninja'], '-f', str(graph), str(artifact)], cwd=source,
                           check=True, capture_output=True)
            receipt = {'environment_id': identity['environment_id'], 'validation_id': 'fixture1',
                       'returncode': 0, 'patch_sha256': 'p' * 64}
            found = collect_ninja_coverage(identity, config, graph, ['repo/main.c'], root / 'receipt',
                                           build_receipt=receipt, before_log=before)
            self.assertEqual(found['uncovered'], [])
            self.assertEqual(found['files'][0]['actions'][0]['module'], 'demo')
            self.assertTrue(found['files'][0]['actions'][0]['executed_in_this_validation'])
            self.assertEqual(found['coverage'], 'complete')
            self.assertFalse(found['query_cap_reached'])
            capped = collect_ninja_coverage(identity, config, graph, ['repo/main.c'], root / 'receipt',
                build_receipt={**receipt, 'validation_id': 'fixture-capped'}, before_log=before, max_queries=2)
            self.assertEqual(capped['coverage'], 'complete')
            self.assertTrue(capped['query_cap_reached'])
            self.assertTrue(any('query cap' in item for item in capped['limitations']))
            after = ninja_log_checkpoint(output / '.ninja_log')
            stale = collect_ninja_coverage(identity, config, graph, ['repo/main.c'], root / 'receipt',
                                           build_receipt={**receipt, 'validation_id': 'fixture2'}, before_log=after)
            self.assertEqual(stale['uncovered'], ['repo/main.c'])
            self.assertEqual(stale['coverage'], 'partial')
            wrong = collect_ninja_coverage(identity, config, graph, ['repo/main.c'], root / 'receipt',
                build_receipt={**receipt, 'environment_id': 'other'}, before_log=before)
            self.assertEqual(wrong['status'], 'GRAPH_UNAVAILABLE')

    def test_module_info_or_noncompiler_dependency_cannot_claim_source_coverage(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve(); source = root / 'source'; output = root / 'out'
            (source / 'repo').mkdir(parents=True); output.mkdir()
            (source / 'repo/main.c').write_text('int example(void) { return 7; }\n')
            artifact = output / 'soong/.intermediates/repo/demo/android_common/main.txt'
            artifact.parent.mkdir(parents=True)
            graph = output / 'build.ninja'
            graph.write_text('builddir = ' + str(output) + '\nrule copy\n  command = cp $in $out\nbuild '
                             + str(artifact) + ': copy repo/main.c\n')
            (output / 'module-info.json').write_text('{"demo":{"path":["repo"]}}')
            before = ninja_log_checkpoint(output / '.ninja_log')
            subprocess.run([shutil.which('ninja'), '-f', str(graph), str(artifact)], cwd=source,
                           check=True, capture_output=True)
            found = collect_ninja_coverage({'environment_id': 'e'*64, 'source_root': str(source)},
                {'ninja': shutil.which('ninja'), 'output_root': str(output), 'environment': {'PATH': os.defpath},
                 'graph_timeout': 10}, graph, ['repo/main.c'], root / 'receipt', before_log=before,
                build_receipt={'environment_id': 'e'*64, 'validation_id': 'fixture', 'returncode': 0})
            self.assertEqual(found['uncovered'], ['repo/main.c'])

    def test_wide_source_fanout_does_not_starve_next_source(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); output = root / 'out'; output.mkdir()
            graph = output / 'build.ninja'; graph.touch()
            wide = [str(output / f'.intermediates/repo/wide/android_common/{i:03d}.o') for i in range(160)]
            small = str(output / '.intermediates/repo/small/android_common/one.o')
            calls = []

            def runner(argv, cwd, env, *, output_limit, timeout):
                operation, target = argv[4], argv[-1]
                calls.append((operation, target))
                if operation == 'query':
                    edges = wide if target == 'repo/A.c' else [small]
                    return '  outputs:\n' + '\n'.join('    ' + item for item in edges), '', 0
                source = 'repo/B.c' if target == small else 'repo/A.c'
                return f'clang -c {source} -o {target}', '', 0

            coverage = collect_ninja_coverage({'environment_id': 'fixture', 'source_root': str(root)},
                {'ninja': 'ninja', 'output_root': str(output), 'environment': {}, 'graph_timeout': 5},
                graph, ['repo/A.c', 'repo/B.c'], root / 'receipt', for_discovery=True, max_queries=4,
                build_receipt={'environment_id': 'fixture', 'validation_id': 'fair', 'returncode': 0},
                runner=runner)
            self.assertEqual(calls[:2], [('query', 'repo/A.c'), ('query', 'repo/B.c')])
            self.assertEqual(coverage['queries'], 4)
            self.assertTrue(coverage['query_cap_reached'])
            self.assertEqual(coverage['uncovered'], [])

    def test_header_requires_exact_current_dependency_of_an_executed_compile(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve(); output = root / 'out'
            (root / 'repo').mkdir()
            (root / 'repo/main.c').write_text('#include "guard.h"\nint f(void) { return VALUE; }\n')
            (root / 'repo/guard.h').write_text('#define VALUE 7\n')
            artifact = output / 'soong/.intermediates/repo/demo/android_x86_64/obj/main.o'
            artifact.parent.mkdir(parents=True)
            graph = output / 'build.ninja'
            graph.write_text(f'builddir = {output}\nrule cc\n  command = {shutil.which("clang")} '
                             f'-MMD -MF $out.d -c $in -o $out\n  depfile = $out.d\n  deps = gcc\n'
                             f'build {artifact}: cc repo/main.c\n')
            config = {'ninja': shutil.which('ninja'), 'output_root': str(output),
                      'environment': {'PATH': os.defpath}, 'graph_timeout': 10}
            identity = {'environment_id': 'fixture', 'source_root': str(root)}
            before = ninja_log_checkpoint(output / '.ninja_log')
            subprocess.run([config['ninja'], '-f', str(graph), str(artifact)], cwd=root,
                           check=True, capture_output=True)
            receipt = {'environment_id': 'fixture', 'validation_id': 'header', 'returncode': 0}
            paths = ['repo/guard.h', 'repo/tests/BasicTest.java', 'repo/Android.bp']
            kwargs = dict(test_paths={'repo/tests/BasicTest.java'})
            found = collect_ninja_coverage(identity, config, graph, paths, root / 'receipt',
                                           build_receipt=receipt, before_log=before, **kwargs)
            retained = {row['kind']: row for row in found['files']}
            self.assertEqual(found['coverage'], 'complete')
            self.assertEqual(found['test_coverage']['uncovered'], ['repo/tests/BasicTest.java'])
            self.assertEqual(retained['build_description']['actions'], [])
            self.assertEqual(retained['header']['actions'][0]['header_dependency']['dep_entry'], 'repo/guard.h')
            self.assertTrue(retained['header']['actions'][0]['compile_credit'])
            plan = collect_ninja_coverage(identity, config, graph, ['repo/guard.h'], root / 'receipt',
                build_receipt={**receipt, 'validation_id': 'planned'}, for_discovery=True)
            self.assertEqual(plan['uncovered'], [])
            self.assertFalse(plan['files'][0]['actions'][0]['compile_credit'])
            for path, checkpoint, modules in (
                ('repo/sub/guard.h', before, ()),
                ('repo/guard.h', ninja_log_checkpoint(output / '.ninja_log'), ()),
                ('repo/guard.h', before, ('demo',)),
            ):
                with self.subTest(path=path, fresh=checkpoint == before, test_module=modules):
                    result = collect_ninja_coverage(identity, config, graph, [path], root / 'receipt',
                        build_receipt={**receipt, 'validation_id': 'header-missing'}, before_log=checkpoint,
                        test_modules=modules)
                    self.assertEqual(result['uncovered'], [path])
                    self.assertEqual(result['coverage'], 'partial')


if __name__ == '__main__':
    unittest.main()
