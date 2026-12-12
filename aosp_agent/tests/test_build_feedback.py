from pathlib import Path
import tempfile
import unittest

from aosp_agent.build_feedback import build_feedback


class BuildFeedbackTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.run = Path(temp.name)
        self.command = dict(stage='android_module_build', build_scope='default_product',
                            validation_id='bundle:2:1', bundle_sha256='bundle',
                            stdout_log='joint-validation-2-1.stdout', stdout='', stderr='',
                            product_build_returncode=1, returncode=1, source_restoration='PASS')
        self.result = dict(status='FAIL', bundle_sha256='bundle', commands=[self.command])

    def test_first_located_error_before_truncated_tail(self):
        output = ('FAILED: obj\njavac: error: compile failed\nsrc/A.java:43: error: cannot find symbol\n'
                  '   m.foo(123);\n   ^\n  symbol:    method foo(int)\nsrc/A.java:44: error: another failure\n' + 'log\n' * 5000)
        (self.run / self.command['stdout_log']).write_text(output)
        self.command['stdout'] = output[-10000:]
        self.assertEqual(build_feedback(self.result, self.run),
                         dict(file='src/A.java', line=43, error='error: cannot find symbol (method foo)', returncode=1))

    def test_diagnostics_suppress_host_paths_credentials_and_commands(self):
        self.command['stderr'] = ('clang++ -DSECRET=private\nerror: API_KEY=private\n'
                                  '\033[1m/private/src/A.cc:4:2: fatal error: missing /private/path\033[0m\n')
        self.assertEqual(build_feedback(self.result, self.run),
                         dict(file='A.cc', line=4, column=2, error='fatal error: missing <path>', returncode=1))
        self.command['stderr'] = 'e: src/A.kt: (2, 7): Unresolved reference: f'
        self.assertEqual(build_feedback(self.result, self.run),
                         dict(file='src/A.kt', line=2, column=7, error='Unresolved reference: f', returncode=1))
        self.command['stderr'] = 'ld.lld: error: undefined symbol: f'
        self.assertEqual(build_feedback(self.result, self.run)['error'], self.command['stderr'])

    def test_never_use_other_attempt_or_symlinked_logs(self):
        old = self.run / 'joint-validation-1-1.stdout'
        old.write_text('B.java:10: error: earlier attempt')
        (self.run / self.command['stdout_log']).symlink_to(old)
        for name in (old.name, self.command['stdout_log'], str(old)):
            self.command['stdout_log'] = name
            self.assertNotIn('earlier', build_feedback(self.result, self.run)['error'])

    def test_non_compiler_failures_are_not_repairable(self):
        for change in (dict(validation_id='old:1:1'), dict(stage='custom'), dict(build_scope='other'), dict(bundle_sha256='old'),
                       dict(product_build_returncode=None), dict(product_build_returncode=0),
                       dict(source_restoration='FAIL'), dict(returncode=124), dict(stderr='No space left on device'),
                       dict(stderr='error while loading shared libraries: libfoo.so'),
                       dict(returncode=117, product_build_returncode=117)):
            with self.subTest(change=change):
                result = {**self.result, 'commands': [{**self.command, **change}]}
                self.assertIsNone(build_feedback(result, self.run))
        for change in (dict(status='BLOCKED'), dict(blocked_by='FINAL_LOCAL_CHECK'), dict(commands=[])):
            self.assertIsNone(build_feedback({**self.result, **change}, self.run))
