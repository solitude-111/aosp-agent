"""Run the real shell runner against a temporary envsetup stub, never Android."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


RUNNER = Path(__file__).resolve().parents[2] / 'scripts/module-build-r760.sh'
class ProductBuildRunnerTest(unittest.TestCase):
    def test_runs_default_product_and_returns_exact_exit(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory)
            (source / 'build').mkdir()
            (source / 'build/envsetup.sh').write_text(
                'lunch() { export OUT=ignored; }\n'
                'get_build_var() { echo x86_64; }\n'
                'm() { test "$#" -eq 0 && test "$OUT_DIR" = "$AOSP_AGENT_OUT_DIR" || return 98; '
                'return "$FIXTURE_RC"; }\n')
            env = dict(os.environ, AOSP_AGENT_SOURCE_ROOT=directory, AOSP_AGENT_OUT_DIR=directory+'/out',
                       AOSP_AGENT_TMPDIR=directory+'/tmp', AOSP_AGENT_LUNCH='fixture-userdebug',
                       AOSP_AGENT_BUILD_LOCK=directory+'/lock', AOSP_AGENT_EXPECTED_ARCH='x86_64',
                       AOSP_AGENT_TRANSACTION_ACTIVE='1')
            for rc in (0, 7):
                for legacy_args in ([], ['services', 'test']):
                    with self.subTest(rc=rc, legacy_args=legacy_args):
                        result = subprocess.run(['bash', str(RUNNER), '--build-only', *legacy_args],
                            env={**env, 'FIXTURE_RC': str(rc)}, capture_output=True, text=True, timeout=10)
                        self.assertEqual(result.returncode, rc, result.stderr)
                        self.assertIn(f'PRODUCT_BUILD_EXIT={rc}', result.stdout)
