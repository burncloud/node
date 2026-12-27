#!/usr/bin/env python3
import pathlib
import runpy
import unittest

summarize = runpy.run_path(str(pathlib.Path(__file__).with_name('summarize-cmake-configure-probes.py')))['summarize']
HEADER = '\n---\nevents:\n'


def event(variable, code, kind='try_compile-v1'):
    return f'''  -
    kind: "{kind}"
    buildResult:
      variable: "{variable}"
      stdout: |
        private/secret.c: error
        exitCode: 999
        variable: "SENSITIVE"
      exitCode: {code}
'''


class ProbeReceipt(unittest.TestCase):
    def test_classifies_known_and_unknown_without_raw_data(self):
        r = summarize(HEADER + event('CMAKE_C_ABI_COMPILED', 0) + event('CMAKE_HAVE_LIBC_PTHREAD', 2) + event('PRIVATE_VARIABLE', 1))
        self.assertEqual(r['probe_builds'], 3)
        self.assertEqual(r['nonzero_probe_builds'], 2)
        self.assertEqual(r['categories']['thread_feature']['failed'], 1)
        self.assertEqual(r['categories']['other']['failed'], 1)
        self.assertNotIn('PRIVATE_VARIABLE', str(r))
        self.assertNotIn('secret', str(r))
    def test_try_run_does_not_count_run_exit_as_compile(self):
        r = summarize(HEADER + event('GGML_MACHINE_SUPPORTS_X', 0, 'try_run-v1') + '    runResult:\n      exitCode: 9\n')
        self.assertEqual(r['nonzero_probe_builds'], 0)
    def test_reject_unsupported_version(self):
        with self.assertRaises(ValueError): summarize(HEADER + event('A', 0, 'try_compile-v2'))
    def test_reject_ambiguous_build(self):
        with self.assertRaises(ValueError): summarize(HEADER + event('A', 0) + '      exitCode: 2\n')
    def test_reject_multiple_documents(self):
        with self.assertRaises(ValueError): summarize(HEADER + event('A', 0) + HEADER + event('B', 0))
    def test_no_relevant_events(self):
        with self.assertRaises(ValueError): summarize(HEADER + '  -\n    kind: "message-v1"\n')


if __name__ == '__main__': unittest.main()
