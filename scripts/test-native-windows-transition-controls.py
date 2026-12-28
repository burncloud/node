#!/usr/bin/env python3
"""Offline controls for historical Windows transition inputs. Never executes a PE."""
import argparse
from pathlib import Path
import os
import runpy
import tempfile
import unittest
from unittest import mock

M = runpy.run_path(str(Path(__file__).with_name('test-native-windows-transition.py')))


class Controls(unittest.TestCase):
    artifacts = None

    def test_verified_distinct_exact_originals_and_corrupted_slot(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            a, b = M['prepare'](*self.artifacts, root)
            self.assertNotEqual(M['BASE']['file_sha'](a/'burncloud.exe'), M['BASE']['file_sha'](b/'burncloud.exe'))
            self.assertEqual(M['BASE']['file_sha'](a/'burncloud.exe'), M['A']['binary_sha256'])
            self.assertEqual(M['BASE']['file_sha'](b/'burncloud.exe'), M['B']['binary_sha256'])
            self.assertTrue(M['reject_corrupt_slot'](b, root))
            self.assertEqual(M['BASE']['file_sha'](b/'burncloud.exe'), M['B']['binary_sha256'])
            self.assertNotEqual(M['BASE']['file_sha'](root/'rejected B'/'burncloud.exe'), M['B']['binary_sha256'])

    def test_wrong_and_mutated_original_rejected(self):
        a, b, bp = self.artifacts
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)/'mutated.zip'; raw = bytearray(a.read_bytes()); raw[100] ^= 1; p.write_bytes(raw)
            with self.assertRaises(ValueError):M['pilot'](p, M['A'])
            with self.assertRaises(ValueError):M['pilot'](bp, M['A'])
            with self.assertRaises(ValueError):M['prepare'](a, bp, b, Path(td))

    def test_scoped_tree_byte_mutation_and_hardlink_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td); p=root/'synthetic'; p.write_bytes(b'a')
            before=M['safe_tree'](root); p.write_bytes(b'b'); self.assertNotEqual(M['safe_tree'](root),before)
            os.link(p,root/'second');
            with self.assertRaises(ValueError):M['safe_tree'](root)

    def test_expected_sid_bound_to_actual_whoami(self):
        sid='S-1-5-21-123-456-789-101'
        root=str(Path(tempfile.gettempdir()).resolve())
        with mock.patch.dict(os.environ, {'SystemRoot':root}), mock.patch.object(
                M['subprocess'],'check_output',return_value=f'"test-account","{sid}"'.encode()) as call:
            self.assertEqual(M['verify_expected_sid'](sid),sid)
            self.assertTrue(str(call.call_args.args[0][0]).endswith('whoami.exe'))
            self.assertEqual(call.call_args.args[0][1:], ['/user','/fo','csv','/nh'])

    def test_wrong_missing_and_duplicate_sid_fail_closed(self):
        sid='S-1-5-21-123-456-789-101'
        root=str(Path(tempfile.gettempdir()).resolve())
        with mock.patch.dict(os.environ, {'SystemRoot':root}):
            for result in (b'S-1-5-21-123-456-789-102', b'', (sid+' '+sid).encode()):
                with mock.patch.object(M['subprocess'],'check_output',return_value=result):
                    with self.assertRaises(ValueError):M['verify_expected_sid'](sid)
            with mock.patch.object(M['subprocess'],'check_output') as call:
                with self.assertRaises(ValueError):M['verify_expected_sid']('S-1-5-32-544')
                call.assert_not_called()

    @unittest.skipUnless(os.name != 'nt','non-Windows refusal test')
    def test_non_windows_refused_before_execution(self):
        with self.assertRaises(ValueError):M['native_ordinary_user']()

if __name__=='__main__':
    q=argparse.ArgumentParser(description=__doc__)
    q.add_argument('--old-pilot',type=Path,required=True);q.add_argument('--new-runtime',type=Path,required=True);q.add_argument('--new-pilot',type=Path,required=True);a=q.parse_args()
    Controls.artifacts=(a.old_pilot,a.new_runtime,a.new_pilot)
    unittest.main(argv=[__file__],verbosity=2)
