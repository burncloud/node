#!/usr/bin/env python3
"""Offline package/receipt negative controls; never execute a setup on Linux."""
import argparse
import copy
import json
from pathlib import Path
import runpy
import tempfile
import unittest

T=runpy.run_path(str(Path(__file__).resolve().with_name('test-external-windows-setup-pilot.py')))


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--builds',type=Path,required=True)
    a=ap.parse_args()
    p=json.loads((a.builds/'setup-build-report.json').read_text())['candidates'][0]
    setup=a.builds/p['setup_file']
    verify=T['verify_setup']

    class Controls(unittest.TestCase):
        def test_exact_bytes(self):
            verify(setup,p)

        def test_same_name_modified_setup(self):
            with tempfile.TemporaryDirectory() as d:
                f=Path(d)/setup.name
                data=bytearray(setup.read_bytes());data[-1]^=1;f.write_bytes(data)
                with self.assertRaises(ValueError):
                    verify(f,p)

        def test_false_signature(self):
            bad=copy.deepcopy(p);bad['pe']['signed']=True
            with self.assertRaises(ValueError):
                verify(setup,bad)

        def test_wrong_node_binary(self):
            bad=copy.deepcopy(p);bad['binary_sha256']='0'*64
            with self.assertRaises(ValueError):
                verify(setup,bad)

        def test_unexpected_engine_payload(self):
            bad=copy.deepcopy(p);bad['payload_sha256']['llama-server.exe']='0'*64
            with self.assertRaises(ValueError):
                verify(setup,bad)

        def test_fake_runtime_pass(self):
            bad=copy.deepcopy(p);bad['installer_runtime_verified']=True
            with self.assertRaises(ValueError):
                verify(setup,bad)

    suite=unittest.defaultTestLoader.loadTestsFromTestCase(Controls)
    if not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful():
        raise SystemExit(1)


if __name__=='__main__':
    main()
