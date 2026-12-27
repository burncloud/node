"""Offline identity and screenshot failure controls for the Windows UI gate."""
import copy
import hashlib
from pathlib import Path
import runpy
import struct
import tempfile
import unittest

M = runpy.run_path(str(Path(__file__).with_name('test-native-windows-ui.py')))
SOURCE = 'a' * 40
BINARY = 'b' * 64
RUN = '123'
GOOD = {'source_sha': SOURCE, 'binary_sha256': BINARY, 'result': 'pass', 'os': 'windows',
        'version': '0.3.2', 'weights_verified': True, 'cpu_placement': True,
        'explicit_gpu_rejected': True, 'ui_http': True, 'disabled_share_refused': True,
        'windows_sharing_refused': True, 'embedding_dimensions': 384, 'chat_tokens': 12}


class Controls(unittest.TestCase):
    def test_identity(self):
        self.assertEqual(M['identity'](GOOD, SOURCE, BINARY, RUN)['ci_run_id'], RUN)

    def test_false_native_pass(self):
        for k, v in [('source_sha', 'c'*40), ('binary_sha256', 'd'*64), ('os', 'linux'),
                     ('result', 'fail'), ('version', 'x'), ('weights_verified', False),
                     ('embedding_dimensions', 383), ('chat_tokens', True), ('ui_http', False)]:
            bad = dict(GOOD, **{k: v})
            with self.subTest(k=k), self.assertRaises(ValueError):
                M['identity'](bad, SOURCE, BINARY, RUN)

    def test_invalid_run(self):
        with self.assertRaises(ValueError):
            M['identity'](GOOD, SOURCE, BINARY, '0')

    def test_screenshot_controls(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rows = []
            for name, (w, h) in M['CAPTURES'].items():
                # Synthetic header used only for offline counterexample testing.
                body = b'\x89PNG\r\n\x1a\n' + struct.pack('>I', 13) + b'IHDR' + struct.pack('>II', w, h)
                (root/name).write_bytes(body)
                rows.append({'file': name, 'sha256': hashlib.sha256(body).hexdigest(),
                             'viewport': {'width': w, 'height': h}})
            M['validate_captures']({'screenshots': rows}, root)
            extra = root / 'unreported.txt'
            extra.write_bytes(b'synthetic unwanted file')
            with self.assertRaises(ValueError):
                M['validate_captures']({'screenshots': rows}, root)
            extra.unlink()
            for mode in ('duplicate', 'hash', 'viewport', 'missing'):
                bad = copy.deepcopy(rows)
                if mode == 'duplicate': bad[1] = bad[0]
                elif mode == 'hash': bad[0]['sha256'] = '0'*64
                elif mode == 'viewport': bad[0]['viewport']['width'] = 999
                else: bad.pop()
                with self.subTest(mode=mode), self.assertRaises(ValueError):
                    M['validate_captures']({'screenshots': bad}, root)
            (root/rows[0]['file']).write_bytes(b'not a screenshot')
            with self.assertRaises(ValueError):
                M['validate_captures']({'screenshots': rows}, root)


if __name__ == '__main__':
    unittest.main()
