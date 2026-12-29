#!/usr/bin/env python3
"""Offline negative controls for the historical unsigned setup build only."""
import argparse
import copy
import json
from pathlib import Path
import runpy
import struct
import tempfile

ROOT = Path(__file__).resolve().parent
B=runpy.run_path(str(ROOT/'build-native-setup-pilot.py'))
T=runpy.run_path(str(ROOT/'test-native-setup-pilot.py'))


def reject(call):
    try:
        call()
    except (ValueError,TypeError,KeyError,struct.error):
        return
    raise AssertionError('negative setup control unexpectedly accepted')


def main():
    p=argparse.ArgumentParser()
    p.add_argument('--builds',type=Path,required=True)
    a=p.parse_args()
    report=json.loads((a.builds/'setup-build-report.json').read_text())
    with tempfile.TemporaryDirectory() as d:
        for pin in report['candidates']:
            exe=a.builds/pin['setup_file']
            data=exe.read_bytes()
            T['verify_setup'](exe,pin)
            assert B['pe_manifest'](data)==pin['pe']
            altered=bytearray(data);altered[-1]^=1
            changed=Path(d)/exe.name
            changed.write_bytes(altered)
            reject(lambda:T['verify_setup'](changed,pin))
            for key,value in [('binary_sha256','0'*64),('candidate_id','wrong'),('setup_sha256','0'*64)]:
                wrong=copy.deepcopy(pin);wrong[key]=value
                reject(lambda:T['verify_setup'](exe,wrong))
            xml=data.replace(b'asInvoker',b'admin____',1)
            assert xml!=data
            reject(lambda:B['pe_manifest'](xml))
            bad=bytearray(data);pe=struct.unpack_from('<I',bad,60)[0]
            struct.pack_into('<H',bad,pe+4,0x14c)
            reject(lambda:B['pe_manifest'](bad))
            bad=bytearray(data);struct.pack_into('<II',bad,pe+24+112+32,1024,256)
            reject(lambda:B['pe_manifest'](bad))
    print('Two exact setup payloads and 14 negative artifact/manifest controls passed; no native execution.')


if __name__=='__main__':
    main()
