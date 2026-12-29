#!/usr/bin/env python3
"""Build two historical unsigned native Windows CPU setup prototypes on Linux.

Packaging/test tooling only; no release, signing, native rebuild, user data,
remote install, or arbitrary payload. Tool and four public CI inputs are pinned.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parent
PKG = runpy.run_path(str(ROOT / 'windows-runtime-package.py'))
OLD = runpy.run_path(str(ROOT / 'test-native-windows-transition.py'))
SOURCE = ROOT.parent / 'packaging/windows/setup-pilot.nsi'
C = {'artifact_id': 18119398276, 'run_id': '52461294032',
     'outer_sha256': 'b03c50dc612e2f9c61dda0d11cda0c8b8c383467d4d1e0bcf590c3ff83b86fee',
     'outer_bytes': 9830815, 'source_sha': '62e343b0dea04443c765a0261a799a780539e8a3',
     'binary_sha256': '3121dc4db1f73a338a5511be02d7d14dd8fdd6ff4acb28a6fef85511f7057b74',
     'pilot_report_sha256': '902db50c940f0c992ef3d861b9f301620137626d2d9b921a2a0722ca3d50adc3'}
C_RUNTIME = {'artifact_id': 18119208426,
             'outer_sha256': '9ec2a381ef66caf2f129c7dddf0b7f12eebf8777df01d6978df63dc85e9fd8f2',
             'outer_bytes': 9465325,
             'archive_sha256': 'aa61c59eb83cbc092a04681764959becfa7d2e11eeb898aabe1ff0fabe639c0c',
             'archive_bytes': 9485301}
# Preserve the historical experiment pins; current pilot uses the exact
# original #104 and #106 Windows runtime bytes, independently CPU-pilot bound.
HISTORICAL_CANDIDATES = ((OLD['B'], OLD['B_RUNTIME']), (C, C_RUNTIME))
D = {'artifact_id': 18175135688, 'run_id': '52589434880',
     'outer_sha256': '676f195977a1bac5a5af251f7b5fd82cb4e2462d19bc34f020716d578eb28246',
     'outer_bytes': 8451792, 'source_sha': '6d4ca555e7d83c177d8e71cd4d19d20cb54ac99a',
     'binary_sha256': 'eb09a7df97cb026fef76c28ad52e3bf2c2a1db2ff030c2b65a58a139bf93b40a',
     'pilot_report_sha256': '70f669e84a28203e0c85c5961bda3ce8a734f1bfcd2b27e79bfea5b1f44ad2e9'}
D_RUNTIME = {'artifact_id': 18175201355,
             'outer_sha256': 'cf31a048cb87fb7c1b968cdc7f9a2774482d2534d2682113d7984417319c7439',
             'outer_bytes': 8128315, 'archive_sha256': '7920988208c68daac8034d5f27d718fccb349d48faf79a8225937f5ebd938a8d',
             'archive_bytes': 8141824}
E = {'artifact_id': 18185631889, 'run_id': '52614594231',
     'outer_sha256': '3bbcc723e789e18ac018f42c7747c44530141cd82ed37e008949524ec16bce71',
     'outer_bytes': 8457315, 'source_sha': 'af49794f76b017cd89be4bf6daa5a2ea6591712c',
     'binary_sha256': 'b5d601d1f5b376fc174ff30b573a3a5a85b3263d703f3836683b9202cfb7d38c',
     'pilot_report_sha256': '85ac43b1adcb09e67338caf0895381cec8553824182ae324ce53ff9dd2e13cdf'}
E_RUNTIME = {'artifact_id': 18185921329,
             'outer_sha256': '224b930541133c5a76f6d0c57c007972a3bee97efe4f55faf6c9eef0a4620781',
             'outer_bytes': 8131963, 'archive_sha256': '80b7b21a643ed986f2e3e41b7ceea96204258445e74925d36e8f8088b4917e4e',
             'archive_bytes': 8144884}
CANDIDATES = ((D, D_RUNTIME), (E, E_RUNTIME))
DEBS = {
    'nsis_3.11-1_amd64.deb': ('pool/main/n/nsis/nsis_3.11-1_amd64.deb', 568816, 'e6eb6ffb70f0df09e95dedb2d2cf55ad3c2679f7c2ae357d0c00cc4c83178690'),
    'nsis-common_3.11-1_all.deb': ('pool/main/n/nsis/nsis-common_3.11-1_all.deb', 1168188, '103a3284c1a5356efa0aba90fdfc391c3cde8e7df8726377cef0f98471584047'),
    '7zip_25.01+dfsg-1~deb13u2_amd64.deb': ('pool/main/7/7zip/7zip_25.01+dfsg-1~deb13u2_amd64.deb', 1573700, 'b2cb210bee3be6a10230b38b8645d71846d19364b157f44fd08e1a54cae1652f'),
}
FILES = (*PKG['PAYLOAD'], PKG['MANIFEST'], PKG['SUMS'], 'NSIS-NOTICES.txt')
ARCHIVE = OLD['ARCHIVE']


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def pe_manifest(data):
    """Read actual RT_MANIFEST resource of the x64 PE, not a string search."""
    need(PKG['pe_x64'](data), 'setup must be x64 PE')
    pe = struct.unpack_from('<I', data, 60)[0]
    count = struct.unpack_from('<H', data, pe + 6)[0]
    optional_len = struct.unpack_from('<H', data, pe + 20)[0]
    opt = pe + 24
    dd = opt + 112
    need(optional_len >= 152, 'PE directories absent')
    res_rva, res_size = struct.unpack_from('<II', data, dd + 16)
    cert_off, cert_size = struct.unpack_from('<II', data, dd + 32)
    need(not cert_off and not cert_size, 'unsigned pilot expected')
    sections = []
    for i in range(count):
        o = opt + optional_len + i * 40
        virtual_size, va, raw_size, ptr = struct.unpack_from('<IIII', data, o + 8)
        sections.append((va, virtual_size, raw_size, ptr))
    def fileoff(rva, size):
        for va, vs, rs, ptr in sections:
            if va <= rva and rva + size <= va + min(vs, rs) and ptr + rva - va + size <= len(data):
                return ptr + rva - va
        raise ValueError('unmapped PE resource')
    res = fileoff(res_rva, res_size)
    def entries(offset):
        need(0 <= offset and offset + 16 <= res_size, 'invalid resource directory')
        named, ids = struct.unpack_from('<HH', data, res + offset + 12)
        n = named + ids
        need(n <= 512 and offset + 16 + 8*n <= res_size, 'invalid resource entries')
        return [struct.unpack_from('<II', data, res+offset+16+8*i) for i in range(n)]
    root = [v for k, v in entries(0) if k == 24]
    need(len(root) == 1 and root[0] & 0x80000000, 'exact manifest type required')
    level = entries(root[0] & 0x7fffffff)
    need(len(level) == 1 and level[0][1] & 0x80000000, 'exact manifest name required')
    langs = entries(level[0][1] & 0x7fffffff)
    need(len(langs) == 1 and not langs[0][1] & 0x80000000, 'exact manifest language required')
    off = langs[0][1]
    need(off + 16 <= res_size, 'manifest data entry outside resource')
    rva, size, _, _ = struct.unpack_from('<IIII', data, res+off)
    need(0 < size <= 16384, 'manifest too large')
    start = fileoff(rva, size)
    xml = ET.fromstring(data[start:start+size].rstrip(b'\0'))
    privileges = [e.attrib for e in xml.iter() if e.tag.endswith('}requestedExecutionLevel')]
    need(privileges == [{'level':'asInvoker','uiAccess':'false'}], 'setup requires ordinary caller privilege')
    return {'machine':'x64', 'execution_level':'asInvoker', 'ui_access':False, 'signed':False}


def build_one(pilot_pin, runtime_pin, inputs, tools, scratch, output):
    candidate_id = pilot_pin['binary_sha256'][:12]
    work = scratch / candidate_id
    work.mkdir()
    pilot = OLD['pilot'](inputs / f"{pilot_pin['artifact_id']}.zip", pilot_pin)
    outer = OLD['exact_zip'](inputs / f"{runtime_pin['artifact_id']}.zip", runtime_pin,
                           {ARCHIVE: runtime_pin['archive_bytes'], ARCHIVE+'.sha256':4096,
                            'runtime-receipt.json':16384})
    raw = outer[ARCHIVE]
    need(sha(raw) == runtime_pin['archive_sha256'], 'wrong inner archive')
    inner = work / ARCHIVE
    inner.write_bytes(raw)
    need(outer[ARCHIVE+'.sha256'].decode('ascii').split() == [runtime_pin['archive_sha256'], ARCHIVE],
         'wrong inner archive checksum')
    payload = work/'payload'
    verification = PKG['verify'](inner, runtime_pin['archive_sha256'], pilot_pin['source_sha'],
                                pilot_pin['run_id'], OLD['VERSION'], pilot_pin['binary_sha256'], payload)
    bound = PKG['bind_pilot'](json.dumps(verification).encode(), pilot['report.json'], pilot_pin['source_sha'],
                            pilot_pin['run_id'], OLD['VERSION'], pilot_pin['binary_sha256'],
                            runtime_pin['archive_sha256'])
    need(bound == PKG['parse_unique'](outer['runtime-receipt.json']), 'wrong bound original receipt')
    need((payload/'burncloud.exe').read_bytes() == pilot['burncloud.exe'], 'runtime and pilot bytes differ')
    notices = b'\n'.join((tools/'usr/share/doc'/n/'copyright').read_bytes() for n in ['nsis','nsis-common'])
    (payload/'NSIS-NOTICES.txt').write_bytes(notices)
    for p in payload.iterdir():
        os.utime(p, (946684800, 946684800))
    target = output / f'burncloud-setup-pilot-{candidate_id}.exe'
    env = {**os.environ, 'NSISDIR':str(tools/'usr/share/nsis'), 'SOURCE_DATE_EPOCH':'946684800'}
    with (work/'build.log').open('wb') as f:
        subprocess.run([str(tools/'usr/bin/makensis'), '-WX','-V3',
                        f'-DPILOT_ID={candidate_id}', f"-DPILOT_VERSION={OLD['VERSION']}",
                        f'-DPAYLOAD={payload}', f'-DOUTPUT={target}', str(SOURCE)],
                       check=True, env=env, stdout=f, stderr=subprocess.STDOUT, timeout=60)
    setup = target.read_bytes()
    manifest = pe_manifest(setup)
    seven = tools/'usr/lib/7zip/7z'
    listing = subprocess.check_output([str(seven),'l','-slt',str(target)], text=True, timeout=30)
    members = [x[7:] for x in listing.split('----------\n',1)[1].splitlines() if x.startswith('Path = ')]
    expected = {*FILES, '$PLUGINSDIR/System.dll'}
    need(len(members)==len(expected) and set(members)==expected, 'unexpected installer extraction members')
    extracted = work/'extracted'
    extracted.mkdir()
    subprocess.run([str(seven),'x','-y',f'-o{extracted}',str(target)],check=True,
                   stdout=subprocess.DEVNULL,timeout=30)
    for name in FILES:
        need(PKG['regular'](extracted/name, 128*1024**2) and
             (extracted/name).read_bytes()==(payload/name).read_bytes(), 'installer payload bytes differ')
    plugin = extracted/'$PLUGINSDIR/System.dll'
    need(plugin.read_bytes()==(tools/'usr/share/nsis/Plugins/amd64-unicode/System.dll').read_bytes(),
         'unexpected installer System plugin')
    return {'candidate_id':candidate_id,'source_sha':pilot_pin['source_sha'],'ci_run_id':pilot_pin['run_id'],
            'model_scope':'historical native Windows CPU portable, not signed release',
            'binary_sha256':pilot_pin['binary_sha256'],'runtime_archive_sha256':runtime_pin['archive_sha256'],
            'setup_file':target.name,'setup_bytes':len(setup),'setup_sha256':sha(setup),
            'pe':manifest,'payload_sha256':{n:sha((payload/n).read_bytes()) for n in FILES},
            'system_plugin_sha256':sha(plugin.read_bytes()),'installer_runtime_verified':False}


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--inputs',type=Path,required=True)
    ap.add_argument('--debs',type=Path,required=True)
    ap.add_argument('--output',type=Path,required=True)
    a=ap.parse_args()
    a.output=a.output.resolve()
    a.output.mkdir(parents=False, exist_ok=False)
    with tempfile.TemporaryDirectory(prefix='setup-pilot-',dir=a.output.parent) as d:
        scratch=Path(d);tools=scratch/'tools';tools.mkdir()
        for name,(_,size,digest) in DEBS.items():
            p=a.debs/name;data=PKG['read_bounded'](p,size)
            need(len(data)==size and sha(data)==digest,'wrong pinned tool package')
            subprocess.run(['dpkg-deb','-x',str(p),str(tools)],check=True,timeout=30)
        version=subprocess.check_output([str(tools/'usr/bin/makensis'),'-VERSION'],
                                        env={**os.environ,'NSISDIR':str(tools/'usr/share/nsis')},text=True).strip()
        need(version=='v3.11-1','unexpected compiler version')
        report={'schema':1,'result':'unsigned-native-setup-pilot-built-and-payload-verified',
                'scope':'Linux cross-package only; no install, signature, actual Windows execution or release evidence',
                'source_script_sha256':sha(SOURCE.read_bytes()),'compiler':version,
                'tool_packages':{n: h for n,(_,_,h) in DEBS.items()},
                'candidates':[build_one(p,r,a.inputs,tools,scratch,a.output) for p,r in CANDIDATES]}
        (a.output/'setup-build-report.json').write_text(json.dumps(report,indent=2)+'\n')
        print(json.dumps(report,indent=2))


if __name__=='__main__':
    main()
