#!/usr/bin/env python3
"""Package the exact previously-tested portable Windows runtime, never build or sign it."""
import argparse
import json
import os
from pathlib import Path
import runpy
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent
BASE = runpy.run_path(str(ROOT / 'build-native-setup-pilot.py'))
PKG, DEBS, FILES, need, sha, pe_manifest = (
    BASE[k] for k in ('PKG', 'DEBS', 'FILES', 'need', 'sha', 'pe_manifest'))
TEMPLATE = ROOT.parent / 'packaging/external-windows/setup-pilot.nsi'
TEMPLATE_SHA = '5bc63c53b35d44d8b426d3166c7240221a4eda518414f69a668a290647a81958'
DERIVED_SHA = 'ed789099b210f8db3f3843b88ab47237400cbcc4bee690f324e1dfdb2696b350'
CANDIDATE = 'c1dc92d6cf3c'
SETUP_SHA = '4da10cd4d19bdb8eb453855c9e637ae094dfa3149bf2b7b1c4637f7d017d5c08'
SETUP_BYTES = 8417463
EXPECTED = {
    'burncloud.exe':'c1dc92d6cf3cf2924ba03f6ce18b19316d8e872ff2ff85df206acd2916fe9d0c',
    'README.txt':'d372a7209dd4f3f4b95dbe30d37e89327ca3026987e1cd3ae2371ff46f745907',
    'THIRD-PARTY-NOTICES.txt':'f1112ddd1c2aee3dd0b963ff958a2aef08ee092052f866dce486b2e4cf52e02b',
    'WINDOWS-THIRD-PARTY-NOTICES.txt':'bf433405eaa8a64ea23a017f7d2e0c08109ffee2914044c5b970000828825566',
    'runtime-manifest.json':'a1aaa45135adac18bb737949a520a134b4dca5250b377bc9b3d58cb484d6462c',
    'SHA256SUMS':'3b7d3fb54a9b606cbdb3709575a7ff2640163485517501257bf350ad5d506ea5',
    'NSIS-NOTICES.txt':'4201cfcc4e67594bdb0fafca2b90d74367a3076aac820bc1226247a9d59eb1db',
}
OLD_GUARD = b'''!if "${PILOT_ID}" == "05e8fb145832"
  !define PILOT_LAUNCH "serve"
!else if "${PILOT_ID}" == "a5307b0c00ec"
  !define PILOT_LAUNCH "engine serve --backend cpu"
!else
  !error "Unknown exact external engine setup pilot candidate"
!endif'''
NEW_GUARD = b'''!if "${PILOT_ID}" == "c1dc92d6cf3c"
  !define PILOT_LAUNCH "serve"
!else
  !error "Unknown exact external engine setup pilot candidate"
!endif'''


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    for name in ('payload', 'debs', 'output'):
        ap.add_argument('--'+name, type=Path, required=True)
    a = ap.parse_args()
    source = TEMPLATE.read_bytes()
    need(sha(source) == TEMPLATE_SHA and source.count(OLD_GUARD) == 1, 'historical template changed')
    derived = source.replace(OLD_GUARD, NEW_GUARD)
    need(sha(derived) == DERIVED_SHA, 'unexpected derived template')
    need({p.name for p in a.payload.iterdir()} == set(EXPECTED)-{'NSIS-NOTICES.txt'}, 'exact six-file runtime required')
    a.output = a.output.resolve()
    need(not a.output.exists(), 'setup output already exists')
    with tempfile.TemporaryDirectory(prefix='next-start-setup-', dir=a.output.parent) as d:
        work = Path(d)
        tools, payload, extracted = [work/n for n in ('tools','payload','extracted')]
        for p in (tools, payload, extracted):
            p.mkdir()
        for name, (_, size, digest) in DEBS.items():
            p = a.debs/name
            data = PKG['read_bounded'](p, size)
            need(len(data) == size and sha(data) == digest, 'wrong exact compiler package')
            subprocess.run(['dpkg-deb','-x',str(p),str(tools)],check=True,timeout=30)
        for name, digest in EXPECTED.items():
            if name == 'NSIS-NOTICES.txt':
                data = b'\n'.join((tools/'usr/share/doc'/n/'copyright').read_bytes()
                                  for n in ('nsis','nsis-common'))
            else:
                data = PKG['read_bounded'](a.payload/name, 128*1024**2)
            need(sha(data) == digest, 'unexpected runtime payload digest')
            p = payload/name
            p.write_bytes(data)
            os.utime(p, (946684800,946684800))
        script = work/'next-start-setup-pilot.nsi'
        script.write_bytes(derived)
        env = {**os.environ,'NSISDIR':str(tools/'usr/share/nsis'),'SOURCE_DATE_EPOCH':'946684800'}
        exe = tools/'usr/bin/makensis'
        version = subprocess.check_output([str(exe),'-VERSION'],env=env,text=True).strip()
        need(version == 'v3.11-1', 'unexpected compiler version')
        staged = work/f'burncloud-next-start-setup-pilot-{CANDIDATE}.exe'
        subprocess.run([str(exe),'-WX','-V1',f'-DPILOT_ID={CANDIDATE}','-DPILOT_VERSION=0.3.2',
                        f'-DPAYLOAD={payload}',f'-DOUTPUT={staged}',str(script)],env=env,check=True,timeout=60)
        data = staged.read_bytes()
        need(len(data) == SETUP_BYTES and sha(data) == SETUP_SHA, 'unexpected deterministic setup identity')
        manifest = pe_manifest(data)
        seven = tools/'usr/lib/7zip/7z'
        listing = subprocess.check_output([str(seven),'l','-slt',str(staged)],text=True,timeout=30)
        members = [x[7:] for x in listing.split('----------\n',1)[1].splitlines() if x.startswith('Path = ')]
        expected = {*FILES,'$PLUGINSDIR/System.dll'}
        need(len(members) == len(expected) and set(members) == expected, 'unexpected installer extraction members')
        subprocess.run([str(seven),'x','-y',f'-o{extracted}',str(staged)],check=True,
                       stdout=subprocess.DEVNULL,timeout=30)
        for name in FILES:
            need(PKG['regular'](extracted/name,128*1024**2)
                 and (extracted/name).read_bytes() == (payload/name).read_bytes(), 'installer changed payload bytes')
        plugin = extracted/'$PLUGINSDIR/System.dll'
        need(plugin.read_bytes() == (tools/'usr/share/nsis/Plugins/amd64-unicode/System.dll').read_bytes(),
             'unexpected installer plugin')
        report = {'result':'unsigned-next-start-setup-pilot-built-and-payload-verified',
                  'scope':'test-only cross-packaging, not Windows execution, signature or release',
                  'setup_file':staged.name,'setup_bytes':len(data),'setup_sha256':sha(data),
                  'candidate_id':CANDIDATE,'launch_args':['serve'],'pe':manifest,
                  'compiler':version,'template_sha256':TEMPLATE_SHA,'derived_sha256':DERIVED_SHA,
                  'payload_sha256':EXPECTED,'system_plugin_sha256':sha(plugin.read_bytes()),
                  'installer_runtime_verified':False}
        a.output.mkdir(exist_ok=False)
        (a.output/staged.name).write_bytes(data)
        (a.output/'setup-build-report.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
        print(json.dumps(report,indent=2))


if __name__ == '__main__':
    main()
