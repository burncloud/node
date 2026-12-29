#!/usr/bin/env python3
"""Build two exact unsigned external-engine Windows setup prototype from original native CI.
No inference engine is bundled or compiled. No network activity in the installer.
"""
import argparse
import json
import os
from pathlib import Path
import runpy
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent
BASE = runpy.run_path(str(ROOT / 'build-native-setup-pilot.py'))
PKG, OLD, DEBS, FILES, ARCHIVE = (BASE[k] for k in ('PKG','OLD','DEBS','FILES','ARCHIVE'))
need, sha, pe_manifest = (BASE[k] for k in ('need','sha','pe_manifest'))
SOURCE = ROOT.parent / 'packaging/external-windows/setup-pilot.nsi'
VERSION = '0.3.2'
PILOT = {'artifact_id': 18154502431, 'run_id': '52542563646',
         'outer_sha256': '1d38b4966d3c4875968fe544ad8643a3216a544d0ee6b1aba122928440903465',
         'outer_bytes': 8322651, 'source_sha': '0628c34978331177cb838698196e02aab0bf29f7',
         'binary_sha256': 'a5307b0c00ecd1d8fae3bc1c7d551a47fd0bce82be291ef0055750d156fac13c',
         'pilot_report_sha256': 'd479cbf1617fccd8199a3045306de397840d911349a8a9033d15f0afab6be89b'}
RUNTIME = {'artifact_id': 18154607265,
           'outer_sha256': '393e38d49adeed4f54987d82ad8c81068a1983436bdade8b6db264f3cedb0c15',
           'outer_bytes': 8006621,
           'archive_sha256': '7812b83f90227146f66febcc3314be7137b4727c4250fb809076ae1bc8cf0725',
           'archive_bytes': 8020581}
PREVIOUS_PILOT = {'artifact_id': 18151396520, 'run_id': '52535780883',
                  'outer_sha256': '129c6989a59e2f3935acadf36eaef1e6bead196b1301ca3435ba34e7f63e5cc8',
                  'outer_bytes': 8302596, 'source_sha': '1e8fc0cf85b3b62dcd895ae0ac0b91da80cea418',
                  'binary_sha256': '05e8fb14583215067e4d2ed667b0af29d5ad65e4974fe0bb8bb049d6c8c128c1',
                  'pilot_report_sha256': 'ca121f2df71bb18d00d18f5dec2b01c0ac8420482b2765ed56e70fd72f668452'}
PREVIOUS_RUNTIME = {'artifact_id': 18152220077,
                    'outer_sha256': '0f90c9d1c353927310cd57d2efe492d7e142aa04f16aa6088aacfd00a87cbe5b',
                    'outer_bytes': 7987151,
                    'archive_sha256': 'fa4c2e4850c60f4eef2bd14c495be773ced6348e445192b346cb849538c241dd',
                    'archive_bytes': 8000364}
LAUNCH_ARGS = {PREVIOUS_PILOT['binary_sha256']: ['serve'],
               PILOT['binary_sha256']: ['engine','serve','--backend','cpu']}
SETUP_SHA = {PREVIOUS_PILOT['binary_sha256']:'ba6f23b9095f334b2b82b33fbd958608ff41d90b669edf05bef5913911427e86',
             PILOT['binary_sha256']:'7305a8b67eb1dfd79dc306323e06c7fe36e925d61184ae00eba0730407448366'}
ENGINE = {'kind':'official-llama.cpp', 'tag':'b13799', 'backend':'cpu',
          'bundle_verified':True, 'gpu_device_enumerated':False,
          'executable_sha256':'3505b00b7efecec68f0141e8e0714ee5ed2343e57d59edd15c69028454c958d6',
          'archive_sha256':'39fec3843d82ad1c0ee7adbcadd5e784af62a380630e02a61325ba42fe9a13f5'}
CANDIDATES = ((PREVIOUS_PILOT,PREVIOUS_RUNTIME),(PILOT,RUNTIME))

def build_one(pilot_pin, runtime_pin, inputs, tools, scratch, output):
    candidate_id = pilot_pin['binary_sha256'][:12]
    work = scratch / candidate_id
    work.mkdir()
    pilot = OLD['pilot'](inputs / f"{pilot_pin['artifact_id']}.zip", pilot_pin)
    pilot_report=PKG['parse_unique'](pilot['report.json'])
    need(pilot_report.get('external_engine') == ENGINE, 'missing official external engine pilot evidence')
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
                                pilot_pin['run_id'], VERSION, pilot_pin['binary_sha256'], payload)
    bound = PKG['bind_pilot'](json.dumps(verification).encode(), pilot['report.json'], pilot_pin['source_sha'],
                            pilot_pin['run_id'], VERSION, pilot_pin['binary_sha256'],
                            runtime_pin['archive_sha256'])
    need(bound == PKG['parse_unique'](outer['runtime-receipt.json']), 'wrong bound original receipt')
    need((payload/'burncloud.exe').read_bytes() == pilot['burncloud.exe'], 'runtime and pilot bytes differ')
    notices = b'\n'.join((tools/'usr/share/doc'/n/'copyright').read_bytes() for n in ['nsis','nsis-common'])
    (payload/'NSIS-NOTICES.txt').write_bytes(notices)
    for p in payload.iterdir():
        os.utime(p, (946684800, 946684800))
    target = output / f'burncloud-external-setup-pilot-{candidate_id}.exe'
    env = {**os.environ, 'NSISDIR':str(tools/'usr/share/nsis'), 'SOURCE_DATE_EPOCH':'946684800'}
    with (work/'build.log').open('wb') as f:
        subprocess.run([str(tools/'usr/bin/makensis'), '-WX','-V3',
                        f'-DPILOT_ID={candidate_id}', f"-DPILOT_VERSION={VERSION}",
                        f'-DPAYLOAD={payload}', f'-DOUTPUT={target}', str(SOURCE)],
                       check=True, env=env, stdout=f, stderr=subprocess.STDOUT, timeout=60)
    setup = target.read_bytes()
    need(sha(setup)==SETUP_SHA[pilot_pin['binary_sha256']], 'unexpected deterministic setup bytes')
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
            'model_scope':'official external-engine native Windows CPU portable, unsigned test only',
            'binary_sha256':pilot_pin['binary_sha256'],'runtime_archive_sha256':runtime_pin['archive_sha256'],
            'launch_args':LAUNCH_ARGS[pilot_pin['binary_sha256']],'setup_file':target.name,'setup_bytes':len(setup),'setup_sha256':sha(setup),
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
        report={'schema':1,'result':'unsigned-external-engine-setup-pilot-built-and-payload-verified',
                'scope':'Linux cross-package of two different same-semver binaries only; no bundled inference engine, Windows execution, signature or release evidence',
                'source_script_sha256':sha(SOURCE.read_bytes()),'compiler':version,'external_engine':ENGINE,
                'tool_packages':{n: h for n,(_,_,h) in DEBS.items()},
                'candidates':[build_one(p,r,a.inputs,tools,scratch,a.output) for p,r in CANDIDATES]}
        (a.output/'setup-build-report.json').write_text(json.dumps(report,indent=2)+'\n')
        print(json.dumps(report,indent=2))


if __name__=='__main__':
    main()
