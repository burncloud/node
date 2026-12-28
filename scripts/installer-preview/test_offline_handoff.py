#!/usr/bin/env python3
"""Boundary tests against the exact actual locally generated MSI pair."""
import argparse, hashlib, json, runpy, tempfile, zipfile
from pathlib import Path
H=Path(__file__).resolve().parent
m=runpy.run_path(str(H/'fetch_and_verify.py'))
t=runpy.run_path(str(H/'test-native-preview-install.py'))
p=argparse.ArgumentParser();p.add_argument('--pair-dir',type=Path,required=True);a=p.parse_args()
source='9fa3b8631ab045066d0e863976976b0c1f511207'
files={p.name:p.read_bytes() for p in a.pair_dir.iterdir()}
assert set(files)==m['PAIR_FILES']
def sha(b):return hashlib.sha256(b).hexdigest()
with tempfile.TemporaryDirectory() as td:
 r=Path(td)
 def make_zip(name,entries):
  p=r/(name+'.zip')
  with zipfile.ZipFile(p,'w',compression=zipfile.ZIP_STORED) as z:
   for n,b in entries.items(): z.writestr(n,b)
  return p
 def reject(name,entries,phrase):
  try:m['unpack_pair'](make_zip(name,entries),r/(name+'-out'),source)
  except ValueError as e:assert phrase in str(e),(name,str(e))
  else:raise AssertionError(name+' accepted')
 original=make_zip('actual-pair',files);verified=m['unpack_pair'](original,r/'exact',source)
 assert verified['result']=='pair-handoff-verified' and set(verified['files'])==set(files)
 reject('extra-path',{**files,'../extra':b'x'},'unexpected pair original set')
 reject('missing',{k:v for k,v in files.items() if k!='B-pin.json'},'unexpected pair original set')
 changed={**files,'A-preview.msi':files['A-preview.msi']+b'x'}
 reject('modified-msi',changed,'pair member hash mismatch')
 # Consistent malicious rehash of metadata cannot replace pinned original source/binary.
 pin=json.loads(files['A-pin.json']);pin['source_sha']='0'*40
 updated={**files,'A-pin.json':json.dumps(pin).encode()}
 receipt=json.loads(files['pair-verification.json']);receipt['files']['A-pin.json']=sha(updated['A-pin.json'])
 updated['pair-verification.json']=json.dumps(receipt).encode()
 reject('rehash-wrong-source',updated,'wrong expected preview candidate')
 # A replacement of deliberate failure specimen with the clean MSI is invalid.
 bad={**files,'B-preview-intentional-failure.msi':files['B-preview.msi']}
 pin=json.loads(files['B-failed-pin.json']);pin['msi_sha256']=sha(bad['B-preview-intentional-failure.msi'])
 bad['B-failed-pin.json']=json.dumps(pin).encode()
 receipt=json.loads(files['pair-verification.json'])
 for n in ['B-preview-intentional-failure.msi','B-failed-pin.json']:receipt['files'][n]=sha(bad[n])
 bad['pair-verification.json']=json.dumps(receipt).encode()
 reject('failure-substitution',bad,'wrong intentional-failure pin')
 pin=t['parse_pin'](r/'exact/A-pin.json');t['check_package'](r/'exact/A-preview.msi',pin)
 home=r/'bcm0123456789ab';sid='S-1-5-21-1-2-3-4'
 t['path_identity'](sid,home,home/'AppData'/'Local',home/'AppData'/'Roaming',home.name)
 for params in [(sid,home,home/'AppData'/'Local',home/'AppData'/'Roaming','otheruser'),
                (sid,home,home/'elsewhere',home/'AppData'/'Roaming',home.name)]:
  try:t['path_identity'](*params)
  except ValueError:pass
  else:raise AssertionError('non-synthetic profile accepted')
 print('Real pair handoff positive and 5 archive/pin negatives, synthetic profile positive and two negatives passed.')
