#!/usr/bin/env python3
"""Offline controls for the read-only policy diagnostic and sanitized log summary."""
import runpy, sys, types
from pathlib import Path
m=runpy.run_path(str(Path(__file__).parent/'test-native-preview-install.py'))
keys=m['POLICY_KEYS']
empty={k:None for k in keys}
snapshot=lambda a,b:{'machine':{**empty,**a},'user':{**empty,**b}}
assert m['policy_block'](snapshot({},{})) is None
assert m['policy_block'](snapshot({'DisableMSI':0},{'DisableMSI':0})) is None
for name,value in [('DisableMSI',1),('DisableMSI',2),('DisableUserInstalls',1),('DisableRollback',1),('AlwaysInstallElevated',1)]:
 for side in ('machine','user'):
  test=snapshot({name:value} if side=='machine' else {},{name:value} if side=='user' else {})
  assert m['policy_block'](test).startswith(side+'-'+name)
# Simulate exactly the allowlisted read-only registry APIs. No writes exist.
calls=[]
class Key:
 def __init__(self,hive):self.hive=hive
 def __enter__(self):return self
 def __exit__(self,*a):pass
fake=types.SimpleNamespace(HKEY_LOCAL_MACHINE=1,HKEY_CURRENT_USER=2,KEY_READ=4,KEY_WOW64_64KEY=8,REG_DWORD=4)
def op(hive,path,unused,access):
 assert path==r'Software\Policies\Microsoft\Windows\Installer' and unused==0 and access==12
 calls.append(hive);return Key(hive)
def q(k,n):
 assert n in keys
 if k.hive==1 and n=='DisableMSI':return 1,4
 raise FileNotFoundError()
fake.OpenKey=op;fake.QueryValueEx=q
original=sys.modules.get('winreg')
try:
 sys.modules['winreg']=fake
 assert m['read_installer_policy']()==snapshot({'DisableMSI':1},{})
 assert calls==[1,2]
finally:
 if original is None:del sys.modules['winreg']
 else:sys.modules['winreg']=original
# Raw diagnostic contains a synthetic private-looking string that must not survive.
line="""MSI (s) Machine policy value 'DisableMsi' is 1
MSI (c) User policy value 'AlwaysInstallElevated' is 0
MSI (s) MainEngineThread is returning 1625
Action ended 12:00:00: RemoveExistingProducts. Return value 1.
PREVIEW_INTENTIONAL_FAILURE
C:\\Users\\test\\private-example.txt secret-looking-placeholder
"""
for enc in ('utf-8','utf-16'):
 result=m['log_summary'](line.encode(enc))
 assert result['reported_policies']=={'machine.disablemsi':1,'user.alwaysinstallelevated':0}
 assert result['policy_rejected_marker'] and result['remove_action_success'] and result['intentional_failure_marker']
 assert 'secret-looking' not in str(result) and 'private-example' not in str(result)
clean=m['log_summary'](b'ordinary log, no failure');assert not clean['policy_rejected_marker'] and not clean['remove_action_success'] and not clean['intentional_failure_marker']
assert m['log_summary'](b'Application blocked by software restriction policy')['software_restriction_marker']
print('12 policy allow/block cases, targeted registry mock, UTF-8/UTF-16 sanitized log and two marker controls passed.')
