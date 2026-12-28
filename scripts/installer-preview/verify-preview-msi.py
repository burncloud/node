#!/usr/bin/env python3
"""Audit exact MSI tables and extracted payload; not Windows execution proof."""
import argparse, csv, hashlib, io, json, re, subprocess, tempfile
from pathlib import Path

def need(condition, what):
    if not condition: raise ValueError(what)
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def run(*args):return subprocess.check_output(args,text=True)
def rows(tool,msi,t):
    raw=run(str(tool/'msiinfo'),'export',str(msi),t)
    lines=list(csv.reader(io.StringIO(raw),delimiter='\t'))
    return [dict(zip(lines[0],r,strict=True)) for r in lines[3:]]
def one(values,what):
    need(len(values)==1,what);return values[0]
def verify(tool,msi,expected):
    sm=run(str(tool/'msiinfo'),'suminfo',str(msi))
    need('Template: x64;1033' in sm and 'Version: 500 ' in sm,'wrong native processor/installer')
    # Word Count summary flags 2=compressed, 8=non-elevated.
    m=re.search(r'^Source: (\d+) ',sm,re.M);need(m and int(m[1])==10,'not compressed non-elevated package')
    p={r['Property']:r['Value'] for r in rows(tool,msi,'Property')}
    need(p['ProductCode'].strip('{}').upper()==expected['product_code'] and p['UpgradeCode'].strip('{}').upper()==expected['upgrade_code'],'wrong test identity')
    need(p['ProductVersion']==expected['msi_preview_version'] and 'TEST ONLY' in p['ProductName'],'not explicit test version')
    need(not any(k in p for k in ('ALLUSERS','DISABLEROLLBACK','MSIINSTALLPERUSER','REBOOT','REINSTALLMODE')),'unsafe system/rollback override')
    need(set(p['SecureCustomProperties'].split(';'))=={'PREVIEW_OLD','PREVIEW_NEWER_OR_SAME'},'unexpected secure properties')
    dirs={r['Directory']:(r['Directory_Parent'],r['DefaultDir']) for r in rows(tool,msi,'Directory')}
    need(dirs=={'TARGETDIR':('','SourceDir'),'LocalAppDataFolder':('TARGETDIR','.'),'ProgramMenuFolder':('TARGETDIR','.'),
         'INSTALLFOLDER':('LocalAppDataFolder','BurnCloud Node Installer Preview'),
         'PREVIEWMENU':('ProgramMenuFolder','BurnCloud Node Installer Preview')},'unexpected install location')
    seq={r['Action']:int(r['Sequence']) for r in rows(tool,msi,'InstallExecuteSequence')}
    need(seq['InstallInitialize']<seq['RemoveExistingProducts']<seq['ProcessComponents']<seq['InstallFinalize'],'upgrade removal outside rollback transaction')
    need(seq['FindRelatedProducts']<seq['LaunchConditions']<seq['InstallInitialize'],'late version detection')
    need(not set(seq)&{'DisableRollback','ForceReboot','ScheduleReboot','InstallServices','StartServices','WriteEnvironmentStrings','SelfRegModules'},'unexpected action')
    upgrades={r['ActionProperty']:r for r in rows(tool,msi,'Upgrade')}
    need(set(upgrades)=={'PREVIEW_OLD','PREVIEW_NEWER_OR_SAME'},'wrong upgrade rows')
    old,new=upgrades['PREVIEW_OLD'],upgrades['PREVIEW_NEWER_OR_SAME']
    need(all(v['UpgradeCode'].strip('{}').upper()==expected['upgrade_code'] for v in (old,new)),'wrong upgrade family')
    need(old['VersionMin']=='' and old['VersionMax']==expected['msi_preview_version'] and (int(old['Attributes'])&512)==0 and int(old['Attributes'])&2==0,'older-only removal required')
    need(new['VersionMin']==expected['msi_preview_version'] and new['VersionMax']=='' and int(new['Attributes'])&258==258,'same/newer detection required')
    need(one(rows(tool,msi,'LaunchCondition'),'wrong launch conditions')['Condition']=='Installed OR NOT PREVIEW_NEWER_OR_SAME','downgrade protection missing')
    comps={r['Component']:r for r in rows(tool,msi,'Component')}
    regs={r['Registry']:r for r in rows(tool,msi,'Registry')}
    need(len(comps)==len(regs)==8,'wrong components/markers')
    for name,c in comps.items():
        r=regs[c['KeyPath']]
        need(int(c['Attributes'])==260 and r['Root']=='1' and r['Key']==r'Software\BurnCloud\NodeInstallerPreview' and r['Component_']==name and r['Value']=='#1','non-private component registry')
    files=rows(tool,msi,'File')
    need(len(files)==6 and {r['FileName'] for r in files}==set(expected['payload_sha256']),'wrong payload table')
    need(all(comps[r['Component_']]['Directory_']=='INSTALLFOLDER' for r in files),'file outside program directory')
    shortcuts=rows(tool,msi,'Shortcut')
    s=one(shortcuts,'wrong shortcut count');need(s['Directory_']=='PREVIEWMENU' and s['Target']=='[#NodeExe]' and s['Arguments']=='serve' and s['WkDir']=='INSTALLFOLDER','unexpected execution shortcut')
    removals=rows(tool,msi,'RemoveFile')
    need(len(removals)==2 and {r['DirProperty'] for r in removals}=={'INSTALLFOLDER','PREVIEWMENU'} and all(r['FileName']=='' and r['InstallMode']=='2' for r in removals),'wildcard or external deletion')
    for table in ('CustomAction','ServiceInstall','ServiceControl','Environment','IniFile','RemoveIniFile','Binary','AppSearch'):
        need(not rows(tool,msi,table),'unexpected rows: '+table)
    media=one(rows(tool,msi,'Media'),'wrong media count')
    need(media['LastSequence']=='6' and media['Cabinet'].startswith('#') and not media['Source'],'external cabinet')
    with tempfile.TemporaryDirectory(prefix='msi-preview-audit-') as td:
        run(str(tool/'msiextract'),'-C',td,str(msi.resolve()))
        base=Path(td)/'BurnCloud Node Installer Preview'
        need({p.name for p in Path(td).iterdir()}=={base.name} and {p.name for p in base.iterdir()}==set(expected['payload_sha256']),'unexpected extracted layout')
        for f,s in expected['payload_sha256'].items():need(sha(base/f)==s,'extracted payload mismatch: '+f)
    return {'result':'offline-msi-layout-pass','source_sha':expected['source_sha'],'binary_sha256':expected['binary_sha256'],
       'msi_sha256':sha(msi),'msi_bytes':msi.stat().st_size,'payload_files':6,'scope':'unsigned test-only MSI table audit; no actual Windows install, upgrade/rollback or release approval'}
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--tools',type=Path,required=True);p.add_argument('--msi',type=Path,required=True);p.add_argument('--expected',type=Path,required=True);a=p.parse_args()
    print(json.dumps(verify(a.tools,a.msi,json.loads(a.expected.read_text())),indent=2))
