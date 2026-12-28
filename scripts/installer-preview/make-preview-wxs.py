#!/usr/bin/env python3
"""Offline installer experiment; not a distribution or signing tool."""
import argparse, hashlib, json, re, uuid, zipfile
from pathlib import Path
import xml.etree.ElementTree as ET

NS = 'http://schemas.microsoft.com/wix/2006/wi'
ET.register_namespace('', NS)
NAMESPACE = uuid.UUID('e0a0af3e-1994-42d5-8d7d-56dc37d43d89')
PAYLOAD = ('burncloud.exe','README.txt','SHA256SUMS','THIRD-PARTY-NOTICES.txt',
           'WINDOWS-THIRD-PARTY-NOTICES.txt','runtime-manifest.json')
TEST_PRODUCT = 'BurnCloud Node Installer Preview (TEST ONLY)'
REGISTRY = r'Software\BurnCloud\NodeInstallerPreview'
def tag(n): return '{'+NS+'}'+n
def el(parent, name, **attrs): return ET.SubElement(parent, tag(name), attrs)
def guid(label): return str(uuid.uuid5(NAMESPACE,label)).upper()
def digest(path): return hashlib.sha256(path.read_bytes()).hexdigest()
def ensure(ok, msg):
    if not ok: raise ValueError(msg)

def generate(payload, receipt, archive, archive_sha, source, binary, version, output):
    ensure(re.fullmatch('[0-9a-f]{40}',source) and re.fullmatch('[0-9a-f]{64}',binary) and re.fullmatch('[0-9a-f]{64}',archive_sha),'invalid identity')
    ensure(re.fullmatch(r'0\.3\.20[0-9]',version),'preview MSI version only; not product version')
    ensure(not payload.is_symlink() and payload.is_dir() and not output.exists(), 'invalid paths')
    ensure({p.name for p in payload.iterdir()}==set(PAYLOAD),'not exact verified payload')
    ensure(all((p:=payload/n).is_file() and not p.is_symlink() for n in PAYLOAD),'invalid payload member')
    report=json.loads(receipt.read_bytes())
    ensure(report.get('source_sha')==source and report.get('binary_sha256')==binary and
           report.get('result')=='native-cpu-portable-candidate-pass' and
           report.get('version')=='0.3.2' and report.get('runtime_python_files')==0 and
           report.get('gpu_offload_supported') is False and report.get('embedding_dimensions')==384,'wrong pilot receipt')
    ensure(digest(payload/'burncloud.exe')==binary, 'actual EXE mismatch')
    ensure(archive.is_file() and not archive.is_symlink() and archive.stat().st_size <= 128*1024*1024 and
           report['archive_sha256']==archive_sha==digest(archive) and report['archive_bytes']==archive.stat().st_size,
           'not exact independently verified runtime ZIP')
    with zipfile.ZipFile(archive) as z:
        ensure(len(z.namelist())==len(PAYLOAD) and set(z.namelist())==set(PAYLOAD),'invalid original runtime layout')
        for n in PAYLOAD:
            ensure(z.getinfo(n).file_size==(payload/n).stat().st_size and z.read(n)==(payload/n).read_bytes(),
                   'payload differs from exact original ZIP')
    # Consume every manifest checksum, including manifest itself, rather than just EXE.
    sums={}
    for line in (payload/'SHA256SUMS').read_text().splitlines():
        m=re.fullmatch(r'([0-9a-f]{64})  (.+)',line)
        ensure(m is not None and m[2] in PAYLOAD and m[2]!='SHA256SUMS' and m[2] not in sums, 'invalid checksum list')
        sums[m[2]]=m[1]
    ensure(set(sums)==set(PAYLOAD)-{'SHA256SUMS'} and all(digest(payload/n)==s for n,s in sums.items()),'payload checksum mismatch')
    manifest=json.loads((payload/'runtime-manifest.json').read_bytes())
    ensure(manifest['source_sha']==source and manifest['binary_sha256']==binary and
           manifest['version']==report['version'] and manifest['ci_run_id']==report['ci_run_id'],'manifest identity mismatch')
    root=ET.Element(tag('Wix'))
    product=el(root,'Product',Id=guid('test-product-'+version),Name=TEST_PRODUCT,Language='1033',
               Version=version,Manufacturer='BurnCloud (test only)',UpgradeCode=guid('test-upgrade'))
    el(product,'Package',InstallerVersion='500',Compressed='yes',InstallScope='perUser')
    el(product,'MediaTemplate',EmbedCab='yes')
    upgrade=el(product,'Upgrade',Id=guid('test-upgrade'))
    el(upgrade,'UpgradeVersion',Maximum=version,IncludeMaximum='no',Property='PREVIEW_OLD',MigrateFeatures='yes')
    el(upgrade,'UpgradeVersion',Minimum=version,IncludeMinimum='yes',Property='PREVIEW_NEWER_OR_SAME',OnlyDetect='yes')
    el(product,'Condition',Message='A newer or same-version test package is installed.').text='Installed OR NOT PREVIEW_NEWER_OR_SAME'
    el(product,'Property',Id='PREVIEW_OLD',Secure='yes')
    el(product,'Property',Id='PREVIEW_NEWER_OR_SAME',Secure='yes')
    # Never remove an older package before the rollback transaction begins.
    seq=el(product,'InstallExecuteSequence')
    el(seq,'RemoveExistingProducts',After='InstallInitialize')
    el(product,'Property',Id='ARPNOMODIFY',Value='1')
    # Installing same version with a different payload is not allowed by this experiment's external identity gate.
    target=el(product,'Directory',Id='TARGETDIR',Name='SourceDir')
    local=el(target,'Directory',Id='LocalAppDataFolder')
    folder=el(local,'Directory',Id='INSTALLFOLDER',Name='BurnCloud Node Installer Preview')
    menu=el(target,'Directory',Id='ProgramMenuFolder')
    menu_dir=el(menu,'Directory',Id='PREVIEWMENU',Name='BurnCloud Node Installer Preview')
    feature=el(product,'Feature',Id='Main',Title='BurnCloud Node Installer Preview',Level='1')
    for i,name in enumerate(PAYLOAD):
        cid='Payload'+str(i)
        comp=el(folder,'Component',Id=cid,Guid=guid('test-component-'+name),Win64='yes')
        el(comp,'File',Id='NodeExe' if i==0 else 'File'+str(i),Name=name,Source=str(payload/name),KeyPath='no')
        el(comp,'RegistryValue',Root='HKCU',Key=REGISTRY,Name=cid,Type='integer',Value='1',KeyPath='yes')
        el(feature,'ComponentRef',Id=cid)
    comp=el(menu_dir,'Component',Id='PreviewShortcut',Guid=guid('test-shortcut'),Win64='yes')
    el(comp,'Shortcut',Id='StartNodeServer',Name='BurnCloud Node Preview - Start local server',Target='[#NodeExe]',
       Arguments='serve',WorkingDirectory='INSTALLFOLDER')
    el(comp,'RemoveFolder',Id='RemoveEmptyPreviewMenu',On='uninstall')
    el(comp,'RegistryValue',Root='HKCU',Key=REGISTRY,Name='Menu',Value='1',Type='integer',KeyPath='yes')
    el(feature,'ComponentRef',Id='PreviewShortcut')
    # Removal targets only MSI's own empty folders; the model store is entirely outside MSI.
    comp=el(folder,'Component',Id='PreviewFolder',Guid=guid('test-folder'),Win64='yes')
    el(comp,'RemoveFolder',Id='RemoveEmptyPreviewFolder',On='uninstall')
    el(comp,'RegistryValue',Root='HKCU',Key=REGISTRY,Name='Folder',Value='1',Type='integer',KeyPath='yes')
    el(feature,'ComponentRef',Id='PreviewFolder')
    ET.indent(root)
    ET.ElementTree(root).write(output,encoding='utf-8',xml_declaration=True)
    return {'source_sha':source,'binary_sha256':binary,'actual_node_version':report['version'],'msi_preview_version':version,
            'source_run_id':report['ci_run_id'],'product_code':guid('test-product-'+version),'upgrade_code':guid('test-upgrade'),
            'payload_sha256':{n:digest(payload/n) for n in PAYLOAD},'scope':'unsigned packaging experiment only; no real Windows install or release claim'}

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--payload',type=Path,required=True);p.add_argument('--receipt',type=Path,required=True)
    p.add_argument('--source',required=True);p.add_argument('--binary',required=True)
    p.add_argument('--archive',type=Path,required=True);p.add_argument('--archive-sha',required=True)
    p.add_argument('--version',required=True);p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();print(json.dumps(generate(a.payload,a.receipt,a.archive,a.archive_sha,a.source,a.binary,a.version,a.output),indent=2))
