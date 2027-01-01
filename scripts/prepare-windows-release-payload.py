#!/usr/bin/env python3
"""Quarantine packaging for an already-signed, exact Windows runtime.

Called by the native PowerShell signature-verification wrapper. This helper
never signs, installs, executes a PE, builds Setup, or publishes anything.
Its detached JSON checks cannot authenticate a signature on their own.
"""
import argparse
import datetime as dt
import json
from pathlib import Path
import re
import runpy
import stat
import struct
import sys
import io
import zipfile
import unicodedata

BASE = runpy.run_path(str(Path(__file__).with_name('windows-runtime-package.py')))
need, digest, read_bounded, parse_unique = (BASE[k] for k in ('need','digest','read_bounded','parse_unique'))
HEX64 = re.compile(r'[0-9a-f]{64}')
FIELDS = {'schema','scope','version','source_sha','ci_run_id','unsigned_archive_sha256',
          'unsigned_archive_bytes','unsigned_binary_sha256','signed_runtime_sha256',
          'signed_runtime_bytes','signer_certificate_sha256','signtool_sha256',
          'nsis_notice_sha256','release_readme_sha256','publisher'}
RECEIPT_FIELDS = {'result','artifact_sha256','artifact_type','signer_certificate_sha256',
                  'timestamp_certificate_sha256','signtool_sha256','checked_utc','scope'}


def validate_record(raw, expected_sha):
    need(isinstance(expected_sha,str) and HEX64.fullmatch(expected_sha) and digest(raw)==expected_sha,
         'independent signing record SHA mismatch')
    r=parse_unique(raw)
    need(isinstance(r,dict) and set(r)==FIELDS and type(r['schema']) is int and r['schema']==1
         and r['scope']=='independently-approved-runtime-signing-record','invalid independent signing record schema')
    BASE['identity'](r['source_sha'],r['ci_run_id'],r['version'],r['unsigned_binary_sha256'])
    need(all(len(x)<=5 and int(x)<=65535 for x in r['version'].split('.')), 'invalid Windows version resource')
    for k in ('unsigned_archive_sha256','signed_runtime_sha256','signer_certificate_sha256','signtool_sha256','nsis_notice_sha256','release_readme_sha256'):
        need(isinstance(r[k],str) and HEX64.fullmatch(r[k]), 'invalid independent signature or packaging pin')
    need(type(r['unsigned_archive_bytes']) is int and 0<r['unsigned_archive_bytes']<=BASE['ARCHIVE_LIMIT']
         and type(r['signed_runtime_bytes']) is int and 0<r['signed_runtime_bytes']<=BASE['LIMITS']['burncloud.exe']
         and r['unsigned_binary_sha256']!=r['signed_runtime_sha256'],'invalid unsigned/signed candidate sizes or identity')
    pub=r['publisher']
    need(isinstance(pub,str) and pub==pub.strip() and 1<=len(pub.encode('utf-8'))<=256
         and not any(unicodedata.category(c)=='Cc' for c in pub),'invalid independently approved public publisher')
    return r


def pe_offsets(data):
    BASE['pe_x64'](data)
    pe=struct.unpack_from('<I',data,60)[0]; opt=pe+24
    optional=struct.unpack_from('<H',data,pe+20)[0]
    need(optional>=152 and struct.unpack_from('<I',data,opt+108)[0]>=5,'missing PE security directory')
    check=opt+64; cert=opt+112+4*8
    off,size=struct.unpack_from('<II',data,cert)
    return check,cert,off,size


def same_image_except_authenticode(unsigned,signed):
    """Conservative append-only signing shape, NOT Authenticode validation."""
    ucheck,ucert,uo,us=pe_offsets(unsigned)
    scheck,scert,so,ss=pe_offsets(signed)
    need((ucheck,ucert)==(scheck,scert) and uo==us==0,'unsigned original or PE layout changed')
    need(len(unsigned)<=so<=len(unsigned)+7 and so%8==0 and ss>=8 and so+ss==len(signed)
         and not any(signed[len(unsigned):so]), 'signed certificate table must be appended with zero alignment padding')
    a=bytearray(unsigned); b=bytearray(signed[:len(unsigned)])
    for p,n in ((ucheck,4),(ucert,8)):
        a[p:p+n]=b[p:p+n]=bytes(n)
    need(a==b,'signing modified executable bytes outside checksum/certificate table')
    end=so+ss; pos=so; count=0
    while pos<end:
        need(end-pos>=8,'invalid certificate entry header')
        length,rev,kind=struct.unpack_from('<IHH',signed,pos)
        need(length>8 and rev==0x200 and kind==2 and pos+length<=end,'invalid Authenticode certificate entry layout')
        aligned=(length+7)&~7
        need(pos+aligned<=end and not any(signed[pos+length:pos+aligned]),'invalid certificate alignment')
        pos+=aligned;count+=1
    need(pos==end and count>0,'missing certificate entries')
    return count


def validate_receipt(raw,r):
    v=parse_unique(raw)
    need(isinstance(v,dict) and set(v)==RECEIPT_FIELDS and v['result']=='native-windows-authenticode-verification-pass'
         and v['artifact_type']=='.exe' and v['artifact_sha256']==r['signed_runtime_sha256']
         and v['signer_certificate_sha256']==r['signer_certificate_sha256'] and v['signtool_sha256']==r['signtool_sha256'],
         'native runtime signature receipt differs from independent pins')
    need(isinstance(v['timestamp_certificate_sha256'],str) and HEX64.fullmatch(v['timestamp_certificate_sha256']), 'missing native timestamp certificate pin')
    checked=dt.datetime.fromisoformat(v['checked_utc'])
    need(checked.utcoffset()==dt.timedelta(0),'native observation must be UTC')
    return v


def new_output(path):
    need(path.is_absolute() and path.name and not path.exists() and not path.is_symlink(),'new absolute staging output required')
    for p in (path.parent,*path.parent.parents):
        m=p.lstat()
        need(stat.S_ISDIR(m.st_mode) and not getattr(m,'st_file_attributes',0)&0x400,'ordinary staging parent required')


def prepare(record_raw,record_sha,receipt_raw,archive,signed_runtime,nsis_notice,release_readme,output):
    r=validate_record(record_raw,record_sha); v=validate_receipt(receipt_raw,r)
    new_output(output)
    unsigned_archive=read_bounded(archive,BASE['ARCHIVE_LIMIT'])
    need(len(unsigned_archive)==r['unsigned_archive_bytes'] and digest(unsigned_archive)==r['unsigned_archive_sha256'],'original native runtime archive differs from independent record')
    signed=read_bounded(signed_runtime,BASE['LIMITS']['burncloud.exe'])
    need(len(signed)==r['signed_runtime_bytes'] and digest(signed)==r['signed_runtime_sha256'],'signed runtime differs from signature record')
    notices=read_bounded(nsis_notice,16*1024*1024)
    need(digest(notices)==r['nsis_notice_sha256'],'compiler notices differ from approved package');notices.decode('utf-8')
    readme=read_bounded(release_readme,BASE['LIMITS']['README.txt'])
    need(digest(readme)==r['release_readme_sha256'],'release readme differs from independently reviewed bytes');readme.decode('utf-8')
    BASE['verify'](archive,r['unsigned_archive_sha256'],r['source_sha'],r['ci_run_id'],r['version'],r['unsigned_binary_sha256'])
    # Use the already independently hash-pinned in-memory original ZIP, not
    # a mutable extraction directory. The existing verifier checked the exact
    # archive layout, member lengths, manifest and checksums by the same SHA.
    with zipfile.ZipFile(io.BytesIO(unsigned_archive)) as orig:
        unchanged=orig.read('burncloud.exe')
        count=same_image_except_authenticode(unchanged,signed)
        payload={'burncloud.exe':signed}
        # Notices are exact original runtime files. The public installation
        # guide is a separately reviewed pin, not the historical unsigned
        # portable-candidate README shipped in the original archive.
        payload['README.txt']=readme
        for name in BASE['PAYLOAD'][2:]:payload[name]=orig.read(name)
    payload['NSIS-NOTICES.txt']=notices
    manifest={'schema':1,'product':'BurnCloud Node','platform':'windows-x86_64',
              'build_profile':'signed-runtime-quarantine-staging','source_sha':r['source_sha'],'ci_run_id':r['ci_run_id'],'version':r['version'],
              'unsigned_archive_sha256':r['unsigned_archive_sha256'],'unsigned_binary_sha256':r['unsigned_binary_sha256'],
              'binary_sha256':r['signed_runtime_sha256'],'signer_certificate_sha256':r['signer_certificate_sha256'],
              'timestamp_certificate_sha256':v['timestamp_certificate_sha256'],'independent_signing_record_sha256':record_sha,
              'native_signature_receipt_sha256':digest(receipt_raw),'runtime_python_files':0,'certificate_entries':count,
              'scope':'quarantine staging; exact unsigned image comparison and native receipt binding; not Setup, installed signatures, release approval or publication',
              'files':{n:{'size':len(b),'sha256':digest(b)} for n,b in payload.items()}}
    manifest_bytes=BASE['encode'](manifest)
    sums=''.join(f'{digest(b)}  {n}\n' for n,b in [*payload.items(),('runtime-manifest.json',manifest_bytes)]).encode('ascii')
    output.mkdir()
    for n,b in [*payload.items(),('runtime-manifest.json',manifest_bytes),('SHA256SUMS',sums)]:
        BASE['write_new'](output/n,b)
        need(read_bounded(output/n,len(b))==b,'staging bytes changed')
    return {'result':'quarantine-payload-prepared-not-approved','source_sha':r['source_sha'],'ci_run_id':r['ci_run_id'],'version':r['version'],
            'signed_runtime_sha256':r['signed_runtime_sha256'],'manifest_sha256':digest(manifest_bytes),'signed_runtime_bytes':len(signed),
            'files':7,'scope':manifest['scope']}


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--record',type=Path,required=True);ap.add_argument('--record-sha256',required=True)
    ap.add_argument('--validate-record',action='store_true')
    for n in ('archive','signed-runtime','nsis-notice','release-readme','output'):ap.add_argument('--'+n,type=Path)
    a=ap.parse_args(); raw=read_bounded(a.record,16384)
    r=validate_record(raw,a.record_sha256)
    if a.validate_record:
        need(not any((a.archive,a.signed_runtime,a.nsis_notice,a.release_readme,a.output)),'record validation only')
        print(json.dumps(r,sort_keys=True));return
    need(all((a.archive,a.signed_runtime,a.nsis_notice,a.release_readme,a.output)),'complete staged payload inputs required')
    receipt=sys.stdin.buffer.read(16385)
    need(0<len(receipt)<=16384,'bounded native signature receipt required')
    print(json.dumps(prepare(raw,a.record_sha256,receipt,a.archive,a.signed_runtime,a.nsis_notice,a.release_readme,a.output),sort_keys=True))


if __name__=='__main__':main()
