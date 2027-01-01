"""Synthetic PE/certificate shapes and fake receipt controls; no signing or execution."""
import json
from pathlib import Path
import runpy
import struct
import tempfile
import unittest

m=runpy.run_path(str(Path(__file__).with_name('prepare-windows-release-payload.py')))
b=m['BASE']; sha=m['digest']


def synthetic_images():
    raw=bytearray(515);raw[:2]=b'MZ';struct.pack_into('<I',raw,60,128);raw[128:132]=b'PE\0\0'
    struct.pack_into('<HHIIIHH',raw,132,0x8664,1,0,0,0,240,2)
    struct.pack_into('<H',raw,152,0x20b);struct.pack_into('<H',raw,220,3);struct.pack_into('<I',raw,260,16)
    unsigned=bytes(raw);signed=bytearray(unsigned);signed.extend(b'\0'*5)
    struct.pack_into('<I',signed,216,12345)  # only mutable PE checksum
    struct.pack_into('<II',signed,296,520,16)
    signed.extend(struct.pack('<IHH',16,0x200,2)+b'FAKEONLY')
    return unsigned,bytes(signed)


class Controls(unittest.TestCase):
    def setUp(self):
        self.t=tempfile.TemporaryDirectory();self.addCleanup(self.t.cleanup);self.root=Path(self.t.name).resolve()
        unsigned,signed=synthetic_images();self.unsigned=unsigned;self.signed=signed
        inputs={}
        for name,data in zip(b['PAYLOAD'],(unsigned,b'fixture readme',b'fixture notices',b'fixture windows notices')):
            path=self.root/name;path.write_bytes(data);inputs[name]=path
        self.archive=self.root/'original.zip'; source='1'*40;run='12345';version='0.3.2'
        archive_sha=b['build'](self.archive,self.root/'original.sha256',inputs,source,run,version,sha(unsigned))
        self.runtime=self.root/'signed-fixture.exe';self.runtime.write_bytes(signed)
        self.notice=self.root/'fixture-nsis.txt';self.notice.write_bytes(b'synthetic compiler notice')
        self.readme=self.root/'release-readme.txt';self.readme.write_bytes(b'independently reviewed fixture installation guide')
        self.record={'schema':1,'scope':'independently-approved-runtime-signing-record','version':version,'source_sha':source,'ci_run_id':run,
                     'unsigned_archive_sha256':archive_sha,'unsigned_archive_bytes':self.archive.stat().st_size,'unsigned_binary_sha256':sha(unsigned),
                     'signed_runtime_sha256':sha(signed),'signed_runtime_bytes':len(signed),'signer_certificate_sha256':'a'*64,
                     'signtool_sha256':'b'*64,'nsis_notice_sha256':sha(self.notice.read_bytes()),'release_readme_sha256':sha(self.readme.read_bytes()),'publisher':'Fixture only'}
        self.receipt={'result':'native-windows-authenticode-verification-pass','artifact_sha256':sha(signed),'artifact_type':'.exe',
                      'signer_certificate_sha256':'a'*64,'timestamp_certificate_sha256':'c'*64,'signtool_sha256':'b'*64,
                      'checked_utc':'2027-01-01T00:00:00.0000000+00:00','scope':'synthetic only; not a real signature'}
    def prep(self,record=None,receipt=None,dest=None):
        raw=json.dumps(record if record is not None else self.record).encode();proof=json.dumps(receipt if receipt is not None else self.receipt).encode()
        return m['prepare'](raw,sha(raw),proof,self.archive,self.runtime,self.notice,self.readme,dest or self.root/'quarantine')
    def test_structural_payload_binding_and_no_public_release_claim(self):
        self.assertEqual(m['same_image_except_authenticode'](self.unsigned,self.signed),1)
        receipt=self.prep();out=self.root/'quarantine'
        self.assertEqual(receipt['result'],'quarantine-payload-prepared-not-approved')
        self.assertEqual(set(p.name for p in out.iterdir()),set(b['PAYLOAD'])|{'runtime-manifest.json','SHA256SUMS','NSIS-NOTICES.txt'})
        self.assertEqual((out/'burncloud.exe').read_bytes(),self.signed)
        self.assertEqual((out/'README.txt').read_bytes(),self.readme.read_bytes())
        manifest=json.loads((out/'runtime-manifest.json').read_bytes());self.assertEqual(manifest['unsigned_binary_sha256'],sha(self.unsigned));self.assertEqual(manifest['binary_sha256'],sha(self.signed))
        self.assertEqual(manifest['runtime_python_files'],0)
        for line in (out/'SHA256SUMS').read_text().splitlines():
            pin,name=line.split('  ');self.assertEqual(sha((out/name).read_bytes()),pin)
        with self.assertRaises(ValueError):self.prep()
    def test_reject_content_or_certificate_table_changes(self):
        mutations=[]
        for offset,value in [(480,1),(515,1),(524,7),(526,1),(296,4),(300,8)]:
            s=bytearray(self.signed);s[offset]=value;mutations.append(bytes(s))
        mutations += [self.signed+b'overlay', self.unsigned, self.signed[:-1]]
        for s in mutations:
            with self.subTest(length=len(s)),self.assertRaises(ValueError):m['same_image_except_authenticode'](self.unsigned,s)
        with self.assertRaises(ValueError):m['same_image_except_authenticode'](self.signed,self.signed)
    def test_independent_signature_inputs_reject_before_output(self):
        dest=self.root/'quarantine'
        for key,value in [('schema',True),('scope','wrong'),('version','65536.0.0'),('publisher','bad\nname'),('source_sha','x'*40),('signed_runtime_bytes',10),('signed_runtime_sha256','d'*64),('unsigned_archive_sha256','d'*64),('nsis_notice_sha256','d'*64),('release_readme_sha256','d'*64),('signer_certificate_sha256','d'*64)]:
            with self.subTest(key=key),self.assertRaises(ValueError):self.prep(record={**self.record,key:value})
            self.assertFalse(dest.exists())
        for key,value in [('result','setup-signature-preflight-pass'),('artifact_type','.msi'),('artifact_sha256','e'*64),('signer_certificate_sha256','e'*64),('timestamp_certificate_sha256','bad'),('signtool_sha256','e'*64),('checked_utc','2027-01-01T00:00:00+08:00')]:
            with self.subTest(key=key),self.assertRaises(ValueError):self.prep(receipt={**self.receipt,key:value})
            self.assertFalse(dest.exists())
        raw=json.dumps(self.record).encode();self.assertRaises(ValueError,m['validate_record'],raw,'0'*64)
        dup=raw[:-1]+b',"schema":1}';self.assertRaises(ValueError,m['validate_record'],dup,sha(dup))
        corrupted=bytearray(self.signed);corrupted[480]^=1;corrupted=bytes(corrupted);self.runtime.write_bytes(corrupted)
        with self.assertRaises(ValueError):self.prep(record={**self.record,'signed_runtime_sha256':sha(corrupted)},receipt={**self.receipt,'artifact_sha256':sha(corrupted)})
        self.assertFalse(dest.exists())


if __name__=='__main__':unittest.main(verbosity=2)
