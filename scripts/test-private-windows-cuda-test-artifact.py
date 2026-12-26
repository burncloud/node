#!/usr/bin/env python3
"""Synthetic encrypted Windows transport checks; no real candidate or credential."""
import base64
import json
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile
import unittest
import zipfile

W=runpy.run_path(str(Path(__file__).with_name('private-windows-cuda-test-artifact.py')))
RECEIVE=runpy.run_path(str(Path(__file__).with_name('receive-private-windows-cuda-test.py')))
SYNTH=runpy.run_path(str(Path(__file__).with_name('test-verify-windows-cuda-link.py')))
SOURCE='a'*40
TREE='b'*40
RUN='123'
ENV={'GITHUB_EVENT_NAME':'workflow_dispatch','GITHUB_REF':'refs/heads/main','GITHUB_SHA':SOURCE,
     'GITHUB_RUN_ID':RUN,'RECIPIENT_CERT_B64':'synthetic','RECIPIENT_CERT_SHA256':'c'*64}
LINK={'result':'static-evidence-pass','binary_sha256':'d'*64,'linker_map_sha256':'e'*64}
BUILD={'result':'native-windows-cuda-static-pass','source_sha':SOURCE,'source_tree':TREE,'ci_run_id':RUN,
       'cuda_manifest_sha256':W['PRIVATE']['MANIFEST_SHA'],'architecture':'86-real','native_cubin_count':144,
       'static_linkage':LINK,'cublas_direct':'cublas64_13.dll','cublaslt_direct_or_transitive':'cublasLt64_13.dll'}

class WindowsTransport(unittest.TestCase):
    def test_exact_main_dispatch_only(self):
        self.assertEqual(W['authorize'](ENV,SOURCE,TREE),('synthetic','c'*64))
        for field,value in [('GITHUB_EVENT_NAME','push'),('GITHUB_REF','refs/heads/test'),
                            ('GITHUB_SHA','f'*40),('GITHUB_RUN_ID','0'),('RECIPIENT_CERT_B64',''),
                            ('RECIPIENT_CERT_SHA256','bad')]:
            with self.subTest(field=field),self.assertRaises(ValueError):
                W['authorize']({**ENV,field:value},SOURCE,TREE)

    def test_build_binding(self):
        W['check_build'](BUILD,SOURCE,TREE,RUN,LINK,144)
        for field,value in [('source_sha','f'*40),('source_tree','f'*40),('ci_run_id','124'),('architecture','89-real'),
                            ('native_cubin_count',0),('native_cubin_count',True),('static_linkage',{}),
                            ('cublas_direct','wrong.dll'),('cublaslt_direct_or_transitive','missing')]:
            with self.subTest(field=field),self.assertRaises(ValueError):
                W['check_build']({**BUILD,field:value},SOURCE,TREE,RUN,LINK,144)

    def test_archive_allowlist_and_actual_authenticated_encryption(self):
        with tempfile.TemporaryDirectory() as temp:
            r=Path(temp);binary=r/'mock.exe';binary.write_bytes(SYNTH['pe']())
            for name in ('THIRD-PARTY-NOTICES.txt','WINDOWS-THIRD-PARTY-NOTICES.txt'):
                (r/name).write_text('synthetic notice',encoding='utf-8')
            # Create recipient before building the record to exercise the
            # original archive/recipient/source binding end-to-end.
            key,cert=r/'test.key',r/'test.pem'
            subprocess.run(['openssl','req','-x509','-newkey','rsa:3072','-nodes','-days','1',
                            '-subj','/CN=BurnCloud synthetic offline test','-keyout',str(key),'-out',str(cert)],
                           check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30)
            encoded=base64.b64encode(cert.read_bytes()).decode('ascii')
            recipient=r/'copy.pem'
            fingerprint=W['PRIVATE']['certificate'](encoded,recipient)
            record={**BUILD,'binary_sha256':W['sha'](binary),'os':'windows','arch':'x86_64',
                    'recipient_certificate_sha256':fingerprint,'build_evidence_sha256':'e'*64,
                    'static_linkage':{**LINK,'binary_sha256':W['sha'](binary)}}
            archive=r/'candidate.zip'
            W['inner_archive'](r/'stage',archive,record,binary,r)
            with zipfile.ZipFile(archive) as z:
                self.assertEqual(set(z.namelist()),W['NAMES'])
                self.assertEqual(z.read('burncloud.exe'),binary.read_bytes())
                self.assertEqual(json.loads(z.read('BUILD-INFO.json')),record)
                self.assertIsNone(z.testzip())
                self.assertNotIn('cublas64_13.dll',z.namelist())
            with self.assertRaises(ValueError):
                W['inner_archive'](r/'stage',archive,record,binary,r)
            self.assertRegex(fingerprint,r'^[0-9a-f]{64}$')
            cms=r/'candidate.cms'; W['PRIVATE']['encrypt'](archive,recipient,cms)
            self.assertNotEqual(cms.read_bytes(),archive.read_bytes())
            transport=r/'publish'; meta=W['PARTS']['stage'](cms,{**record,'inner_archive_sha256':W['sha'](archive)},transport)
            self.assertEqual(W['PARTS']['verify_local'](transport,SOURCE,RUN),meta)
            self.assertEqual(len(meta['parts']),1)
            self.assertEqual({f.name for f in (transport/'part-01').iterdir()},
                             {'candidate.cms.part-01','transport.json'})
            original=r/'original.zip'
            with zipfile.ZipFile(original,'x',compression=zipfile.ZIP_STORED) as z:
                for f in (transport/'part-01').iterdir():
                    z.write(f,f.name)
            cipher=r/'received.cms'
            with self.assertRaises(ValueError):
                RECEIVE['outer_zip'](original,'0'*64,SOURCE,RUN,fingerprint,record['binary_sha256'],cipher)
            with self.assertRaises(ValueError):
                RECEIVE['outer_zip'](original,W['sha'](original),SOURCE,RUN,'0'*64,record['binary_sha256'],cipher)
            self.assertFalse(cipher.exists())
            got=RECEIVE['outer_zip'](original,W['sha'](original),SOURCE,RUN,fingerprint,record['binary_sha256'],cipher)
            self.assertEqual(got,meta)
            self.assertEqual(W['sha'](cipher),W['sha'](cms))
            decrypted=r/'decoded.zip'
            decrypt=['openssl','cms','-decrypt','-binary','-inform','DER','-in',str(cms),'-recip',str(cert),'-inkey',str(key),'-out',str(decrypted)]
            subprocess.run(decrypt,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30)
            self.assertEqual(W['sha'](decrypted),W['sha'](archive))
            output=r/'received'
            self.assertEqual(RECEIVE['extract_inner'](decrypted,meta,output),record)
            self.assertEqual(W['sha'](output/'burncloud.exe'),record['binary_sha256'])
            self.assertEqual({f.name for f in output.iterdir()},W['NAMES'])
            wrong={**meta,'source_tree':'0'*40}
            with self.assertRaisesRegex(ValueError,'inner build evidence differs'):
                RECEIVE['extract_inner'](decrypted,wrong,r/'wrong-output')
            badzip=r/'extra.zip'
            shutil.copyfile(original,badzip)
            with zipfile.ZipFile(badzip,'a') as z:
                z.writestr('unwanted.exe',b'fake')
            with self.assertRaisesRegex(ValueError,'unexpected ZIP layout'):
                RECEIVE['outer_zip'](badzip,W['sha'](badzip),SOURCE,RUN,fingerprint,record['binary_sha256'],r/'bad.cms')
            tampered=bytearray(cms.read_bytes());tampered[-1]^=1
            cms.write_bytes(tampered)
            self.assertNotEqual(subprocess.run(decrypt,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30).returncode,0)

    def test_wrong_candidate_digest_no_archive(self):
        with tempfile.TemporaryDirectory() as temp:
            r=Path(temp);binary=r/'dummy';binary.write_bytes(b'fake')
            with self.assertRaisesRegex(ValueError,'copy hash'):
                W['inner_archive'](r/'stage',r/'candidate.zip',{'binary_sha256':'0'*64},binary,r)
            self.assertFalse((r/'candidate.zip').exists())

if __name__=='__main__':
    unittest.main(verbosity=2)
