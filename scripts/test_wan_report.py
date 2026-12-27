import copy,unittest
import wan_report as r

class ReportTests(unittest.TestCase):
    def setUp(self):
        self.ctx={"repo":"burncloud/node","repository_id":1509643078,"run":123,"attempt":2,"candidate_source":"a"*40,"candidate_run":456,"candidate_artifact":789,
                  "candidate_zip_sha256":"b"*64,"candidate_archive_sha256":"c"*64,"binary_sha256":"d"*64,"weight_sha256":"e"*64,"weight_size":1024**2,"mode":"relay"}
        self.ids=["a"*64,"b"*64]
        self.s=[{"schema":1,"context":self.ctx,"slot":i+1,"kernel":str(i+1)*64,"source":{"share_revoked":True,"binary_sha256":"d"*64,"weight_sha256":"e"*64,
                    "version":"0.3.2","mode":"relay","size":1024**2,"local_node_id":n,"uploaded_application_bytes":512*1024,"upload_limit_bps":8*1024**2,"hold_seconds":9}}
                for i,n in enumerate(self.ids)]
        self.recv={"schema":1,"context":self.ctx,"kernel":"3"*64,"receiver":{"binary_pin_verified":True,"binary_sha256":"d"*64,"weight_sha256":"e"*64,
                  "version":"0.3.2","mode":"relay","size":1024**2,"peer_bytes":1024**2,"origin_bytes":0,"reused_bytes":0,"verified":True,"min_sources":2,"receiver_parallelism":6,
                  "elapsed_seconds":1,"application_goodput_mib_s":1,"sources":[
                     {"node_id":self.ids[0],"bytes":512*1024,"route":"direct","last_route":"direct","sampled_route_bytes":{"direct":512*1024,"relay":0,"unknown":0}},
                     {"node_id":self.ids[1],"bytes":512*1024,"route":"relay","last_route":"relay","sampled_route_bytes":{"direct":0,"relay":512*1024,"unknown":0}}]}}
    def test_constructed_valid_data_is_only_a_parser_test(self):
        self.assertEqual(r.verify(self.ctx,*self.s,self.recv)["result"],"pass")
    def test_same_kernel_and_unrevoked_rejected(self):
        a=copy.deepcopy(self.s);a[1]["kernel"]=a[0]["kernel"]
        with self.assertRaises(ValueError):r.verify(self.ctx,*a,self.recv)
        a=copy.deepcopy(self.s);a[0]["source"]["share_revoked"]=False
        with self.assertRaises(ValueError):r.verify(self.ctx,*a,self.recv)
    def test_wrong_source_and_bad_accounting_rejected(self):
        for field,value in (("node_id","c"*64),("bytes",1),("route","direct")):
            z=copy.deepcopy(self.recv);z["receiver"]["sources"][1][field]=value
            with self.subTest(field=field),self.assertRaises(ValueError):r.verify(self.ctx,*self.s,z)
        z=copy.deepcopy(self.recv);z["receiver"]["application_goodput_mib_s"]=9000
        with self.assertRaises(ValueError):r.verify(self.ctx,*self.s,z)

    def test_source_and_receiver_counter_proof(self):
        for field,value in (("uploaded_application_bytes",512*1024-1),("uploaded_application_bytes",True),("version","0.3.1")):
            a=copy.deepcopy(self.s);a[0]["source"][field]=value
            with self.subTest(field=field),self.assertRaises(ValueError):r.verify(self.ctx,*a,self.recv)
        for field,value in (("verified",1),("min_sources",1),("receiver_parallelism",True),("origin_bytes",False),("version","0.3.1")):
            z=copy.deepcopy(self.recv);z["receiver"][field]=value
            with self.subTest(field=field),self.assertRaises(ValueError):r.verify(self.ctx,*self.s,z)

    def test_receive_only_requires_direct_sources_real_embedding_and_isolation(self):
        self.ctx["mode"]="receive-direct"
        for source in self.s:source["source"]["mode"]="direct"
        proof=self.recv["receiver"]
        proof.update(mode="receive-direct",receive_only_verified=True,receive_only_relay_allowed=False,embedding_dimensions=384)
        proof["sources"][1].update(route="direct",last_route="direct",
                                   sampled_route_bytes={"direct":512*1024,"relay":0,"unknown":0})
        result=r.verify(self.ctx,*self.s,self.recv)
        self.assertTrue(result["receive_only_verified"])
        self.assertEqual(result["embedding_dimensions"],384)
        for field,value in (("receive_only_verified",False),("receive_only_verified",1),
                            ("embedding_dimensions",383),("embedding_dimensions",384.0),("mode","direct"),("receive_only_relay_allowed",True)):
            bad=copy.deepcopy(self.recv);bad["receiver"][field]=value
            with self.subTest(field=field,value=value),self.assertRaises(ValueError):
                r.verify(self.ctx,*self.s,bad)
        bad=copy.deepcopy(self.recv)
        bad["receiver"]["sources"][1].update(route="relay",last_route="relay",
                                             sampled_route_bytes={"direct":0,"relay":512*1024,"unknown":0})
        with self.assertRaises(ValueError):r.verify(self.ctx,*self.s,bad)
        bad=copy.deepcopy(self.s);bad[0]["source"]["mode"]="receive-direct"
        with self.assertRaises(ValueError):r.verify(self.ctx,*bad,self.recv)

    def test_receive_relay_is_distinct_and_requires_hosted_explicit_receipt(self):
        self.ctx["mode"]="receive-relay"
        for source in self.s:source["source"]["mode"]="relay"
        proof=self.recv["receiver"]
        proof.update(mode="receive-relay",receiver_parallelism=2,receive_only_verified=True,receive_only_relay_allowed=True,embedding_dimensions=384)
        result=r.verify(self.ctx,*self.s,self.recv)
        self.assertTrue(result["receive_only_relay_allowed"])
        self.assertEqual(result["embedding_dimensions"],384)
        for field,value in (("receive_only_relay_allowed",False),("receive_only_relay_allowed",1),
                            ("receive_only_verified",False),("embedding_dimensions",383),("mode","relay"),("receiver_parallelism",6)):
            bad=copy.deepcopy(self.recv);bad["receiver"][field]=value
            with self.subTest(field=field),self.assertRaises(ValueError):r.verify(self.ctx,*self.s,bad)
        bad=copy.deepcopy(self.s);bad[0]["source"]["mode"]="direct"
        with self.assertRaises(ValueError):r.verify(self.ctx,*bad,self.recv)
        with self.assertRaises(ValueError):r.verify(self.ctx,*self.s,self.recv,hosted=False)

if __name__=="__main__":unittest.main(verbosity=2)
