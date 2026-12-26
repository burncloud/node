#!/usr/bin/env python3
import runpy,unittest
from pathlib import Path
F=runpy.run_path(str(Path(__file__).with_name('summarize-native-cache-benchmark.py')))
def fixture(arm,seconds,hits):
    return {'source_sha':'a'*40,'source_tree':'b'*40,'ci_run_id':'123','arm':arm,
            'elapsed_seconds':seconds,'native_sm86_cubins':144,
            'linkage':{'result':'static-evidence-pass','binary_sha256':'c'*64,'linker_map_sha256':'d'*64,
                       'cuda_lib_sha256':'e'*64,'cudart_lib_sha256':'f'*64},
            'stats':{'cache_hits':hits,'cache_misses':{'CUDA':10},'advanced_hits':{k+' [fixture]':v for k,v in hits.items()},'advanced_misses':{'cuda [nvcc]':10},
                     'compile_requests':100,'compile_fails':0,'cache_read_errors':0,'cache_write_errors':0}}
class Controls(unittest.TestCase):
    def test_real_cuda_hit_plus_speed(self):
        r=F['compare'](fixture('cold',30,{}),fixture('warm',10,{'CUDA':20,'Rust':5}))
        self.assertTrue(r['native_cuda_cache_beneficial'])
        self.assertEqual(r['speedup'],3)
    def test_rust_hits_not_cuda_improvement(self):
        self.assertFalse(F['compare'](fixture('cold',30,{}),fixture('warm',10,{'Rust':45}))['native_cuda_cache_beneficial'])
    def test_slow_cache_rejected_as_benefit(self):
        self.assertFalse(F['compare'](fixture('cold',30,{}),fixture('warm',29,{'CUDA':10}))['native_cuda_cache_beneficial'])
    def test_identity_and_static_gates(self):
        for field,value in [('source_sha','0'*40),('native_sm86_cubins',0),('ci_run_id','234'),('elapsed_seconds',float('nan'))]:
            w=fixture('warm',10,{'CUDA':10});w[field]=value
            with self.subTest(field=field),self.assertRaises(ValueError):
                F['compare'](fixture('cold',30,{}),w)
    def test_cache_errors_not_benefit(self):
        w=fixture('warm',10,{'CUDA':10});w['stats']['cache_read_errors']=1
        self.assertFalse(F['compare'](fixture('cold',30,{}),w)['native_cuda_cache_beneficial'])
    def test_failed_compile_counter_never_beneficial(self):
        c=fixture('cold',30,{});w=fixture('warm',10,{'CUDA':10})
        c['stats']['compile_fails']=1;w['stats']['compile_fails']=1
        self.assertFalse(F['compare'](c,w)['native_cuda_cache_beneficial'])
    def test_forged_counters_rejected(self):
        w=fixture('warm',10,{'CUDA':1000});w['stats']['advanced_hits']={}
        with self.assertRaises(ValueError):F['compare'](fixture('cold',30,{}),w)
if __name__=='__main__':unittest.main()
