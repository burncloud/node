#!/usr/bin/env python3
"""Synthetic receipt controls; never network, hardware, ticket, or source access."""
import copy
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest

SCRIPT=Path(__file__).with_name('verify-native-long-probe.py')
A=runpy.run_path(str(SCRIPT));SOURCE='a'*40;BINARY='b'*64;PIECE=4194304


def fixture(increments, step=15000, v15=False):
    # Exactly spaced 15s historical or 10s v1.5 observations plus a cold zero baseline.
    # The fixture's expected windows use the exact fixed interval count, avoiding the
    # production auditor's timestamp search and validating it independently.
    size=A['SIZE']; total=0; rows=[]; amounts=[0]
    width=120000//step; half=60000//step; n_steps=900000//step
    assert len(increments)==n_steps
    for i,n in enumerate([0,*increments]):
        total+=n
        if i: amounts.append(total)
        rows.append({'elapsed_ms':i*step,'peer_bytes':total,'reused_bytes':0,'origin_bytes':0,
                     'direct_bytes':total,'relay_bytes':0,'unknown_bytes':0,
                     'selected_path_kinds':['direct_ipv4'] if i else [],'selected_relay_endpoint_slots':[],
                     'contributing_sources':int(total>0),'source_progress':[{'slot':0,'verified_bytes':total}] if total else []})
    positives=[(i+1)*step for i,n in enumerate(increments) if n]
    first=positives[0] if positives else None
    max_gap=max([b-a for a,b in zip(positives,positives[1:])]+[900000-positives[-1]]) if positives else 0
    whole=total//900; recent=(amounts[-1]-amounts[-width-1])//120
    minimum=min((amounts[i]-amounts[i-width])//120 for i in range(width,n_steps+1))
    network=whole>=524288 and recent>=524288 and max_gap<=60000 and first is not None and first<=60000
    cadence=not v15 or step<=13500
    network=network and cadence
    long=minimum>=524288 and cadence; passed=network and long; yes=lambda x:'pass' if x else 'fail'
    recent_rows=[{'slot':0,'first_window_verified_bytes':amounts[-half-1]-amounts[-width-1],
                  'second_window_verified_bytes':amounts[-1]-amounts[-half-1]}] if total else []
    receipt={'scope':'native pinned Qwen3-4B model acquisition only; no GPU or production claim',
            'source_sha':SOURCE,'binary_sha256':BINARY,'model':A['MODEL'],'sha256':A['PIN'],'bytes':size,
            'probe_profile':'Cold','long_direct_probe':True,'require_two_relay_endpoints':False,
            'relay_allowed':False,'requested_relay_policy':'disabled','confirmed_relay_policy':'disabled',
            'requested_relay_only':False,'confirmed_relay_only':False,'requested_relay_auth_configured':False,
            'confirmed_relay_auth_configured':False,'relay_only_route_proven':False,
            'requested_parallelism':1,'confirmed_parallelism':1,'receiver_startup_step':'confirmed',
            'ticket_path_validated':True,'ticket_envelope_validated':True,'ticket_stdin_no_preamble':True,
            'verified':False,'start_utc':'2026-12-30T00:00:00.0000000Z','end_utc':'2026-12-30T00:15:10.0000000Z',
            'result':'probe-pass' if passed else 'probe-fail',
            'probe':{'scope':'bounded verified-piece throughput only; NOT full-model verification',
                     'profile':'Cold','long_direct_probe':True,'long_direct_path_result':'pass',
                     'cache_profile_result':'pass','resume_result':'not-applicable','network_result':yes(network),
                     'dual_relay_observation_result':'not-applicable','required_contributing_sources':None,
                     'required_distinct_relay_endpoints':None,'minimum_goodput_bps':524288,'minimum_reused_bytes':None,
                     'required_cold_reused_bytes':0,'result':yes(passed),'elapsed_ms':900000,'peer_bytes':total,
                     'reused_bytes':0,'origin_bytes':0,'verified_goodput_bps':whole,'recent_window_ms':120000,
                     'recent_verified_goodput_bps':recent,'remaining_bytes':size-total,
                     'recent_rate_eta_seconds':(size-total+recent-1)//recent if recent else None,
                     'first_verified_progress_ms':first,'max_sampled_progress_gap_ms':max_gap,
                     'final_contributing_sources':int(total>0),'max_sampled_distinct_relay_endpoints':None,
                     'recent_dual_progress_observation_result':'fail','recent_first_window_max_endpoint_groups':0,
                     'recent_second_window_max_endpoint_groups':0,'recent_source_progress':recent_rows,
                     'long_window':{'minimum_rolling_verified_goodput_bps':minimum,'rolling_windows':n_steps-width+1,
                                    'missing_rolling_windows':0,'maximum_observation_gap_ms':step,
                                    'coverage_proven':cadence,'result':yes(long)},'samples':rows}}
    if v15:
        receipt['probe'].update(interval_target_ms=10000,post_300_max_observation_gap_ms=step,post_300_coverage_proven=cadence)
        receipt['probe']['long_window']['post_300_max_observation_gap_ms']=step
    return receipt


class Audit(unittest.TestCase):
    def audit(self,r):return A['verify_report'](r,SOURCE,BINARY,1)
    def valid(self):return fixture([2*PIECE]*60)
    def rejects(self, fn):
        with self.assertRaises(ValueError):fn()
    def test_pass(self):
        out=self.audit(self.valid());self.assertEqual(out['result'],'consistent-probe-pass')
        self.assertEqual(out['overall_bps'],559240);self.assertEqual(out['rolling']['rolling_windows'],53)
    def test_v15_cadence_and_legacy_scope(self):
        legacy=self.valid();self.assertFalse(self.audit(legacy)['v15_cadence_proven'])
        self.rejects(lambda:A['verify_report'](legacy,SOURCE,BINARY,1,require_v15=True))
        good=fixture([2*PIECE]*90,step=10000,v15=True)
        out=A['verify_report'](good,SOURCE,BINARY,1,require_v15=True)
        self.assertTrue(out['v15_cadence_proven']);self.assertEqual(out['result'],'consistent-probe-pass')
        bad=fixture([2*PIECE]*60,v15=True)
        out=A['verify_report'](bad,SOURCE,BINARY,1,require_v15=True)
        self.assertFalse(out['v15_cadence_proven']);self.assertEqual(out['result'],'consistent-probe-fail')
        good['probe']['post_300_max_observation_gap_ms']=9999
        self.rejects(lambda:self.audit(good))

    def test_slow_is_consistent_failure_not_invalid(self):
        out=self.audit(fixture([PIECE]*60));self.assertEqual(out['result'],'consistent-probe-fail')
        self.assertEqual(out['network_gate'],'fail')
    def test_current_window_failure_even_with_good_lifetime_and_recent(self):
        out=self.audit(fixture([4*PIECE]*11+[PIECE]*8+[4*PIECE]*41));
        self.assertEqual(out['network_gate'],'pass');self.assertEqual(out['rolling']['result'],'fail')
        self.assertEqual(out['rolling']['minimum_rolling_verified_goodput_bps'],279620)
        self.assertEqual(out['result'],'consistent-probe-fail')
    def test_outage_and_zero_progress(self):
        out=self.audit(fixture([4*PIECE]*11+[0]*8+[4*PIECE]*41));self.assertEqual(out['max_sampled_gap_ms'],135000)
        self.assertEqual(out['result'],'consistent-probe-fail');self.assertEqual(out['rolling']['minimum_rolling_verified_goodput_bps'],0)
        self.assertEqual(self.audit(fixture([0]*60))['result'],'consistent-probe-fail')
    def test_cold_reuse_not_pass(self):
        r=self.valid();p=r['probe'];reuse=PIECE
        for s in p['samples'][1:]:s['reused_bytes']=reuse
        p['reused_bytes']=reuse;p['remaining_bytes']-=reuse;p['recent_rate_eta_seconds']=(p['remaining_bytes']+p['recent_verified_goodput_bps']-1)//p['recent_verified_goodput_bps']
        r['result']='probe-fail';p['result']='fail';p['cache_profile_result']='fail'
        self.assertEqual(self.audit(r)['cold_gate'],'fail')
    def test_route_unknown_not_pass(self):
        r=self.valid();p=r['probe']
        for s in p['samples'][1:]:s['direct_bytes']-=PIECE;s['unknown_bytes']=PIECE
        r['result']='probe-fail';p['result']='fail';p['long_direct_path_result']='fail'
        self.assertEqual(self.audit(r)['direct_gate'],'fail')
    def test_tampered_claims(self):
        for key,val in [('result','probe-fail'),('binary_sha256','c'*64),('source_sha','d'*40),('confirmed_parallelism',6),('verified',True),('failure_stage','owned-receiver-cleanup')]:
            with self.subTest(key=key):
                r=self.valid();r[key]=val;self.rejects(lambda:self.audit(r))
        for key,val in [('recent_verified_goodput_bps',999999),('first_verified_progress_ms',1),('cache_profile_result','fail'),('remaining_bytes',0),('final_contributing_sources',True)]:
            with self.subTest(key=key):
                r=self.valid();r['probe'][key]=val;self.rejects(lambda:self.audit(r))
    def test_bad_samples(self):
        def probe_case(fn):
            r=self.valid();fn(r['probe']['samples']);self.rejects(lambda:self.audit(r))
        probe_case(lambda a:a[2].update(origin_bytes=1))
        probe_case(lambda a:a[2].update(peer_bytes=1))
        probe_case(lambda a:a[2].update(selected_path_kinds=['relay']))
        probe_case(lambda a:a[2].update(selected_relay_endpoint_slots=[0]))
        probe_case(lambda a:a[2].update(source_progress=[{'slot':1,'verified_bytes':a[2]['peer_bytes']}]))
        probe_case(lambda a:a[2].update(contributing_sources=True))
        probe_case(lambda a:a.__delitem__(slice(10,12)))
        probe_case(lambda a:a[0].update(elapsed_ms=1))
        probe_case(lambda a:a[2].update(direct_bytes=1))
    def test_cross_receipt_identity_and_json_types(self):
        r=self.valid();r['end_utc']='2026-12-30T00:14:00.0000000Z';self.rejects(lambda:self.audit(r))
        r=self.valid();r['probe']['long_window']['rolling_windows']=53.0;self.rejects(lambda:self.audit(r))
        r=self.valid();r['probe']['recent_source_progress'][0]['slot']=False;self.rejects(lambda:self.audit(r))
        r=self.valid();self.rejects(lambda:A['verify_report'](r,SOURCE,BINARY,True))
    def test_read_exact_original_and_cli_exit_states(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/'p2p-model-report.json';args=[sys.executable,str(SCRIPT),'--report',str(p),'--source-sha',SOURCE,'--binary-sha256',BINARY,'--parallelism','1']
            for r,rc in [(self.valid(),0),(fixture([PIECE]*60),1)]:
                raw=json.dumps(r).encode();p.write_bytes(raw);h=hashlib.sha256(raw).hexdigest()
                proc=subprocess.run(args+['--report-sha256',h.upper()],capture_output=True,text=True,check=False)
                self.assertEqual(proc.returncode,rc);self.assertEqual(json.loads(proc.stdout)['report_sha256'],h)
                proc=subprocess.run(args+['--report-sha256','0'*64],capture_output=True,text=True,check=False)
                self.assertEqual(proc.returncode,2);self.assertNotIn(str(p),proc.stdout)
            raw=b'{"result":"a","result":"b"}';p.write_bytes(raw);self.rejects(lambda:A['read_pinned'](p,hashlib.sha256(raw).hexdigest()))
            q=Path(td)/'link.json';q.symlink_to(p);self.rejects(lambda:A['read_pinned'](q,hashlib.sha256(raw).hexdigest()))


if __name__=='__main__': unittest.main(verbosity=2)
