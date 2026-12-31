#!/usr/bin/env python3
"""Read-only independent audit of a redacted, owner-pinned single-source 900s report.

No network, ticket, private key, actual model, or device access. The original
hash must be supplied independently by the operator. A consistent report
is not hardware attestation, source revocation proof, or release approval.
"""
import argparse
import bisect
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import stat

PIN = '7485fe6f11af29433bc51cab58009521f205840f5b4ae3a32fa7f92e8534fdf5'
SIZE = 2497280256
MODEL = 'qwen3-4b-pilot:q4_k_m'
MIN = 524288
DURATION = 900000
ROUTES = ('direct_bytes', 'relay_bytes', 'unknown_bytes')


class AuditError(ValueError):
    pass


def need(ok, message):
    if not ok:
        raise AuditError(message)


def count(x, *, maximum=2**63-1):
    need(type(x) is int and 0 <= x <= maximum, 'invalid observation integer')
    return x


def pin(x, n=64):
    need(type(x) is str and re.fullmatch(f'[0-9a-f]{{{n}}}', x) is not None, 'invalid independent pin')
    return x


def same_type_value(actual, expected):
    if type(actual) is not type(expected):
        return False
    if type(expected) is list:
        return len(actual) == len(expected) and all(same_type_value(a,b) for a,b in zip(actual,expected))
    if type(expected) is dict:
        return actual.keys()==expected.keys() and all(same_type_value(actual[k],v) for k,v in expected.items())
    return actual==expected


def exact(obj, key, expected):
    need(key in obj and same_type_value(obj[key], expected),
         'report field differs from independent contract: ' + key)


def without_duplicate_keys(pairs):
    out = {}
    for key, value in pairs:
        need(key not in out, 'duplicate JSON member')
        out[key] = value
    return out


def reject_constant(_):
    raise AuditError('nonfinite JSON value')


def read_pinned(path, expected_sha):
    pin(expected_sha)
    p = Path(path)
    need(p.suffix.lower()=='.json', 'only redacted JSON receipts are accepted')
    info = p.lstat()
    need(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= 2 * 1024 * 1024,
         'redacted report must be a bounded regular file')
    fd = os.open(p, os.O_RDONLY | getattr(os, 'O_BINARY', 0) | getattr(os, 'O_NOFOLLOW', 0))
    with os.fdopen(fd, 'rb') as f:
        opened = os.fstat(f.fileno())
        need(stat.S_ISREG(opened.st_mode) and (opened.st_dev, opened.st_ino, opened.st_size) ==
             (info.st_dev, info.st_ino, info.st_size), 'redacted report changed before reading')
        raw = f.read(2 * 1024 * 1024 + 1)
    need(len(raw) == info.st_size and hashlib.sha256(raw).hexdigest() == expected_sha,
         'redacted original receipt SHA-256 mismatch')
    try:
        j = json.loads(raw, object_pairs_hook=without_duplicate_keys, parse_constant=reject_constant)
    except (UnicodeError, json.JSONDecodeError):
        raise AuditError('malformed redacted report') from None
    need(type(j) is dict, 'redacted report must be an object')
    return j


def utc(x):
    need(type(x) is str and len(x) <= 40 and re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,7})?(?:Z|\+00:00)', x),
         'invalid UTC timestamp')
    try:
        return dt.datetime.fromisoformat(x.replace('Z', '+00:00'))
    except ValueError:
        raise AuditError('invalid UTC timestamp') from None


def verify_report(report, source, binary, parallelism, *, require_v15=False):
    pin(source, 40); pin(binary)
    need(type(parallelism) is int and parallelism in (1, 6), 'expected declared direct parallelism 1 or 6')
    for k, v in {
        'scope': 'native pinned Qwen3-4B model acquisition only; no GPU or production claim',
        'source_sha': source, 'binary_sha256': binary, 'model': MODEL, 'sha256': PIN, 'bytes': SIZE,
        'probe_profile': 'Cold', 'long_direct_probe': True, 'require_two_relay_endpoints': False,
        'relay_allowed': False, 'requested_relay_policy': 'disabled', 'confirmed_relay_policy': 'disabled',
        'requested_relay_only': False, 'confirmed_relay_only': False, 'requested_relay_auth_configured': False,
        'relay_only_route_proven': False, 'requested_parallelism': parallelism, 'confirmed_parallelism': parallelism,
        'receiver_startup_step': 'confirmed', 'ticket_path_validated': True,
        'ticket_envelope_validated': True, 'ticket_stdin_no_preamble': True, 'verified': False,
    }.items():
        exact(report, k, v)
    need('confirmed_relay_auth_configured' in report and (report['confirmed_relay_auth_configured'] is None or report['confirmed_relay_auth_configured'] is False), 'unexpected relay authentication')
    need(not any(k in report for k in ('failure_stage', 'failure_type', 'transfer', 'long_probe_early_exit')),
         'not a completed bounded probe receipt')
    probe = report.get('probe')
    need(type(probe) is dict, 'missing completed probe receipt')
    for k,v in {
        'scope':'bounded verified-piece throughput only; NOT full-model verification', 'profile':'Cold',
        'long_direct_probe':True, 'resume_result':'not-applicable', 'dual_relay_observation_result':'not-applicable',
        'required_contributing_sources':None, 'required_distinct_relay_endpoints':None,
        'minimum_goodput_bps':MIN,'minimum_reused_bytes':None,'required_cold_reused_bytes':0,
    }.items():
        exact(probe,k,v)
    rows=probe.get('samples')
    need(type(rows) is list and 2 <= len(rows) <= 1000, 'invalid bounded observation series')
    times=[]; values=[]; reuses=[]; progresses=[]; prior_route=[0,0,0]; first=None; last=None; max_gap=0
    prior_progress={}; prior_count=0
    for row in rows:
        need(type(row) is dict, 'invalid sample object')
        ms=count(row.get('elapsed_ms'),maximum=DURATION+30000); n=count(row.get('peer_bytes'),maximum=SIZE)
        reuse=count(row.get('reused_bytes'),maximum=SIZE); exact(row,'origin_bytes',0)
        need(n+reuse<=SIZE,'sample exceeds independent model length')
        if not times:
            need(ms==0 and n==0 and reuse==0,'missing exact cold zero baseline')
        else:
            need(ms>times[-1] and n>=values[-1] and reuse>=reuses[-1], 'nonmonotonic probe accounting')
        if n>(values[-1] if values else 0):
            if first is None: first=ms
            if last is not None: max_gap=max(max_gap,ms-last)
            last=ms
        route=[count(row.get(k),maximum=SIZE) for k in ROUTES]
        need(sum(route)==n and all(x>=y for x,y in zip(route,prior_route)), 'invalid sampled route conservation')
        prior_route=route
        kinds=row.get('selected_path_kinds'); slots=row.get('selected_relay_endpoint_slots')
        need(type(kinds) is list and len(kinds)<=32 and all(type(x) is str and x in ('direct_ipv4','direct_ipv6','unknown') for x in kinds), 'non-direct or invalid observed path')
        need(type(slots) is list and not slots, 'unexpected relay endpoint observation')
        contributors=count(row.get('contributing_sources'),maximum=1)
        need(contributors>=prior_count and bool(contributors)==bool(n), 'invalid single-source observation')
        progress=row.get('source_progress')
        need(type(progress) is list and len(progress)==contributors,'missing anonymous source progress')
        curr={}
        for item in progress:
            need(type(item) is dict and set(item)=={'slot','verified_bytes'},'invalid anonymous contribution row')
            slot=count(item['slot'],maximum=31); amount=count(item['verified_bytes'],maximum=SIZE)
            need(amount>0 and slot not in curr and amount>=prior_progress.get(slot,0),'regressing anonymous source progress')
            curr[slot]=amount
        need(set(prior_progress)<=set(curr) and sum(curr.values())==n,'anonymous source conservation failed')
        prior_progress=curr; prior_count=contributors
        times.append(ms); values.append(n); reuses.append(reuse); progresses.append(curr)
    end=times[-1]; total=values[-1]; reuse=reuses[-1]
    need(DURATION<=end<=DURATION+30000, 'probe did not run requested duration')
    if last is not None: max_gap=max(max_gap,end-last)
    whole=total*1000//end
    pos=bisect.bisect_right(times,end-120000)-1
    need(pos>=0 and 120000<=end-times[pos]<=150000,'missing recent observation window')
    span=end-times[pos]; recent=(total-values[pos])*1000//span
    rolling=[]; missing=0
    for i, now in enumerate(times):
        if now<120000: continue
        b=bisect.bisect_right(times,now-120000)-1
        if b<0 or not 120000<=now-times[b]<=150000:
            missing+=1; continue
        rolling.append((values[i]-values[b])*1000//(now-times[b]))
    max_observation=max(y-x for x,y in zip(times,times[1:]))
    minimum=min(rolling) if rolling else None
    cadence_keys={'interval_target_ms','post_300_max_observation_gap_ms','post_300_coverage_proven'}
    new_cadence=bool(cadence_keys.intersection(probe))
    need(not require_v15 or new_cadence, 'historic receipt cannot prove v1.5 cadence')
    post_300_gap=max(max(0,y-max(x,300000)) for x,y in zip(times,times[1:]))
    post_300_pass=post_300_gap<=13500
    if new_cadence:
        exact(probe,'interval_target_ms',10000)
        exact(probe,'post_300_max_observation_gap_ms',post_300_gap)
        exact(probe,'post_300_coverage_proven',post_300_pass)
    coverage=max_observation<=30000 and missing==0 and len(rolling)>=2 and (not new_cadence or post_300_pass)
    long_pass=coverage and minimum is not None and minimum>=MIN
    network_pass=(not new_cadence or post_300_pass) and whole>=MIN and recent>=MIN and max_gap<=60000 and first is not None and first<=60000
    direct_pass=prior_route==[total,0,0]; cold_pass=reuse==0
    passes=network_pass and direct_pass and cold_pass and long_pass
    yes=lambda x:'pass' if x else 'fail'
    long_expected={'minimum_rolling_verified_goodput_bps':minimum,'rolling_windows':len(rolling),
                   'missing_rolling_windows':missing,'maximum_observation_gap_ms':max_observation,
                   'coverage_proven':coverage,'result':yes(long_pass)}
    if new_cadence:
        long_expected['post_300_max_observation_gap_ms']=post_300_gap
    long_actual=probe.get('long_window')
    need(type(long_actual) is dict,'missing rolling-window result')
    for k,v in long_expected.items(): exact(long_actual,k,v)
    remaining=SIZE-total-reuse
    midpoint=bisect.bisect_right(times,end-60000)-1
    need(pos<midpoint<len(times)-1,'missing recent midpoint')
    recent_rows=[{'slot':slot,'first_window_verified_bytes':progresses[midpoint].get(slot,0)-progresses[pos].get(slot,0),
                  'second_window_verified_bytes':amount-progresses[midpoint].get(slot,0)} for slot,amount in progresses[-1].items()]
    for k,v in {
        'long_direct_path_result':yes(direct_pass),'network_result':yes(network_pass),'cache_profile_result':yes(cold_pass),
        'result':yes(passes),'elapsed_ms':end,'peer_bytes':total,'reused_bytes':reuse,'origin_bytes':0,
        'verified_goodput_bps':whole,'recent_window_ms':span,'recent_verified_goodput_bps':recent,
        'remaining_bytes':remaining,'recent_rate_eta_seconds':(remaining+recent-1)//recent if recent else None,
        'first_verified_progress_ms':first,'max_sampled_progress_gap_ms':max_gap,
        'final_contributing_sources':prior_count,'max_sampled_distinct_relay_endpoints':None,
        'recent_dual_progress_observation_result':'fail','recent_first_window_max_endpoint_groups':0,
        'recent_second_window_max_endpoint_groups':0,'recent_source_progress':recent_rows,
    }.items(): exact(probe,k,v)
    exact(report,'result','probe-pass' if passes else 'probe-fail')
    start=utc(report.get('start_utc')); finish=utc(report.get('end_utc'))
    need((finish-start).total_seconds()*1000>=end-1000,'wall time shorter than observed probe')
    return {'result':'consistent-probe-pass' if passes else 'consistent-probe-fail',
            'scope':'independent arithmetic on owner-pinned redacted receiver report only; not source revocation, full model, WAN topology, hardware or release attestation',
            'sample_count':len(rows),'observed_elapsed_ms':end,'peer_bytes':total,'reused_bytes':reuse,'origin_bytes':0,
            'direct_bytes':prior_route[0],'relay_bytes':prior_route[1],'unknown_bytes':prior_route[2],
            'overall_bps':whole,'recent_bps':recent,'recent_window_ms':span,'first_sampled_verified_ms':first,
            'max_sampled_gap_ms':max_gap,'rolling':long_expected,'network_gate':yes(network_pass),
            'v15_cadence_proven':new_cadence and post_300_pass,
            'direct_gate':yes(direct_pass),'cold_gate':yes(cold_pass)}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for key in ('report','report-sha256','source-sha','binary-sha256'):
        p.add_argument('--'+key, required=True)
    p.add_argument('--parallelism', type=int, choices=(1,6), required=True)
    p.add_argument('--require-v15',action='store_true',help='Require the independently verified 10-second post-300s cadence')
    a=p.parse_args()
    try:
        receipt=read_pinned(a.report,a.report_sha256.lower())
        result=verify_report(receipt,a.source_sha.lower(),a.binary_sha256.lower(),a.parallelism,require_v15=a.require_v15)
        result['report_sha256']=a.report_sha256.lower()
        print(json.dumps(result,sort_keys=True))
        return 0 if result['result']=='consistent-probe-pass' else 1
    except AuditError as e:
        # Messages are fixed schema diagnostics; never print report contents.
        print(json.dumps({'result':'inconsistent-or-incomplete','reason':str(e)}))
        return 2
    except (OSError, ValueError, TypeError, KeyError, OverflowError, RecursionError):
        print(json.dumps({'result':'inconsistent-or-incomplete','reason':'unreadable or invalid redacted receipt'}))
        return 2


if __name__=='__main__':
    raise SystemExit(main())
