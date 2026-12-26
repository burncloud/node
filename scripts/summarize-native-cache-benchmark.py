#!/usr/bin/env python3
"""Check actual cold/warm native compiler-cache metrics, not GPU runtime."""
import argparse
import json
import math
from pathlib import Path
import re

GPU_KINDS = {"CUDA", "CUDA (Device code)", "PTX", "CUBIN"}


def require(condition, msg):
    if not condition:
        raise ValueError(msg)


def count_map(stats, key):
    values=stats[key]
    require(type(values) is dict and all(type(k) is str and type(v) is int and v>=0
                                        for k,v in values.items()), 'invalid cache count map')
    return values


def compare(cold,warm):
    for field,pattern in (('source_sha',r'[0-9a-f]{40}'),('source_tree',r'[0-9a-f]{40}'),
                          ('ci_run_id',r'[1-9][0-9]*')):
        require(cold[field]==warm[field] and isinstance(cold[field],str)
                and re.fullmatch(pattern,cold[field]),'different exact build identity')
    counts={}
    for label,row in (('cold',cold),('warm',warm)):
        require(row['arm']==label and type(row['elapsed_seconds']) in (int,float)
                and math.isfinite(row['elapsed_seconds']) and row['elapsed_seconds']>0,'invalid measured arm')
        require(type(row['native_sm86_cubins']) is int and row['native_sm86_cubins']>0,'missing real SM86 cubins')
        link=row['linkage']; require(link['result']=='static-evidence-pass','actual static linker gate missing')
        for key in ('binary_sha256','linker_map_sha256','cuda_lib_sha256','cudart_lib_sha256'):
            require(re.fullmatch(r'[0-9a-f]{64}',link[key]),'invalid static gate digest')
        stats=row['stats']; hits=count_map(stats,'cache_hits'); misses=count_map(stats,'cache_misses')
        adv=count_map(stats,'advanced_hits'); adv_misses=count_map(stats,'advanced_misses')
        # A single NVCC request may have several cached device/front-end
        # subcompilations. Do not incorrectly bound those counters by requests.
        require(sum(hits.values())==sum(adv.values()) and sum(misses.values())==sum(adv_misses.values()),
                'basic and compiler-specific counts do not reconcile')
        require(type(stats['compile_requests']) is int and stats['compile_requests']>0
                and type(stats['compile_fails']) is int and stats['compile_fails']>=0
                and all(type(stats[k]) is int and stats[k]>=0 for k in ('cache_read_errors','cache_write_errors')),
                'invalid or failed actual compiler requests')
        counts[label]={'hits':sum(hits.values()),'misses':sum(misses.values()),
                       'native_cuda_hits':sum(v for k,v in hits.items() if k in GPU_KINDS),
                       'native_cuda_misses':sum(v for k,v in misses.items() if k in GPU_KINDS),
                       'compiler_hits':adv,'compile_requests':stats['compile_requests'],
                       'cache_read_errors':stats['cache_read_errors'],'cache_write_errors':stats['cache_write_errors'],
                       'compile_fails':stats['compile_fails']}
    require(cold['native_sm86_cubins']==warm['native_sm86_cubins'],'cubins differ between arms')
    require(all(cold['linkage'][k]==warm['linkage'][k] for k in ('cuda_lib_sha256','cudart_lib_sha256')),
            'pinned toolkit linkage differs between arms')
    speed=cold['elapsed_seconds']/warm['elapsed_seconds']
    # Do not advertise a benefit if only Rust/C++ cache hits are observed.
    useful=counts['warm']['native_cuda_hits']>counts['cold']['native_cuda_hits'] and speed>=1.2 and counts['warm']['compile_fails']<=counts['cold']['compile_fails'] and all(
        counts[arm][key]==0 for arm in ('cold','warm') for key in ('cache_read_errors','cache_write_errors'))
    return {'result':'measured','source_sha':cold['source_sha'],'source_tree':cold['source_tree'],
            'ci_run_id':cold['ci_run_id'],'cold_seconds':cold['elapsed_seconds'],
            'warm_seconds':warm['elapsed_seconds'],'speedup':round(speed,3),'counts':counts,
            'native_cuda_cache_beneficial':useful,'recommendation':'consider opt-in cache' if useful else 'keep uncached acceptance',
            'scope':'same-runner fresh-target native Windows compile/link; not GPU runtime, not cross-run cache hit proof'}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('cold','warm','out'):
        p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args()
    result=compare(json.loads(a.cold.read_text(encoding='utf-8-sig')),json.loads(a.warm.read_text(encoding='utf-8-sig')))
    with a.out.open('x',encoding='utf-8') as f:
        json.dump(result,f,indent=2); f.write('\n')
    print(json.dumps(result,indent=2))


if __name__=='__main__':
    main()
