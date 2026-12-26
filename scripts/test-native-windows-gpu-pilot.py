#!/usr/bin/env python3
"""Isolated, explicitly authorized native Windows CUDA inference acceptance.

Requires an independently verified Windows GPU candidate and already present
exact weights/runtime DLLs. No downloads, installation, WSL, remote services,
production changes or global environment changes. Missing telemetry fails.
"""
import argparse
import json
import math
import os
from pathlib import Path
import re
import runpy
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parent
BASE = runpy.run_path(str(ROOT / 'test-runtime-resilience.py'))
GPU = runpy.run_path(str(ROOT / 'test-gpu-acceptance.py'))
IDENT = runpy.run_path(str(ROOT / 'windows-gpu-identity.py'))
WDDM = runpy.run_path(str(ROOT / 'windows-gpu-evidence.py'))
require = GPU['require']
sha = BASE['file_sha']
DLLS = {
    'cublas64_13.dll': '6abcf26071ff69bb01346613f05abac085778efb8a7a9f91e23da478e3938562',
    'cublasLt64_13.dll': 'fdcaca4277a72f87607f9804bf845ea8bb77785c97abb74179bdab058028c046',
}


def isolated_env(root, runtime, windows, gpu_uuid):
    # No inherited PATH, HOME, endpoint secrets, proxies or CUDA selector.
    system = windows / 'System32'
    return {
        'SystemRoot': str(windows), 'WINDIR': str(windows), 'PATH': os.pathsep.join(map(str, (runtime, system, windows))),
        'TEMP': str(root), 'TMP': str(root), 'HOME': str(root), 'USERPROFILE': str(root),
        'APPDATA': str(root/'appdata'), 'LOCALAPPDATA': str(root/'localappdata'),
        'XDG_CONFIG_HOME': str(root/'config'), 'XDG_DATA_HOME': str(root/'data'),
        'XDG_CACHE_HOME': str(root/'cache'), 'CUDA_VISIBLE_DEVICES': gpu_uuid,
        'BURNCLOUD_DEBUG': '1', 'BURNCLOUD_HOST': '127.0.0.1:0',
        'BURNCLOUD_MODELS': str(root/'models'), 'BURNCLOUD_REGISTRY': 'off',
        'BURNCLOUD_P2P': 'off', 'BURNCLOUD_MAX_QUEUE': '1',
        'BURNCLOUD_MAX_LOADED_MODELS': '1', 'BURNCLOUD_NUM_THREAD': '1',
        'TOKIO_WORKER_THREADS': '2',
    }


class NativeServer(BASE['Server']):
    def start(self):
        self.generation += 1
        log = self.root / f'server-{self.generation}.log'
        with log.open('xb') as output:
            self.proc = subprocess.Popen([str(self.binary), 'serve'], cwd=self.root,
                                         env=self.env, stdin=subprocess.DEVNULL,
                                         stdout=output, stderr=output)
        deadline = time.monotonic()+30
        while time.monotonic() < deadline:
            require(self.proc.poll() is None,'native server exited before listening')
            match = re.search(r'http://127\.0\.0\.1:([0-9]+)',log.read_text(errors='replace'))
            if match:
                require(0 < int(match.group(1)) < 65536,'invalid loopback port')
                self.base=match.group()
                status,runtime=self.request('/api/runtime',timeout=5)
                require(status==200 and runtime['runtime']=='burncloud-node' and runtime['inference'] is True,
                        'unexpected native runtime')
                return runtime
            time.sleep(.1)
        raise ValueError('native server did not listen')


def preflight(args):
    require(sys.platform == 'win32', 'native Windows only')
    require(args.authorized_nonproduction and re.fullmatch(r'[0-9a-f]{40}', args.source_sha)
            and re.fullmatch(r'[0-9a-f]{64}', args.sha256), 'exact authorized candidate required')
    require(args.binary.name.lower() == 'burncloud.exe' and sha(args.binary) == args.sha256,
            'candidate executable SHA mismatch')
    require(sha(args.chat) == BASE['CHAT_SHA'] and sha(args.embed) == BASE['EMBED_SHA'],
            'GGUF fixture mismatch')
    # Avoid DLL search-order surprises: the expected two DLLs must be next to
    # the independently verified executable, not merely present on global PATH.
    require(args.binary.parent == args.runtime, 'stage exact DLLs alongside candidate first')
    for name, digest in DLLS.items():
        require(sha(args.runtime/name) == digest, 'unexpected CUDA runtime DLL digest')
    require(not (args.runtime/'nvcuda.dll').exists() and not (args.runtime/'nvcudart_hybrid64.dll').exists(),
            'do not stage CUDA driver or hybrid loader DLLs')
    require(not args.report.exists(), 'report must be a new file')
    return IDENT['select_device'](IDENT['CudaDriver'](), args.gpu_uuid)


def process_probe(server, args, environment, powershell, expected_ticks=None):
    server.proc.poll()
    require(server.proc.returncode is None, 'candidate process exited')
    fixed = r"""
$ErrorActionPreference='Stop'
$p=Get-Process -Id ([int]$env:BC_TEST_PID) -ErrorAction Stop
if ([IO.Path]::GetFullPath($p.Path) -ine $env:BC_TEST_PATH) { throw 'candidate path differs' }
$t=$p.StartTime.ToUniversalTime().Ticks
if ($env:BC_TEST_TICKS -ne '' -and $t -ne [long]$env:BC_TEST_TICKS) { throw 'candidate start differs' }
$modules=@($p.Modules | Where-Object { $_.ModuleName -in @('nvcuda.dll','nvcudart_hybrid64.dll','cublas64_13.dll','cublasLt64_13.dll') } | Select-Object ModuleName,FileName)
[ordered]@{process_id=$p.Id;start_utc_ticks=$t;modules=$modules} | ConvertTo-Json -Depth 5 -Compress
"""
    result = subprocess.run([str(powershell), '-NoProfile', '-NonInteractive', '-Command', fixed],
                            env={**environment, 'BC_TEST_PID':str(server.proc.pid), 'BC_TEST_PATH':str(args.binary),
                                 'BC_TEST_TICKS':str(expected_ticks) if expected_ticks is not None else ''},
                            cwd=server.root, stdin=subprocess.DEVNULL, capture_output=True, timeout=15, check=True)
    data = json.loads(result.stdout)
    require(data['process_id'] == server.proc.pid and server.proc.poll() is None, 'process identity changed')
    require(type(data['start_utc_ticks']) is int and data['start_utc_ticks'] > 0, 'missing process start')
    if expected_ticks is not None:
        require(data['start_utc_ticks'] == expected_ticks, 'process start changed')
    return data


def verify_modules(probe, runtime, windows):
    # Do not return local paths or unrelated process data in the report.
    modules = {}
    for row in probe['modules']:
        name = row['ModuleName'].lower()
        require(name not in modules, 'duplicate loaded library identity')
        modules[name] = Path(row['FileName']).resolve(strict=True)
    for dll, digest in DLLS.items():
        path = modules.get(dll.lower())
        require(path == (runtime/dll).resolve(strict=True) and sha(path) == digest,
                'candidate did not map exact pinned cuBLAS DLL')
    driver = modules.get('nvcuda.dll')
    system = (windows/'System32').resolve(strict=True)
    require(driver is not None and driver.is_relative_to(system), 'real System32 CUDA driver mapping missing')
    hybrid=modules.get('nvcudart_hybrid64.dll')
    if hybrid is not None:
        require(hybrid.is_relative_to(system), 'unexpected mapped CUDA hybrid runtime')
    return {'driver_mapped':True, 'pinned_cublas_mapped':True,
            'hybrid_loader_mapped':hybrid is not None}


def sample(server, environment, powershell, ticks):
    require(server.proc.poll() is None, 'candidate exited before telemetry')
    r = subprocess.run([str(powershell), '-NoProfile', '-NonInteractive', '-File',
                        str(ROOT/'windows-gpu-telemetry.ps1'), '-TargetProcessId',
                        str(server.proc.pid), '-ExpectedBinary', str(server.binary),
                        '-ExpectedStartUtcTicks', str(ticks)], env=environment,
                       cwd=server.root, stdin=subprocess.DEVNULL, capture_output=True,
                       check=True, timeout=20)
    require(server.proc.poll() is None, 'candidate exited during telemetry')
    return json.loads(r.stdout)


def request_fixture(server, modality, positive):
    require(modality in ('chat','embed') and type(positive) is bool, 'invalid test arm')
    options = {'num_gpu': 10000 if positive else 0, 'num_thread':1,
               'temperature':0, 'num_predict':16, 'seed':42}
    require(options['num_gpu'] == (10000 if positive else 0), 'explicit placement required')
    if modality == 'chat':
        path='/api/generate'
        payload={'model':'gpu-check','prompt':'What is the capital of France?','stream':False,
                 'keep_alive':'60s','options':options}
        def verify(body):
            require(body.get('done') is True and body.get('eval_count',0)>0
                    and 'Paris' in body.get('response',''), 'real chat fixture failed')
            return body['eval_count']
    else:
        path='/api/embed'
        payload={'model':'gpu-check','input':'hello world','keep_alive':'60s','options':options}
        def verify(body):
            vector=body.get('embeddings',[[]])[0]
            require(len(vector)==384 and all(type(x) in (float,int) and math.isfinite(x) for x in vector),
                    'real embedding fixture failed')
            return len(vector)
    return path, payload, verify


def arm(args, device, windows, powershell, modality, positive):
    label=modality+('-gpu' if positive else '-cpu-control')
    model, pin=(args.chat,BASE['CHAT_SHA']) if modality=='chat' else (args.embed,BASE['EMBED_SHA'])
    with tempfile.TemporaryDirectory(prefix='burncloud-win-gpu-',dir=args.work_dir) as temp:
        root=Path(temp)
        server=NativeServer(args.binary,root,1)
        environment=isolated_env(root,args.runtime,windows,args.gpu_uuid)
        server.env=environment
        try:
            runtime=server.start()
            require(runtime['gpu_offload_supported'] is True, 'candidate lacks CUDA offload support')
            probe=process_probe(server,args,environment,powershell)
            ticks=probe['start_utc_ticks']; pid=server.proc.pid
            server.install('gpu-check',model,pin)
            require(server.checked('/api/ps')['models']==[], 'already resident model')
            baseline=WDDM['summarize']([sample(server,environment,powershell,ticks)],pid,ticks,device)
            path,payload,verify=request_fixture(server,modality,positive)
            verify(server.checked(path,payload))
            require(any(m.get('name')=='gpu-check:latest' and m.get('digest')==pin
                        for m in server.checked('/api/ps')['models']), 'pinned warm model missing')
            observations=[]; errors=[]; done=threading.Event()
            def observe():
                try:
                    while not done.is_set():
                        observations.append(sample(server,environment,powershell,ticks))
                        done.wait(.25)
                except Exception as exc:
                    errors.append(type(exc).__name__)
            worker=threading.Thread(target=observe,daemon=True)
            calls=units=0; start=time.monotonic(); worker.start()
            try:
                while time.monotonic()-start < args.seconds or calls<2:
                    require(time.monotonic()-start<args.seconds+120,'bounded workload expired')
                    units+=verify(server.checked(path,payload)); calls+=1
            finally:
                done.set(); worker.join(timeout=25)
            require(not worker.is_alive() and not errors, 'bounded WDDM observation failed')
            workload=WDDM['summarize'](observations,pid,ticks,device)
            placement=GPU['device_buffer_and_layers']((root/'server-1.log').read_text(errors='replace'))
            if positive:
                require(placement['layers_offloaded']>0 and placement['cuda_device_model_buffer_mib']>0,
                        'positive GPU placement not proven')
                mapping=verify_modules(process_probe(server,args,environment,powershell,ticks),args.runtime,windows)
            else:
                require(placement['layers_offloaded']==0 and placement['cuda_device_model_buffer_mib']==0,
                        'CPU control placed model on CUDA')
                mapping={}
            server.verify('gpu-check',pin)
            server.checked('/api/generate',{'model':'gpu-check','prompt':'','stream':False,'keep_alive':0})
            require(server.checked('/api/ps')['models']==[], 'explicit unload did not clear residency')
            process_probe(server,args,environment,powershell,ticks)
            server.stop()
            restart=server.start()
            require(restart['version']==runtime['version'] and restart['gpu_offload_supported'] is True,
                    'runtime changed on restart')
            again=process_probe(server,args,environment,powershell)
            require(again['start_utc_ticks']>ticks,'restart did not establish a new process instance')
            require(server.checked('/api/ps')['models']==[],'unexpected resident model after restart')
            server.verify('gpu-check',pin)
            verify(server.checked(path,payload))
            restart_placement=GPU['device_buffer_and_layers']((root/'server-2.log').read_text(errors='replace'))
            if positive:
                require(restart_placement['layers_offloaded']>0 and restart_placement['cuda_device_model_buffer_mib']>0,
                        'GPU placement missing after restart')
                verify_modules(process_probe(server,args,environment,powershell,again['start_utc_ticks']),args.runtime,windows)
            else:
                require(restart_placement['layers_offloaded']==0 and restart_placement['cuda_device_model_buffer_mib']==0,
                        'CPU control GPU placement on restart')
            server.checked('/api/generate',{'model':'gpu-check','prompt':'','stream':False,'keep_alive':0})
            require(server.checked('/api/ps')['models']==[],'restart unload failed')
            return {'label':label,'pin':pin,'runtime_version':runtime['version'],
                    'requested_num_gpu':payload['options']['num_gpu'],'calls':calls,'output_units':units,
                    'placement':placement, 'baseline':baseline,'workload':workload,'mapping':mapping,
                    'process_id':pid,'start_utc_ticks':ticks,'model_unloaded':True,'real_inference':True,
                    'restart_inference':True,'restart_placement':restart_placement}
        finally:
            server.stop()


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('binary','runtime','chat','embed','report','work-dir'):
        p.add_argument('--'+name,type=Path,required=True)
    p.add_argument('--source-sha',required=True)
    p.add_argument('--sha256',required=True)
    p.add_argument('--gpu-uuid',required=True)
    p.add_argument('--authorized-nonproduction',action='store_true',required=True)
    p.add_argument('--seconds',type=int,choices=range(15,61),default=30)
    a=p.parse_args()
    for name in ('binary','runtime','chat','embed','work_dir'):
        setattr(a,name,getattr(a,name).resolve(strict=True))
    device=preflight(a)
    windows=Path(os.environ['SystemRoot']).resolve(strict=True)
    powershell=windows/'System32/WindowsPowerShell/v1.0/powershell.exe'
    require(powershell.is_file(),'native Windows PowerShell unavailable')
    results=[]
    for modality in ('chat','embed'):
        control=arm(a,device,windows,powershell,modality,False)
        gpu=arm(a,device,windows,powershell,modality,True)
        WDDM['require_positive'](control['workload'],gpu['baseline'],gpu['workload'])
        results.extend([control,gpu])
    require(sha(a.binary)==a.sha256 and sha(a.chat)==BASE['CHAT_SHA']
            and sha(a.embed)==BASE['EMBED_SHA'],'candidate or fixture mutated')
    record={'result':'pass','scope':'native isolated Windows CUDA chat/embedding pilot only; not SLA or release',
            'source_sha':a.source_sha,'binary_sha256':a.sha256,'selected_gpu':device,
            'arms':results, 'all_processes_stopped':True}
    with a.report.open('x',encoding='utf-8') as f:
        json.dump(record,f,indent=2); f.write('\n')
    print('PASS actual isolated native Windows GPU pilot; see report.')


if __name__=='__main__':
    main()
