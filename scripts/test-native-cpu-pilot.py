#!/usr/bin/env python3
"""Native CPU pilot: exact executable, fixed GGUFs, no registry, P2P or Worker."""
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

base = runpy.run_path(str(Path(__file__).with_name('test-runtime-resilience.py')))


def windows_ram_reference():
    # Independent standard-library binding for the read-only host RAM API.
    # https://learn.microsoft.com/windows/win32/api/sysinfoapi/ns-sysinfoapi-memorystatusex
    import ctypes
    from ctypes import wintypes

    class MemoryStatusEx(ctypes.Structure):
        _fields_ = [
            ('length', wintypes.DWORD), ('load', wintypes.DWORD),
            ('total_phys', ctypes.c_uint64), ('avail_phys', ctypes.c_uint64),
            ('total_pagefile', ctypes.c_uint64), ('avail_pagefile', ctypes.c_uint64),
            ('total_virtual', ctypes.c_uint64), ('avail_virtual', ctypes.c_uint64),
            ('avail_extended_virtual', ctypes.c_uint64),
        ]

    status = MemoryStatusEx()
    status.length = ctypes.sizeof(status)
    kernel = ctypes.WinDLL('kernel32.dll', use_last_error=True, winmode=0x800)
    probe = kernel.GlobalMemoryStatusEx
    probe.argtypes = [ctypes.POINTER(MemoryStatusEx)]
    probe.restype = wintypes.BOOL
    if not probe(ctypes.byref(status)):
        raise ctypes.WinError(ctypes.get_last_error())
    assert 0 <= status.avail_phys <= status.total_phys and status.total_phys > 0
    return {'total_bytes': status.total_phys, 'available_bytes': status.avail_phys}



def observe_engine_plan(binary, root, env, actual_os):
    """Use the actual packaged CLI with a fresh profile and no engine files."""
    home = root / 'engine-plan-home'
    home.mkdir()
    clean = {k:v for k,v in env.items() if not k.upper().startswith(('BURNCLOUD_LLAMA_', 'OLAMA_LLAMA_', 'OLLAMA_LLAMA_'))}
    clean.update(HOME=str(home), USERPROFILE=str(home), APPDATA=str(home / 'roaming'), LOCALAPPDATA=str(home / 'local'))
    def plan(changes):
        proc = subprocess.run([str(binary), 'engine', 'plan'], env={**clean, **changes}, cwd=root,
                              stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=20, check=True)
        value = json.loads(proc.stdout)
        assert value['engine']=='official-llama.cpp' and value['tag']=='b13799' and value['os']==actual_os
        assert value['architecture']=='x86_64' and value['pinned_backends']==(['cpu','cuda13','vulkan'] if actual_os=='windows' else ['cpu','cuda13'])
        assert value['archive_bytes']==sum(a['bytes'] for a in value['archives'])
        assert all(re.fullmatch('[0-9a-f]{64}', a['sha256']) and a['url'].startswith('https://github.com/ggml-org/llama.cpp/releases/download/b13799/') for a in value['archives'])
        assert not list(home.iterdir()), 'read-only package plan wrote into empty home'
        assert str(home) not in proc.stdout, 'plan disclosed owner directory'
        return value
    auto = plan({})
    cpu = plan({'BURNCLOUD_LLAMA_ENGINE_DIR':str(home/'owner-choice')})
    cuda = plan({'BURNCLOUD_LLAMA_BACKEND':'cuda13'})
    vulkan = plan({'BURNCLOUD_LLAMA_BACKEND':'vulkan'})
    off = plan({'BURNCLOUD_LLAMA_ENGINE_DIR':'off'})
    assert auto['candidate_backend']==('cuda13' if auto['single_cuda_candidate_observed'] else 'cpu')
    assert cpu['candidate_backend']=='cpu' and cpu['reason']=='owner_selected' and len(cpu['archives'])==1
    assert cuda['candidate_backend']=='cuda13' and cuda['requires_actual_cuda_probe'] is True and len(cuda['archives'])==2
    if actual_os=='windows':
        assert vulkan['candidate_backend']=='vulkan' and vulkan['requires_actual_vulkan_probe'] is True
        assert vulkan['archive_bytes']==31226193 and len(vulkan['archives'])==1
    else:
        assert vulkan['candidate_backend'] is None and not vulkan['archives']
    assert off['candidate_backend'] is None and off['reason']=='owner_disabled' and not off['archives']
    for changes, message in (
        ({'BURNCLOUD_LLAMA_BACKEND':'unknown'}, 'unsupported BURNCLOUD_LLAMA_BACKEND'),
        ({'BURNCLOUD_LLAMA_ENGINE_DIR':'relative-dir'}, 'absolute non-root directory'),
    ):
        rejected = subprocess.run([str(binary), 'engine', 'plan'], env={**clean, **changes}, cwd=root,
                                  stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=20)
        assert rejected.returncode != 0 and message in rejected.stderr and not rejected.stdout
    assert not list(home.iterdir())
    return {'auto_candidate':auto['candidate_backend'],'explicit_cpu':True,'explicit_cuda_requires_probe':True,
            'explicit_vulkan_platform_guard':True,'owner_disable':True,'empty_home_unchanged':True,'owner_path_not_exposed':True,
            'invalid_owner_config_refused':True}

def observe_windows_vulkan_package(binary, root, env):
    """Actual original package install and refusal on the CPU-only pilot.
    This is neither physical GPU acceptance nor a substitute for CUDA."""
    clean = {k:v for k,v in env.items()
             if not k.upper().startswith(('BURNCLOUD_LLAMA_', 'OLAMA_LLAMA_', 'OLLAMA_LLAMA_', 'GGML_VK_', 'VK_'))}
    dest = root / 'Verified Vulkan Engine'
    def cli(args, changes=None, timeout=90):
        return subprocess.run([str(binary), *args], env={**clean, **(changes or {})},
                              cwd=root, stdin=subprocess.DEVNULL,
                              capture_output=True, text=True, timeout=timeout)
    archive = Path(os.environ['BURNCLOUD_TEST_ENGINE_ARCHIVE'])
    assert archive.name == 'llama-b13799-bin-win-vulkan-x64.zip'
    assert base['file_sha'](archive) == 'beb10e8a3fc3319606796edf76b3d0798a97619b5e78a48014bd33037d1eec5b'
    installed = cli(['engine','install','--backend','vulkan','--directory',str(dest),'--archive-dir',str(archive.parent)])
    assert installed.returncode==0, installed.stderr
    receipt = json.loads(installed.stdout)
    assert receipt['backend']=='vulkan' and receipt['tag']=='b13799' and receipt['verified'] and not receipt['already_verified']
    assert len(list(dest.iterdir()))==53 and (dest/'ggml-vulkan.dll').is_file()
    reused = cli(['engine','install','--backend','vulkan','--directory',str(dest),'--archive-dir',str(root/'missing-archives')])
    assert reused.returncode==0 and json.loads(reused.stdout)['already_verified'] is True
    command = ['engine','serve','--backend','vulkan','--directory',str(dest)]
    blocked = cli(command, {'GGML_VK_VISIBLE_DEVICES':'0'}, timeout=30)
    assert blocked.returncode!=0 and 'external Vulkan device or driver selection overrides are not supported' in blocked.stderr
    # This is the existing CPU-only Windows hosted candidate, never the GPU
    # acceptance job. An unexpected GPU or available service must fail this
    # negative control, not be reported as actual physical GPU evidence.
    refused = cli(command, timeout=30)
    assert refused.returncode!=0, 'CPU-only host unexpectedly accepted Vulkan GPU service'
    assert ('official GPU device enumeration' in refused.stderr
            or 'enumerate official GPU devices' in refused.stderr
            or 'unambiguous Vulkan0' in refused.stderr), refused.stderr
    wrong = cli(['engine','verify','--backend','cpu','--directory',str(dest)])
    assert wrong.returncode!=0
    return {'official_archive_verified':True,'member_count':53,'exact_reuse_without_download':True,
            'visibility_override_refused':True,'gpu_service_refused_on_cpu_host':True,
            'cpu_bundle_substitution_refused':True,'physical_gpu_acceptance':False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('binary', 'chat', 'embed', 'report'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--source-sha', required=True)
    parser.add_argument('--sha256', required=True)
    parser.add_argument('--expected-os', choices=('windows', 'linux'), required=True)
    args = parser.parse_args()
    actual_os = {'win32': 'windows', 'linux': 'linux'}.get(sys.platform)
    assert actual_os == args.expected_os, 'wrong acceptance host'
    for name in ('binary', 'chat', 'embed'):
        setattr(args, name, getattr(args, name).resolve(strict=True))
    assert re.fullmatch('[0-9a-f]{40}', args.source_sha)
    assert re.fullmatch('[0-9a-f]{64}', args.sha256)
    assert base['file_sha'](args.binary) == args.sha256
    assert base['file_sha'](args.chat) == base['CHAT_SHA']
    assert base['file_sha'](args.embed) == base['EMBED_SHA']
    memory_reference = None
    with tempfile.TemporaryDirectory(prefix='burncloud-native-cpu-') as root:
        server = base['Server'](args.binary, Path(root), 8)
        engine_plan_controls = observe_engine_plan(args.binary, Path(root), server.env, actual_os)
        if actual_os == "windows":
            engine_plan_controls["vulkan_package_controls"] = observe_windows_vulkan_package(args.binary, Path(root), server.env)
        try:
            runtime = server.start()
            assert runtime['inference'] is True and runtime['gpu_offload_supported'] is False
            observed = server.checked('/api/recommendations')
            ui_plan = observed['official_engine_plan']
            assert ui_plan['schema']==1 and ui_plan['status']=='available'
            assert ui_plan['running_backend']==ui_plan['candidate_backend']=='cpu'
            assert ui_plan['owner_locked'] is True and [c['backend'] for c in ui_plan['choices']]==['cpu']
            assert ui_plan['choices'][0]['archive_bytes']==(27821529 if actual_os=='windows' else 24876045)
            assert ui_plan['choices'][0]['requires_device_probe'] is False
            engine_plan_controls['actual_local_ui_plan']=True
            h = observed['hardware']
            assert h['os'] == actual_os and h['architecture'] == 'x86_64'
            assert h['cpu_preflight'] is True, 'native CPU preflight failed'
            total, available = h['memory_total_bytes'], h['memory_available_bytes']
            assert type(total) is int and total > 0, 'native RAM total unavailable'
            assert type(available) is int and 0 <= available <= total, 'native RAM availability invalid'
            if actual_os == 'windows':
                memory_reference = windows_ram_reference()
                # Available memory changes between calls; total on this fixed VM must agree.
                assert total == memory_reference['total_bytes'], 'native RAM total differs from reference'
            assert all(not profile['gpu_eligible'] for profile in observed['profiles'])
            with server.open('/ui') as page:
                assert page.status == 200 and b'<title>BurnCloud Node</title>' in page.read(2_000_000)
            server.install('resilience-chat', args.chat, base['CHAT_SHA'])
            server.install('resilience-embed', args.embed, base['EMBED_SHA'])
            text = server.checked('/api/generate', base['native_payload'](12))
            base['require_real_text'](text)
            response = server.checked('/api/embed', {'model': 'resilience-embed', 'input': 'hello world'})
            vector = response['embeddings'][0]
            assert len(vector) == 384 and all(math.isfinite(value) for value in vector)
            status, error = server.request('/api/embed', {'model': 'resilience-embed', 'input': 'hello', 'options': {'num_gpu': 1}})
            assert status == 400 and 'GPU offload is unavailable' in error.get('error', '')
            for model, pin in (('resilience-chat', base['CHAT_SHA']), ('resilience-embed', base['EMBED_SHA'])):
                status, response = server.request('/api/p2p/share', {'model': model})
                assert status == 400 and response.get('error') == 'P2P is disabled by BURNCLOUD_P2P'
                server.verify(model, pin)
        finally:
            server.stop()
        if actual_os == 'windows':
            for changes in ({'BURNCLOUD_P2P':'direct'}, {'BURNCLOUD_P2P':'relay'}, {'BURNCLOUD_WORKER_PORT':'0'}):
                result = subprocess.run([str(args.binary), 'serve'], env={**server.env, **changes},
                                        cwd=root, stdin=subprocess.DEVNULL, capture_output=True,
                                        text=True, timeout=20)
                assert result.returncode != 0 and 'native Windows pilot is local-only' in result.stderr
    assert base['file_sha'](args.binary) == args.sha256
    result = {'result':'pass', 'source_sha':args.source_sha, 'binary_sha256':args.sha256,
              'version':runtime['version'], 'os':actual_os, 'hardware':h,
              'chat_tokens':text['eval_count'], 'embedding_dimensions':len(vector),
              'weights_verified':True, 'cpu_placement':True, 'explicit_gpu_rejected':True,
              'ui_http':True, 'disabled_share_refused':True, 'engine_plan_controls':engine_plan_controls, 'windows_sharing_refused':actual_os=='windows',
              'scope':'native isolated CPU pilot; no GPU inference, installer, WAN, 24-hour or production claim'}
    if server.external_engine is not None:
        result['external_engine'] = server.external_engine
    if memory_reference is not None:
        result['windows_memory_reference'] = memory_reference
        # Preserve existing report field, but describe the actual negative cases.
        # Explicitly configured private loopback Worker is a distinct acceptance.
        result['windows_share_rejection_scope'] = 'P2P direct/relay and incomplete Worker configuration only'
    with args.report.open('x', encoding='utf-8') as f:
        json.dump(result, f, indent=2)
        f.write('\n')
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
