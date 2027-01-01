#!/usr/bin/env python3
"""Acceptance contract for the opt-in Node loopback Router worker.

Uses a separately verified candidate manifest and fixed real chat GGUF; no
Router/Postgres instance, no remote nodes, no credentials outside the temporary
directory, no Internet or customer data. The old candidate is expected to fail
at the explicit opt-in listener check, not to fake readiness.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import http.client
import os
from pathlib import Path
import re
import runpy
import secrets
import select
import signal
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

ALIAS = "worker-chat:latest"
CHAT_SHA = "f535f83ec568d040f88ddc04a199fa6da90923bbb41d4dcaed02caa924d6ef57"
PATH = "/v1/chat/completions"
HELPER = Path(__file__).resolve().with_name("test-runtime-resilience.py")
if not HELPER.exists():
    HELPER = Path(__file__).resolve().parent.parent / "burncloud-node/scripts/test-runtime-resilience.py"
BASE = runpy.run_path(str(HELPER))
require = BASE["require"]


def send(base, path, body=None, key=None, headers=None, stream=False, correlation=False):
    # Production-like callers use the exact pin; tests can explicitly pass
    # an empty header map to exercise legacy/strict missing-pin behavior.
    if headers is None and path == PATH:
        headers = {"X-BurnCloud-Model-SHA256": "sha256:" + CHAT_SHA}
    hdr = {"Content-Type": "application/json", **(headers or {})}
    if key is not None:
        hdr["Authorization"] = "Bearer " + key
    req = urllib.request.Request(base + path, data=json.dumps(body).encode()
                                 if body is not None else None, headers=hdr)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=120) as response:
            body=response.read().decode() if stream else json.load(response)
            if correlation:
                names=("x-client-request-id","x-burncloud-model-sha256",
                       "x-burncloud-serving-profile-sha256","x-burncloud-worker-instance",
                       "x-burncloud-worker-consent-epoch")
                return response.status,body,{name:response.headers.get(name) for name in names}
            return response.status,body
    except urllib.error.HTTPError as exc:
        with exc:
            raw = exc.read()
        try:
            body=json.loads(raw)
        except (ValueError, UnicodeError):
            body=None
        return (exc.code,body,{}) if correlation else (exc.code,body)


def wait_state(server, check, seconds=20):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        state = server.checked("/api/admission")
        if check(state):
            return state
        time.sleep(.02)
    raise RuntimeError("actual admission state not observed")


def locate_worker(server):
    deadline = time.monotonic() + 5
    log = server.root / f"server-{server.generation}.log"
    while time.monotonic() < deadline:
        require(server.proc.poll() is None, "opt-in daemon exited")
        match = re.search(r"BurnCloud Worker [^\n]*http://127\.0\.0\.1:[0-9]+", log.read_text(errors="replace"))
        if match:
            found = re.search(r"http://127\.0\.0\.1:[0-9]+", match.group()).group()
            require(found != server.base, "Worker and owner API share the same unauthenticated listener")
            return found
        time.sleep(.1)
    raise AssertionError("opt-in authenticated Worker listener not present")


def duplicate_auth(worker,key):
    host,port=worker.removeprefix("http://").split(":")
    conn=http.client.HTTPConnection(host,int(port),timeout=10)
    try:
        conn.putrequest("GET","/v1/models")
        conn.putheader("Authorization","Bearer "+key)
        conn.putheader("Authorization","Bearer "+key)
        conn.endheaders()
        response=conn.getresponse()
        response.read()
        return response.status
    finally:
        conn.close()


def duplicate_pin(worker,key,name="X-BurnCloud-Model-SHA256",value="sha256:"+CHAT_SHA):
    host,port=worker.removeprefix("http://").split(":")
    conn=http.client.HTTPConnection(host,int(port),timeout=10)
    body=json.dumps(payload()).encode()
    try:
        conn.putrequest("POST", PATH)
        conn.putheader("Authorization","Bearer "+key)
        conn.putheader("Content-Type","application/json")
        conn.putheader("Content-Length",str(len(body)))
        if name.lower()!="x-burncloud-model-sha256":
            conn.putheader("X-BurnCloud-Model-SHA256","sha256:"+CHAT_SHA)
        conn.putheader(name,value)
        conn.putheader(name,value)
        conn.endheaders(body)
        response=conn.getresponse()
        body=json.loads(response.read())
        return response.status, body
    finally:
        conn.close()


def rejected_start(server):
    try:
        server.start()
    except AssertionError:
        require(server.proc.poll() is not None and server.proc.returncode != 0,
                "invalid configuration did not fail closed")
    else:
        raise AssertionError("invalid Worker configuration silently opened daemon")
    finally:
        server.stop()


def ready(worker, key, expected=True):
    code, data = send(worker, "/v1/models", key=key)
    require(code == 200 and data.get("ready") is expected, "unexpected authenticated readiness")
    require(data.get("burncloud_readiness_schema") == 1, "missing Worker readiness schema")
    if expected:
        require(isinstance(data.get("data"), list) and len(data["data"]) == 1
                and data["data"][0]["id"] == ALIAS, "Router exact alias predicate failed")
        require(data["data"][0].get("burncloud_model_sha256") == "sha256:"+CHAT_SHA,
                "verified ready artifact digest missing or wrong")
        observed=data.get("burncloud_readiness_observation")
        require(type(observed) is dict and set(observed)=={"schema","instance_id","consent_epoch",
                    "model_sha256","serving_profile_sha256","gpu_required","full_gpu_offload_observed"}
                and observed["schema"]==1 and re.fullmatch(r"[0-9a-f]{32}",observed["instance_id"])
                and re.fullmatch(r"[1-9][0-9]{0,19}",observed["consent_epoch"])
                and observed["model_sha256"]=="sha256:"+CHAT_SHA
                and re.fullmatch(r"sha256:[0-9a-f]{64}",observed["serving_profile_sha256"])
                and observed["serving_profile_sha256"]==data["burncloud_verified_serving_profile_sha256"]
                and observed["gpu_required"] is False and observed["full_gpu_offload_observed"] is False,
                "CPU heartbeat observation does not bind the current verified resident epoch")
        require(data.get("burncloud_liveness_observation")=={"schema":1,"state":"dispatchable","binding":observed},
                "dispatchable liveness identity differs from readiness")
        # A local heartbeat observation is not independent GPU or Router proof.
    else:
        require(data.get("data") == [] and "burncloud_readiness_observation" in data
                and data["burncloud_readiness_observation"] is None
                and data.get("burncloud_verified_serving_profile_sha256") is None
                and "burncloud_liveness_observation" in data and data["burncloud_liveness_observation"] is None,
                "closed/exhausted Worker advertised a model, profile or heartbeat identity")
    return data


def owner_guard(server):
    status = server.checked("/api/worker/consent")
    guard = status["owner_activation_guard"]
    require(status.get("owner_activation_in_progress") is False
            and type(status.get("local_deployment_jobs")) is int and status["local_deployment_jobs"] == 0
            and set(guard) == {"schema", "instance_id", "revision", "model_sha256"}
            and guard["schema"] == 1
            and re.fullmatch(r"[0-9a-f]{32}", guard["instance_id"])
            and re.fullmatch(r"0|[1-9][0-9]{0,19}", guard["revision"])
            and int(guard["revision"]) <= 2**64 - 1
            and guard["model_sha256"] == "sha256:" + CHAT_SHA,
            "invalid owner-local consent snapshot")
    return guard


def guarded_denied(server, worker, key, guard, want, ready_after=False):
    before = wait_state(server, lambda s: s["state"]["active"] == 0 and s["state"]["queued"] == 0)
    usage = shared_usage(server)
    status, error_body = server.request("/api/worker/consent", {
        "accepting_shared_work": True, "expected_owner_guard": guard,
    })
    require(status == want, "malformed or stale owner guard not refused")
    if want == 409:
        require(error_body.get("error", {}).get("code") == "owner_activation_snapshot_stale",
                "missing fixed owner guard conflict code")
    require(server.checked("/api/admission") == before and shared_usage(server) == usage,
            "rejected owner guard changed admission or shared usage")
    ready(worker, key, ready_after)


def active_child_crash_probe(server, worker, key, report):
    # Only the separately verified child of this test-owned daemon.
    require(sys.platform.startswith("linux") and hasattr(os,"pidfd_open")
            and hasattr(signal,"pidfd_send_signal"), "safe Linux pidfd unavailable")
    guard=owner_guard(server)
    usage=shared_usage(server)
    before=server.checked("/api/admission")
    children=server.engine_processes()
    require(len(children)==1 and server.proc.poll() is None, "expected one owned engine child")
    child=children[0]
    fd=os.pidfd_open(child,0)
    killed=False
    resumed=False
    trace={"X-BurnCloud-Model-SHA256":"sha256:"+CHAT_SHA,
           "x-client-request-id":"12345678-1234-4abc-8abc-123456789abf"}
    try:
        require(server.engine_processes()==children and server.proc.poll() is None,
                "owned child identity changed")
        signal.pidfd_send_signal(fd,signal.SIGSTOP)
        deadline=time.monotonic()+3
        while time.monotonic()<deadline:
            if re.search(r"^State:\s+T\b",Path(f"/proc/{child}/status").read_text(),re.M):
                break
            time.sleep(.01)
        else:
            raise AssertionError("owned engine child failed to pause")
        with ThreadPoolExecutor(max_workers=1) as pool:
            future=pool.submit(send,worker,PATH,payload(512),key,trace)
            try:
                active=wait_state(server,lambda s:s["state"]["active"]==1,seconds=10)
                require(active["state"]["accepted"]==before["state"]["accepted"]+1,
                        "failure fixture request was not admitted")
                time.sleep(.4)
                require(not future.done() and server.proc.poll() is None,
                        "admitted request unexpectedly finished before crash")
                signal.pidfd_send_signal(fd,signal.SIGKILL)
                killed=True
                poller=select.poll();poller.register(fd,select.POLLIN)
                require(bool(poller.poll(5000)),"owned engine child did not exit")
                status,body=future.result(timeout=20)
            finally:
                if not killed:
                    try: signal.pidfd_send_signal(fd,signal.SIGCONT)
                    except ProcessLookupError: pass
                    resumed=True
    finally:
        if not killed and not resumed:
            try: signal.pidfd_send_signal(fd,signal.SIGCONT)
            except ProcessLookupError: pass
        os.close(fd)
    require(status==503 and body.get("error",{}).get("code")=="worker_execution_unavailable"
            and body["error"].get("type")=="server_error" and "usage" not in body,
            "admitted engine failure was not explicitly classified as unavailable")
    closed=wait_state(server,lambda s:s["shared_intake_open"] is False,seconds=5)
    require(int(closed["shared_intake_revision"])>int(guard["revision"])
            and server.proc.poll() is None
            and closed["state"]["accepted"]==before["state"]["accepted"]+1,
            "in-flight crash did not withdraw old consent exactly once")
    ready(worker,key,False)
    require(send(worker,PATH,payload(),key=key)[0]==503,"crashed Worker accepted new work")
    guarded_denied(server,worker,key,guard,409)
    require(shared_usage(server)==usage,"failed shared engine work was counted as completed")
    activate_with_fresh_guard(server,worker,key)
    post=server.checked("/api/admission")
    status,body=send(worker,PATH,payload(),key=key,headers=trace)
    require(status==409 and body.get("error",{}).get("code")=="worker_attempt_replayed"
            and server.checked("/api/admission")==post and shared_usage(server)==usage,
            "failed admitted trace could be executed again after fresh owner activation")
    completed=assert_real(send(worker,PATH,payload(),key=key))
    report["active_engine_crash"]={"scope":"actual controlled Linux CPU child crash after admission, not GPU or Router",
        "owned_child_identity_checked":True,"worker_http_status":503,
        "worker_error_code":"worker_execution_unavailable","failed_request_not_counted_complete":True,
        "old_consent_withdrawn":True,"same_trace_refused_after_new_consent":True,
        "actual_shared_inference_after_rewarm":True}
    return completed


def idle_child_crash_probe(server, worker, key, report):
    # Only the exact separately verified child of this test-owned daemon.
    # A Linux pidfd binds the signal to its process identity, not a reused PID.
    require(sys.platform.startswith("linux") and hasattr(os,"pidfd_open")
            and hasattr(signal,"pidfd_send_signal"), "safe Linux pidfd unavailable")
    require(server.proc.poll() is None, "fixture daemon not live")
    resident=server.checked("/api/ps")["models"]
    require(len(resident)==1 and resident[0].get("digest")==CHAT_SHA,
            "fixture does not have exactly the pinned resident")
    guard=owner_guard(server)
    usage=shared_usage(server)
    admission=server.checked("/api/admission")
    require(admission["shared_intake_open"] is True and
            admission["shared_intake_revision"]==guard["revision"],
            "pre-crash owner admission not open")
    children=server.engine_processes()
    require(len(children)==1,"fixture does not have exactly one owned engine child")
    fd=os.pidfd_open(children[0],0)
    try:
        require(server.engine_processes()==children and server.proc.poll() is None,
                "owned child identity changed before fault injection")
        signal.pidfd_send_signal(fd,signal.SIGKILL)
        poller=select.poll();poller.register(fd,select.POLLIN)
        require(bool(poller.poll(5000)),"owned engine child did not exit")
    finally:
        os.close(fd)
    # Do not query Worker health or owner consent until the actor itself
    # has revoked intake. The admission diagnostic is a passive snapshot.
    closed=wait_state(server,lambda s: s["shared_intake_open"] is False,seconds=5)
    require(int(closed["shared_intake_revision"])>int(guard["revision"]),
            "actor did not invalidate stale consent after child exit")
    require(server.proc.poll() is None,"Node daemon exited with owned engine")
    require(closed["state"]["accepting_new_work"] is True,"engine loss closed normal local use")
    require(closed["state"]["accepted"]==admission["state"]["accepted"],
            "idle engine exit fabricated accepted work")
    ready(worker,key,False)
    require(send(worker,PATH,payload(),key=key)[0]==503,"crashed resident accepted new shared work")
    guarded_denied(server,worker,key,guard,409)
    require(shared_usage(server)==usage,"crash/refusals were counted as shared inference")
    server.checked("/api/generate",{"model":ALIAS,"keep_alive":"5m","stream":False})
    ready(worker,key,False)
    require(send(worker,PATH,payload(),key=key)[0]==503,"local prewarm reopened sharing")
    activate_with_fresh_guard(server,worker,key)
    require(shared_usage(server)==usage,"verified rewarm was counted as shared work")
    completed=assert_real(send(worker,PATH,payload(),key=key))
    # A same-digest local alias is allowed, but must not inherit the old
    # owner's verified residency mapping or keep shared admission open.
    local_alias="worker-local-rebind:latest"
    server.checked("/api/copy",{"source":ALIAS,"destination":local_alias})
    guard=owner_guard(server)
    before_alias=shared_usage(server)
    pinned_children=server.engine_processes()
    require(len(pinned_children)==1,"expected one resident before local alias rebind")
    server.checked("/api/generate",{"model":local_alias,"keep_alive":"5m","stream":False})
    require(server.engine_processes()==pinned_children,"local same-weight alias did not rebind the owned resident")
    after_alias=server.checked("/api/admission")
    require(after_alias["shared_intake_open"] is False and
            int(after_alias["shared_intake_revision"])>int(guard["revision"]),"alias rebind kept old sharing open")
    ready(worker,key,False)
    require(send(worker,PATH,payload(),key=key)[0]==503,"local alias rebind admitted old Worker")
    guarded_denied(server,worker,key,guard,409)
    activate_with_fresh_guard(server,worker,key)
    require(shared_usage(server)==before_alias,"local rebind/warmup was counted as shared work")
    report["idle_engine_crash"]={"scope":"actual controlled Linux CPU child crash, not GPU or Router",
        "owned_child_identity_checked":True,"actor_revoked_before_health_poll":True,
        "stale_guard_refused":True,"worker_503_until_fresh_rewarm":True,
        "local_prewarm_did_not_reopen":True,"actual_shared_inference_after_rewarm":True,
        "same_weight_local_alias_rebind_revoked":True}
    return completed


def altered_first(value):
    return ("1" if value[0] == "0" else "0") + value[1:]


def activate_with_fresh_guard(server, worker, key, *, exercise_invalid=False):
    guard = owner_guard(server)
    if exercise_invalid:
        guarded_denied(server, worker, key, {**guard, "revision": "01"}, 400)
        guarded_denied(server, worker, key,
                      {**guard, "instance_id": altered_first(guard["instance_id"])}, 409)
        guarded_denied(server, worker, key,
                      {**guard, "model_sha256": "sha256:" + altered_first(CHAT_SHA)}, 409)
    before = wait_state(server, lambda s: s["state"]["active"] == 0 and s["state"]["queued"] == 0)
    usage = shared_usage(server)
    refused, _ = server.request("/api/worker/consent", {
        "accepting_shared_work": True, "lease_seconds": 3600,
    })
    require(refused == 400, "bounded lease without explicit fresh owner guard was accepted")
    require(server.checked("/api/admission") == before and shared_usage(server) == usage,
            "invalid lease changed admission or usage")
    if exercise_invalid:
        # This is a genuine CPU Worker. CUDA-only fields cannot be accepted
        # or consume its current owner consent revision.
        require(server.checked("/api/worker/consent")["cuda_thermal_admission"] is None,
                "CPU Worker falsely advertised thermal admission")
        for thermal in [None, 49, 81, 60, "60"]:
            refused, error = server.request("/api/worker/consent", {
                "accepting_shared_work": True, "expected_owner_guard": guard,
                "lease_seconds": 3600, "cuda_thermal_limit_c": thermal,
            })
            require(refused==400, "unsupported CPU thermal selection accepted")
            if thermal != 60:
                require(error == {"error":"invalid owner consent request"},
                        "malformed owner request reflected parser details")
        refused, error = server.request("/api/worker/consent", {
            "accepting_shared_work": True, "synthetic-private-marker": "synthetic-private-value",
        })
        require(refused==400 and error=={"error":"invalid owner consent request"},
                "unknown owner input not safely refused")
        require(owner_guard(server)==guard and server.checked("/api/admission")==before
                and shared_usage(server)==usage, "rejected thermal choice consumed consent or usage")
    status = server.checked("/api/worker/consent", {
        "accepting_shared_work": True, "expected_owner_guard": guard, "lease_seconds": 3600,
    })
    require(status["accepting_shared_work"] is True and status["ready"] is True,
            "fresh guarded owner activation did not reach verified readiness")
    lease = status["owner_shared_lease"]
    require(set(lease) == {"schema", "state", "duration_seconds", "remaining_ms"}
            and lease["schema"] == 1 and lease["state"] == "bounded"
            and lease["duration_seconds"] == 3600
            and type(lease["remaining_ms"]) is int and 0 < lease["remaining_ms"] <= 3600000,
            "bounded owner lease missing or invalid")
    newer = owner_guard(server)
    require(newer["instance_id"] == guard["instance_id"]
            and int(newer["revision"]) == int(guard["revision"]) + 1,
            "owner activation did not consume the displayed revision")
    fresh=ready(worker,key)["burncloud_readiness_observation"]
    require(fresh["instance_id"]==newer["instance_id"] and fresh["consent_epoch"]==newer["revision"],
            "fresh authenticated readiness not bound to the new owner epoch")
    guarded_denied(server, worker, key, guard, 409, ready_after=True)
    guarded_denied(server, worker, key, newer, 409, ready_after=True)
    require(ready(worker,key)["burncloud_readiness_observation"]==fresh,
            "replayed owner consent changed readiness binding")
    after = server.checked("/api/worker/consent")["owner_shared_lease"]
    require(after["state"] == "bounded" and after["duration_seconds"] == 3600
            and 0 < after["remaining_ms"] <= lease["remaining_ms"],
            "replay renewed the lease")
    return newer


def payload(tokens=16, stream=False):
    return {"model": ALIAS, "messages": [{"role":"user","content":"What is the capital of France?"}],
            "max_tokens":tokens,"stream":stream}


def assert_meter(usage):
    require(usage["prompt_tokens_details"] == {"cached_tokens":0,"audio_tokens":0},
            "missing or unsupported shared prompt accounting")
    require(usage["completion_tokens_details"] == {
                "reasoning_tokens":0,"audio_tokens":0,
                "accepted_prediction_tokens":0,"rejected_prediction_tokens":0},
            "missing or unsupported shared completion accounting")


def shared_usage(server):
    observation=server.checked('/api/worker/consent')['shared_usage_observation']
    require(observation['schema']==1 and observation['available'] is True and observation['reset_on_restart'] is True
            and observation['scope']=='process-local completed owner-shared engine jobs; not proof of delivery, billing, or payment',
            'missing or invalid owner shared usage observation')
    chat, embedding=observation['chat'],observation['embedding']
    require(set(chat)=={'completed_jobs','input_tokens','output_tokens'} and set(embedding)=={'completed_jobs','input_tokens'}
            and all(type(n) is int and n>=0 for n in [*chat.values(),*embedding.values()]),'invalid shared usage counters')
    return {'chat':chat,'embedding':embedding}


def require_zero_shared_usage(server):
    counts=shared_usage(server)
    require(all(n==0 for mode in counts.values() for n in mode.values()),'warmup, local work, refusal or restart counted shared usage')
    return counts


def assert_shared_chat_delta(before, after, observed):
    a,b=before['chat'],after['chat']
    require(b['completed_jobs']==a['completed_jobs']+1 and
            b['input_tokens']==a['input_tokens']+observed['prompt_tokens'] and
            b['output_tokens']==a['output_tokens']+observed['completion_tokens'] and
            before['embedding']==after['embedding'], 'owner engine counters differ from actual chat terminal usage')


def assert_real(response):
    code, data = response
    require(code == 200 and data["model"] == ALIAS, "inference or alias mismatch")
    usage = data["usage"]
    assert_meter(usage)
    require(usage["prompt_tokens"] > 0 and usage["completion_tokens"] > 0
            and usage["total_tokens"] == usage["prompt_tokens"] + usage["completion_tokens"],
            "missing real usage")
    require(isinstance(data["choices"][0]["message"]["content"], str), "missing chat choice")
    return usage["total_tokens"]



def attempt_capacity_probe(server, key, report):
    """Real, deliberately small process-local replay book, existing pinned weights.
    No untrusted Router, future fee, automatic process reset or replay authority.
    """
    server.stop()
    server.env["BURNCLOUD_WORKER_ATTEMPT_LIMIT"] = "2"
    server.start()
    worker = locate_worker(server)
    before = ready(worker,key,False)
    def snapshot(consumed, state, expected_ready):
        listing = ready(worker,key,expected_ready)
        c = listing.get("burncloud_chat_attempt_capacity")
        require(c == {"schema":1,"limit":2,"consumed":consumed,
            "remaining":2-consumed,"retire_at_remaining":1,"state":state},
            "incorrect bounded attempt-capacity observation")
        owner = server.checked("/api/worker/consent")
        require(owner.get("chat_attempt_capacity")==c and owner["ready"] is expected_ready,
                "owner and authenticated capacity disagree")
        return c
    initial = snapshot(0,"available",False)
    activate_with_fresh_guard(server,worker,key)
    require_zero_shared_usage(server)
    pin = {"X-BurnCloud-Model-SHA256":"sha256:"+CHAT_SHA}
    a="10000000-0000-4000-8000-000000000001"
    b="10000000-0000-4000-8000-000000000002"
    c="10000000-0000-4000-8000-000000000003"
    usage_before=shared_usage(server)
    code,body,head=send(worker,PATH,payload(4),key=key,
        headers={**pin,"x-client-request-id":a},correlation=True)
    tokens=assert_real((code,body))
    assert_shared_chat_delta(usage_before,shared_usage(server),body["usage"])
    require(head["x-client-request-id"]==a,"first attempt head not correlated")
    warning=snapshot(1,"retire-recommended",True)
    usage_before=shared_usage(server)
    streamed=payload(16,True)
    streamed["stream_options"]={"include_usage":True}
    status,raw,sse_head=send(worker,PATH,streamed,key=key,stream=True,
        headers={**pin,"x-client-request-id":b},correlation=True)
    require(status==200 and "data: [DONE]" in raw and sse_head["x-client-request-id"]==b,
            "last admitted attempt was interrupted by capacity exhaustion")
    frames=[json.loads(line[6:]) for line in raw.splitlines()
            if line.startswith("data: ") and line!="data: [DONE]"]
    usage=[frame["usage"] for frame in frames if isinstance(frame.get("usage"),dict)]
    require(len(usage)==1 and usage[0]["completion_tokens"]>0,"missing final SSE usage")
    assert_meter(usage[0])
    assert_shared_chat_delta(usage_before,shared_usage(server),usage[0])
    tokens+=usage[0]["total_tokens"]
    full=snapshot(2,"exhausted",False)
    before=wait_state(server,lambda s:s["state"]["active"]==0 and s["state"]["queued"]==0)
    accounted=shared_usage(server)
    for extras,status,code in [
        ({"x-client-request-id":a},409,"worker_attempt_replayed"),
        ({"x-client-request-id":c},503,"worker_attempt_capacity"),
        ({},503,"worker_attempt_capacity"),
    ]:
        actual,error=send(worker,PATH,payload(),key=key,headers={**pin,**extras})
        require(actual==status and error.get("error",{}).get("code")==code,
                "attempt history eviction or exhausted legacy bypass")
        require(server.checked("/api/admission")==before and shared_usage(server)==accounted,
                "exhausted refusal changed admission or usage")
    server.checked("/api/worker/consent",{"accepting_shared_work":False})
    closed_before=server.checked("/api/admission")
    fresh=owner_guard(server)
    code,error=server.request("/api/worker/consent",{
        "accepting_shared_work":True,"expected_owner_guard":fresh,"lease_seconds":60})
    require(code==503 and error.get("error",{}).get("code")=="worker_attempt_capacity",
            "owner reactivation bypassed exhausted attempt history")
    require(server.checked("/api/admission")==closed_before and shared_usage(server)==accounted,
            "exhausted reactivation warmed or admitted work")
    snapshot(2,"exhausted",False)
    # Fixture restart only: no automatic resume and no inference after it.
    server.stop()
    server.start()
    worker=locate_worker(server)
    restarted=snapshot(0,"available",False)
    require_zero_shared_usage(server)
    require(server.checked("/api/worker/consent")["accepting_shared_work"] is False,
            "restart restored owner authorization")
    require(send(worker,PATH,payload(),key=key,headers={**pin,"x-client-request-id":a})[0]==503,
            "restart authorized a previous attempt")
    report["attempt_capacity_observation"]={
        "scope":"actual same-host pinned CPU Worker; controlled limit2, not actual Router/24h/durable replay",
        "initial":initial,"warning":warning,"exhausted":full,"restart_closed":restarted,
        "last_real_sse_terminal":True,"two_terminal_jobs":accounted["chat"]["completed_jobs"]==2,
        "new_and_legacy_refused_without_admission_or_usage":True,"duplicate_remained_refused":True,
        "same_process_owner_reactivation_refused":True,"fresh_process_did_not_autoroute":True,
    }
    return tokens


def queue_drain_probe(server, worker, key, report):
    """Observe real active+full queue, reject a fourth request, then drain.

    A fast CI host can finish a request while the independent observer is
    sampling. Retry only an observation miss with exactly reconciled actual
    jobs/counters; any unexpected HTTP or accounting failure fails immediately.
    No simulated delay, queue injection, or hidden test-only product endpoint.
    """
    attempts = report.setdefault("queue_drain_attempts", [])
    tokens = 0
    def summary(s):
        return {k:s["state"][k] for k in ("active","queued","queue_capacity","accepted","completed","failed",
                "canceled_before_start","rejected_queue","accepting_new_work")}

    for repeats in (128, 256, 512):
        initial = wait_state(server, lambda s:s["state"]["active"]==0 and s["state"]["queued"]==0)
        before = summary(initial)
        require(before["queue_capacity"]==2, "unexpected owner queue capacity")
        usage_before = shared_usage(server)
        initial_binding=ready(worker,key)["burncloud_readiness_observation"]
        record = {"prompt_repeats":repeats,"before":before,"observed_overlap":False,
                  "overload_http_status":None,"pause_snapshot":None}
        attempts.append(record)
        messages = []
        for phrase in ("apple orange pear ", "river mountain forest ", "sun moon star "):
            body = payload(512)
            body["temperature"] = 0
            body["messages"][0]["content"] = ("Read these test words: " + phrase*repeats +
                "Now list the integers from 1 to 500, separated by commas. Start with 1, 2, 3,")
            messages.append(body)
        extra_success = []
        overload_count = 0
        with ThreadPoolExecutor(max_workers=3) as pool:
            jobs = [pool.submit(send,worker,PATH,messages[0],key)]
            deadline = time.monotonic() + 20
            while not jobs[0].done() and time.monotonic() < deadline:
                if server.checked("/api/admission")["state"]["active"]==1:
                    break
                time.sleep(.005)
            jobs.extend(pool.submit(send,worker,PATH,body,key) for body in messages[1:])
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline:
                state = server.checked("/api/admission")
                if state["state"]["active"]==1 and state["state"]["queued"]==2:
                    record["observed_overlap"] = True
                    record["overlap_snapshot"] = summary(state)
                    require(state["state"]["accepted"]==before["accepted"]+3,
                            "unexpected admission count during full queue")
                    status,listing=send(worker,"/v1/models",key=key)
                    require(status==200,"authenticated overload listing failed")
                    if listing.get("ready") is True:
                        # The previously observed full queue drained before
                        # this independent observation. Do not call it a live
                        # saturation sample or pause a completed workload.
                        break
                    require(listing.get("ready") is False and listing.get("data")==[]
                            and listing.get("burncloud_readiness_observation") is None
                            and listing.get("burncloud_verified_serving_profile_sha256") is None
                            and listing.get("burncloud_liveness_observation")=={"schema":1,"state":"queue_saturated","binding":initial_binding},
                            "actual saturated listing was not a non-dispatchable same-epoch live identity")
                    record["saturated_liveness_observed"]=True
                    saturated_at=time.monotonic()
                    status, data = send(worker,PATH,payload(),key=key)
                    record["overload_http_status"] = status
                    if status == 200:
                        # The queue drained before this actual request could
                        # admit. Account for it, do not label it an overload.
                        extra_success.append((status,data))
                        break
                    require(status==429 and data.get("error",{}).get("code")=="worker_queue_full"
                            and "usage" not in data, "full shared queue did not return explicit HTTP 429")
                    overload_count = 1
                    # Natural queue drainage restores dispatchability under
                    # the same consent, before exercising the independent
                    # owner pause with the remaining admitted work.
                    until=time.monotonic()+30
                    while time.monotonic()<until:
                        code,listing=send(worker,"/v1/models",key=key)
                        require(code==200,"authenticated local drain observation failed")
                        if listing.get("ready") is True:
                            require(listing.get("burncloud_readiness_observation")==initial_binding
                                    and listing.get("burncloud_liveness_observation")=={"schema":1,"state":"dispatchable","binding":initial_binding},
                                    "ordinary queue drain changed the verified process/consent/profile binding")
                            record["same_epoch_dispatchable_after_drain"]=True
                            record["saturated_to_dispatchable_ms"]=round((time.monotonic()-saturated_at)*1000)
                            break
                        require(listing.get("data")==[] and listing.get("burncloud_readiness_observation") is None
                                and listing.get("burncloud_liveness_observation")=={"schema":1,"state":"queue_saturated","binding":initial_binding},
                                "healthy verified queue lost its exact binding before natural drain")
                        time.sleep(.1)
                    require(record.get("same_epoch_dispatchable_after_drain") is True,"bounded local queue did not drain")
                    closed = server.checked("/api/admission",{"accepting_new_work":False})
                    record["pause_snapshot"] = summary(closed)
                    require(closed["state"]["accepting_new_work"] is False,
                            "owner pause did not close intake")
                    ready(worker,key,False)
                    require(send(worker,PATH,payload(),key=key)[0]==503,
                            "new remote work admitted during owner pause")
                    break
                if all(job.done() for job in jobs):
                    break
                time.sleep(.005)
            responses = [job.result(timeout=120) for job in jobs] + extra_success
            record["http_statuses"] = [response[0] for response in responses]
            tokens += sum(assert_real(response) for response in responses)
        finished = wait_state(server,lambda s:s["state"]["active"]==0 and s["state"]["queued"]==0)
        after = summary(finished)
        record["after"] = after
        admitted = len(responses)
        require(after["accepted"]==before["accepted"]+admitted and after["completed"]==before["completed"]+admitted
                and after["failed"]==before["failed"] and after["canceled_before_start"]==before["canceled_before_start"]
                and after["rejected_queue"]==before["rejected_queue"]+overload_count,
                "queue probe lost, canceled or miscounted real or rejected requests")
        usage_after = shared_usage(server)
        a,b = usage_before["chat"],usage_after["chat"]
        delta = {k:b[k]-a[k] for k in b}
        record["shared_usage_delta"] = delta
        require(delta=={"completed_jobs":admitted,
                        "input_tokens":sum(r[1]["usage"]["prompt_tokens"] for r in responses),
                        "output_tokens":sum(r[1]["usage"]["completion_tokens"] for r in responses)}
                and usage_before["embedding"]==usage_after["embedding"],
                "overload or pause incorrectly counted shared tokens")
        paused = record["pause_snapshot"]
        if paused is not None:
            require(finished["drained"], "paused queue did not drain")
            require(paused["accepted"]==before["accepted"]+3, "unexpected count at owner pause")
            if paused["active"]+paused["queued"]>0:
                require(record.get("saturated_liveness_observed") is True and record.get("same_epoch_dispatchable_after_drain") is True,
                        "full queue proof missing authenticated liveness and same-consent drain")
                record["closed_liveness_absent_after_pause"]=True
                record["result"] = "actual-full-queue-429-and-inflight-pause-observed"
                return tokens
            # All completed before owner POST. Restore only explicitly.
            server.checked("/api/admission",{"accepting_new_work":True})
            ready(worker,key,False)
            require(send(worker,PATH,payload(),key=key)[0]==503,"local resume opened shared intake")
            server.checked("/api/worker/consent",{"accepting_shared_work":True})
            ready(worker,key)
        else:
            require(after["accepting_new_work"], "intake closed without owner pause")
            ready(worker,key)
        record["result"] = "real-jobs-completed-but-full-queue-pause-not-observed"
    raise AssertionError("actual full queue HTTP 429 and inflight pause not observed after three bounded real bursts")


def verified_mapping_count(server, path_stat):
    # Linux acceptance only; read only owned control-plane and verified
    # official engine processes. Match the actual inode, never an advertised
    # manifest digest or path. External weights live in llama-server, not Node.
    pids = [server.proc.pid, *server.engine_processes()]
    if server.external_engine is not None:
        require(len(pids)>1, "no verified official engine process observed")
    maps = [line for pid in pids for line in Path(f"/proc/{pid}/maps").read_text().splitlines()]
    dev = (os.major(path_stat.st_dev), os.minor(path_stat.st_dev))
    return sum(1 for line in maps if len(parts := line.split()) >= 5
               and parts[4].isdigit() and int(parts[4]) == path_stat.st_ino
               and tuple(int(x, 16) for x in parts[3].split(":")) == dev)


def verified_resident_activation_probe(server, worker, key, embed, report):
    # Both fixtures are known-valid GGUFs with pinned digests. The owner-only
    # local preload can temporarily map the other valid fixture under a stale
    # manifest. Restore the exact chat bytes before permitting any Worker use.
    weight = server.root / "models" / "blobs" / ("sha256-" + CHAT_SHA)
    original = weight.with_suffix(".resident-test-original")
    alternate = weight.with_suffix(".resident-test-alternate")
    expected = weight.stat()
    os.replace(weight, original)
    try:
        shutil.copyfile(embed, weight)
        require(BASE["file_sha"](weight) == BASE["EMBED_SHA"], "wrong alternate valid fixture")
        other = weight.stat()
        loaded = server.checked("/api/generate", {"model":ALIAS,"prompt":"","keep_alive":"30m","stream":False})
        require(loaded.get("done_reason") == "load" and verified_mapping_count(server, other) > 0,
                "alternate local mapping not observed")
        os.replace(weight, alternate)
    finally:
        if original.exists():
            os.replace(original, weight)
    server.verify(ALIAS, CHAT_SHA)
    require(verified_mapping_count(server, other) > 0 and verified_mapping_count(server, expected) == 0,
            "stale mapping precondition not observed")
    require(server.checked("/api/ps")["models"][0].get("digest") == CHAT_SHA,
            "stale advertised digest precondition not observed")
    ready(worker, key, False)
    server.checked("/api/worker/consent", {"accepting_shared_work":True})
    ready(worker, key)
    actual = verified_mapping_count(server, expected)
    stale = verified_mapping_count(server, other)
    report["verified_resident_activation"] = {"exact_chat_mapping_count":actual,
                                               "alternate_mapping_count":stale}
    require(actual > 0 and stale == 0, "Worker activated using stale local mapping")


WINDOWS_MAINTENANCE_ALIAS = "guard-embed:latest"
WINDOWS_BACKUP_ALIAS = "guard-chat-backup:latest"


def windows_open_for_write(path):
    # Python's file.open uses the Windows CRT, which can discard the original
    # GetLastError (e.g. sharing violation becomes errno EACCES/winerror None).
    # Ask Win32 directly and retain its exact error. Never write any bytes.
    import ctypes
    from ctypes import wintypes
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    create = kernel.CreateFileW
    create.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                       wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    create.restype = wintypes.HANDLE
    close = kernel.CloseHandle
    close.argtypes = [wintypes.HANDLE]
    close.restype = wintypes.BOOL
    # GENERIC_WRITE, all share modes, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL.
    # The broad share mask on this attempted handle deliberately excludes
    # conflicts caused by its own sharing choices, not the resident's hold.
    handle = create(str(path), 0x40000000, 7, None, 3, 0x80, None)
    if handle == ctypes.c_void_p(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    # A close failure is a harness failure, not proof that opening was denied.
    require(close(handle), "Windows test write handle could not be closed")


def windows_worker_hold_probe(server, worker, key, report):
    weight = server.root / "models" / "blobs" / ("sha256-" + CHAT_SHA)
    alternate = weight.with_suffix(".guard-rename-test")
    errors = {}
    def blocked(label, operation):
        try:
            operation()
        except OSError as exc:
            require(exc.winerror in (5, 32), "unexpected Windows model protection error: " + label)
            errors[label] = exc.winerror
        else:
            if label == "rename" and alternate.exists():
                os.replace(alternate, weight)
            raise AssertionError("Windows Worker resident allowed model " + label)
    blocked("write", lambda: windows_open_for_write(weight))
    blocked("rename", lambda: os.replace(weight, alternate))
    blocked("delete", weight.unlink)
    server.verify(ALIAS, CHAT_SHA)
    status, error = server.request("/api/create", {"model":ALIAS,"from":WINDOWS_MAINTENANCE_ALIAS,"stream":False})
    require(status == 409 and "protected" in error.get("error", ""), "guarded catalog update did not return maintenance conflict")
    server.verify(ALIAS, CHAT_SHA)
    ready(worker, key)
    report["windows_weight_hold"] = {"write_rename_delete_errors":errors,"catalog_update_http":status,"original_catalog_preserved":True}


def windows_worker_hold_release_probe(server, worker, key, report):
    weight = server.root / "models" / "blobs" / ("sha256-" + CHAT_SHA)
    alternate = weight.with_suffix(".guard-release-test")
    # The preceding owner unload must drop the native resident and its guard.
    windows_open_for_write(weight)
    os.replace(weight, alternate)
    os.replace(alternate, weight)
    server.verify(ALIAS, CHAT_SHA)
    # Ordinary owner maintenance works once unloaded; the backup alias retains
    # the first pinned blob while the original alias is replaced and restored.
    server.checked("/api/create", {"model":ALIAS,"from":WINDOWS_MAINTENANCE_ALIAS,"stream":False})
    server.verify(ALIAS, BASE["EMBED_SHA"])
    server.checked("/api/create", {"model":ALIAS,"from":WINDOWS_BACKUP_ALIAS,"stream":False})
    server.verify(ALIAS, CHAT_SHA)
    ready(worker, key, False)
    report["windows_weight_hold"].update(released_write_rename=True,maintenance_after_unload=True,restored_catalog_ready_false=True)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    for name in ("binary","chat"):
        cli.add_argument("--"+name, type=Path, required=True)
    cli.add_argument("--embed", type=Path, help="pinned alternate valid fixture for Linux resident identity control")
    cli.add_argument("--maintenance-embed", type=Path, help="pinned alternate valid fixture for Windows guarded catalog maintenance")
    candidates = cli.add_mutually_exclusive_group(required=True)
    candidates.add_argument("--manifest", type=Path)
    candidates.add_argument("--native-windows-pilot", type=Path)
    cli.add_argument("--source-sha")
    cli.add_argument("--sha256")
    cli.add_argument("--run-id")
    cli.add_argument("--report", type=Path, required=True)
    args = cli.parse_args()
    for name in ("binary","chat"):
        setattr(args, name, getattr(args,name).resolve(strict=True))
    native_windows = args.native_windows_pilot is not None
    if native_windows:
        require(args.embed is None, "Linux alternate-mapping probe cannot run on Windows")
        require(args.maintenance_embed is not None, "native Windows held-model test requires pinned maintenance fixture")
        args.maintenance_embed = args.maintenance_embed.resolve(strict=True)
        require(BASE["file_sha"](args.maintenance_embed) == BASE["EMBED_SHA"], "wrong Windows maintenance fixture digest")
        require(sys.platform == "win32", "native Windows host required")
        identity = json.loads(args.native_windows_pilot.read_text())
        require(identity["result"] == "pass" and identity["os"] == "windows"
                and identity["source_sha"] == args.source_sha
                and identity["binary_sha256"] == args.sha256
                and identity["weights_verified"] is True and identity["cpu_placement"] is True
                and identity["explicit_gpu_rejected"] is True
                and isinstance(args.run_id, str) and args.run_id.isdecimal(),
                "invalid native Windows CPU pilot identity")
        identity["ci_run_id"] = args.run_id
        binding = {"native_pilot_sha256": BASE["file_sha"](args.native_windows_pilot), "os":"windows"}
    else:
        require(sys.platform == "linux", "Linux artifact requires native Linux host")
        require(args.maintenance_embed is None, "Windows maintenance probe cannot run on Linux")
        require(args.embed is not None, "Linux verified resident activation requires pinned alternate fixture")
        args.embed = args.embed.resolve(strict=True)
        require(BASE["file_sha"](args.embed) == BASE["EMBED_SHA"], "wrong alternate fixture digest")
        require(args.source_sha is None and args.sha256 is None and args.run_id is None,
                "unexpected native identity arguments")
        identity = json.loads(args.manifest.read_text())
        require(identity["packaging_tree"] == "clean"
                and re.fullmatch("[0-9a-f]{64}",identity["archive_sha256"]),
                "invalid Linux candidate identity")
        binding = {"archive_sha256":identity["archive_sha256"]}
    require(re.fullmatch("[0-9a-f]{40}",identity["source_sha"])
            and re.fullmatch("[0-9a-f]{64}",identity["binary_sha256"])
            and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+",identity["version"])
            and isinstance(identity["ci_run_id"],str) and identity["ci_run_id"].isdecimal(),
            "invalid candidate identity")
    require(BASE["file_sha"](args.binary) == identity["binary_sha256"]
            and BASE["file_sha"](args.chat) == CHAT_SHA, "candidate or weights mismatch")
    report = {"source_sha":identity["source_sha"],"binary_sha256":identity["binary_sha256"],
              "ci_run_id":identity["ci_run_id"],"version":identity["version"],
              **binding,"weight_sha256":CHAT_SHA,"passed":False,
              "scope":"same-host real CPU Worker contract; not actual Router, WAN, GPU or production"}
    require(not args.report.exists(), "report already exists")
    try:
        with tempfile.TemporaryDirectory(prefix="burncloud-worker-contract-") as tmp:
            root=Path(tmp)
            server=BASE["Server"](args.binary,root,2)
            if native_windows:
                private_dir = root / "worker-keys"
                cmd = [str(args.binary), "worker-key-init", "--directory", str(private_dir)]
                result = subprocess.run(cmd, env=server.env, cwd=root, stdin=subprocess.DEVNULL,
                                        capture_output=True, timeout=20)
                require(result.returncode == 0, "private Worker key provisioning refused")
                key_file = private_dir / "worker.key"
                marker_file = private_dir / "worker.key.commit"
                key_bytes = key_file.read_bytes()
                require(re.fullmatch(b"[0-9a-f]{64}\n", key_bytes) is not None
                        and marker_file.stat().st_size == 40, "invalid generated fixture key or marker")
                key = key_bytes[:-1].decode("ascii")
                require(key.encode() not in result.stdout+result.stderr, "key leaked from provisioning")
                original_marker = marker_file.read_bytes()
                duplicate = subprocess.run(cmd, env=server.env, cwd=root, stdin=subprocess.DEVNULL,
                                           capture_output=True, timeout=20)
                require(duplicate.returncode != 0 and key_file.read_bytes() == key_bytes
                        and marker_file.read_bytes() == original_marker,
                        "duplicate provisioning changed Worker credential")
                require(key.encode() not in duplicate.stdout+duplicate.stderr, "key leaked from duplicate provisioning")
            else:
                key=secrets.token_hex(32)
                key_file=root/"worker.key"
                fd=os.open(key_file,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
                with os.fdopen(fd,"w") as out:
                    out.write(key+"\n")
            try:
                runtime=server.start()
                require(runtime["gpu_offload_supported"] is False,"CPU-only contract")
                server.install(ALIAS,args.chat,CHAT_SHA)
                if native_windows:
                    server.install(WINDOWS_MAINTENANCE_ALIAS,args.maintenance_embed,BASE["EMBED_SHA"])
                    server.checked("/api/copy", {"source":ALIAS,"destination":WINDOWS_BACKUP_ALIAS})
                    server.verify(WINDOWS_BACKUP_ALIAS,CHAT_SHA)
                    # Reuse the exact installed weight for a pinned starter
                    # alias. No second model download or extra warmup.
                    server.checked("/api/copy",{"source":ALIAS,"destination":"burncloud-smollm2:135m"})
                    server.verify("burncloud-smollm2:135m",CHAT_SHA)
                local_catalog=server.checked("/v1/models")
                require("ready" not in local_catalog and "burncloud_readiness_schema" not in local_catalog,
                        "ordinary catalog changed")
                server.stop()
                server.env.update(BURNCLOUD_WORKER_PORT="0",BURNCLOUD_WORKER_MODEL=ALIAS,
                                  BURNCLOUD_WORKER_SHA256="sha256:"+CHAT_SHA,
                                  BURNCLOUD_WORKER_KEY_FILE=str(key_file),
                                  BURNCLOUD_WORKER_MAX_TOKENS="512")
                saved=server.env.pop("BURNCLOUD_WORKER_KEY_FILE")
                rejected_start(server)
                server.env["BURNCLOUD_WORKER_KEY_FILE"]=saved
                # A strict production GPU policy must fail closed before
                # exposing a listener on this deliberately CPU-only candidate.
                server.env["BURNCLOUD_WORKER_REQUIRE_FULL_GPU"]="true"
                server.env["BURNCLOUD_WORKER_REQUIRE_MODEL_PIN"]="true"
                try:
                    rejected_start(server)  # no independent serving profile pin
                    server.env["BURNCLOUD_WORKER_SERVING_PROFILE_SHA256"]="sha256:"+"0"*64
                    rejected_start(server)  # pinned profile, but CPU-only backend
                finally:
                    server.env.pop("BURNCLOUD_WORKER_REQUIRE_FULL_GPU",None)
                    server.env.pop("BURNCLOUD_WORKER_REQUIRE_MODEL_PIN",None)
                    server.env.pop("BURNCLOUD_WORKER_SERVING_PROFILE_SHA256",None)
                report["gpu_required_policy_cpu_refused"]=True
                # A known-wrong independently pinned local serving profile
                # may not be advertised as ready, even after real warmup.
                server.env["BURNCLOUD_WORKER_SERVING_PROFILE_SHA256"]="sha256:"+"0"*64
                server.env["BURNCLOUD_WORKER_REQUIRE_MODEL_PIN"]="true"
                try:
                    server.start(); wrong_worker=locate_worker(server)
                    status,_=server.request("/api/worker/consent",{"accepting_shared_work":True})
                    require(status==503,"wrong serving profile activated Worker")
                    ready(wrong_worker,key,False)
                    require_zero_shared_usage(server)
                finally:
                    server.stop()
                    server.env.pop("BURNCLOUD_WORKER_SERVING_PROFILE_SHA256",None)
                    server.env.pop("BURNCLOUD_WORKER_REQUIRE_MODEL_PIN",None)
                report["wrong_serving_profile_refused_after_warmup"]=True
                if os.name=="posix":
                    key_file.chmod(0o644)
                    rejected_start(server)
                    key_file.chmod(0o600)
                elif native_windows:
                    # All files are fresh synthetic fixtures; no user key or ACL is modified.
                    for private_file in (key_file, marker_file, private_dir):
                        grant = subprocess.run(["icacls.exe", str(private_file), "/grant", "*S-1-1-0:R"],
                                               capture_output=True, timeout=20)
                        require(grant.returncode == 0, "could not prepare broad synthetic ACL")
                        try:
                            rejected_start(server)
                        finally:
                            restore = subprocess.run(["icacls.exe", str(private_file), "/remove:g", "*S-1-1-0"],
                                                     capture_output=True, timeout=20)
                            require(restore.returncode == 0, "could not restore synthetic ACL")
                    marker_file.write_bytes(b"x"*40)
                    try:
                        rejected_start(server)
                    finally:
                        marker_file.write_bytes(original_marker)
                    hardlink = private_dir / "synthetic-link"
                    os.link(key_file, hardlink)
                    try:
                        rejected_start(server)
                    finally:
                        hardlink.unlink()
                    alias = root / "synthetic-key-junction"
                    # These paths are owned temporary fixtures. Use the native
                    # cmd mklink builtin rather than starting a second Windows
                    # PowerShell host, which timed out before fixture creation.
                    # Refuse metacharacters instead of interpolating untrusted
                    # paths into a shell command. Do not skip the junction test.
                    for path in (alias, private_dir):
                        require(path.is_absolute() and not any(c in str(path) for c in '%!^&|<>"\r\n'),
                                "unsafe synthetic junction path")
                    cmd = Path(os.environ["SystemRoot"]) / "System32" / "cmd.exe"
                    junction = subprocess.run(
                        [str(cmd), "/d", "/v:off", "/c", "mklink", "/J", str(alias), str(private_dir)],
                        cwd=root, stdin=subprocess.DEVNULL, capture_output=True, timeout=20)
                    require(junction.returncode == 0, "could not prepare synthetic key directory junction")
                    try:
                        require(alias.is_junction() and os.path.samefile(alias, private_dir),
                                "synthetic junction did not target the exact private fixture")
                        server.env["BURNCLOUD_WORKER_KEY_FILE"] = str(alias/"worker.key")
                        rejected_start(server)
                    finally:
                        server.env["BURNCLOUD_WORKER_KEY_FILE"] = str(key_file)
                        alias.rmdir()
                    require(private_dir.is_dir(), "junction cleanup affected synthetic key directory")
                    plain = root / "legacy.key"
                    plain.write_bytes(key_bytes)
                    server.env["BURNCLOUD_WORKER_KEY_FILE"] = str(plain)
                    try:
                        rejected_start(server)
                    finally:
                        server.env["BURNCLOUD_WORKER_KEY_FILE"] = str(key_file)
                server.env["BURNCLOUD_WORKER_SHA256"]="sha256:"+"0"*64
                server.start()
                worker=locate_worker(server)
                ready(worker,key,False)
                status,_=server.request("/api/worker/consent",{"accepting_shared_work":True})
                require(status==503,"wrong weight pin accepted")
                ready(worker,key,False)
                server.stop()
                server.env["BURNCLOUD_WORKER_SHA256"]="sha256:"+CHAT_SHA
                if native_windows:
                    # Ordinary Windows default is model P2P off, but a separate
                    # owner-confirmed official engine install route is eligible.
                    # No source registration, transfer or public peer is made.
                    server.env.pop("BURNCLOUD_P2P",None)
                server.start()
                worker=locate_worker(server)
                ready(worker,key,False)
                require(send(worker,PATH,payload(),key=key)[0] == 503,
                        "shared jobs admitted before explicit owner consent")
                require(server.checked("/api/worker/consent")["accepting_shared_work"] is False,
                        "shared enrollment must default closed")
                if native_windows:
                    server.checked("/api/worker/consent",{"accepting_shared_work":True})
                    ready(worker,key)
                    peer_before=server.checked("/api/p2p")
                    require(peer_before["enabled"] is False, "ordinary Windows model P2P not closed")
                    prior=server.checked("/api/engine/install")
                    engine_request={"backend":"cpu","generation":1,"owner_confirmed":True,
                                    "owner_intent_guard":prior["owner_intent_guard"]}
                    before_install=server.checked("/api/admission")
                    before_usage=shared_usage(server)
                    code,denied=send(server.base,"/api/engine/install",engine_request,headers={"Origin":server.base})
                    expected={"job_id":denied.get("job_id"),"stage":"preflight","code":"shared-intake-active",
                              "next_step":"pause-shared-intake-before-deployment"}
                    require(code==409 and denied.get("phase")=="failed" and denied.get("failure")==expected,
                            "native active shared Worker allowed engine install or lost diagnostic")
                    code,replay=send(server.base,"/api/engine/install",engine_request,headers={"Origin":server.base})
                    require(code==200 and replay.get("existing_job") is True and replay.get("job_id")==denied.get("job_id"),
                            "native engine denial replay created a new job")
                    require(server.checked("/api/diagnostics")["engine_install_failure"]==expected,
                            "native engine denial missing redacted diagnostic")
                    after=server.checked("/api/p2p")
                    require(all(after[k]==peer_before[k] for k in ("node_id","uploaded","downloaded","shares"))
                            and server.checked("/api/admission")==before_install and shared_usage(server)==before_usage
                            and server.checked("/api/worker/consent")["accepting_shared_work"] is True,
                            "native denied engine install changed peer bytes, usage or intake")
                    report["native_shared_engine_install"]={"http":409,"replay_http":200,
                        "diagnostic":expected,"zero_new_payload_or_admission":True,"shared_intake_preserved":True}
                    # Actual native warm starter preload must be refused
                    # before another admission/usage or rebind of the shared
                    # resident; ordinary local use is separately exercised.
                    before_starter=server.checked("/api/admission")
                    before_starter_usage=shared_usage(server)
                    prior_ready=ready(worker,key)
                    status,blocked=server.request("/api/generate",{"model":"burncloud-smollm2:135m",
                        "starter_profile":"chat-small","expected_digest":"sha256:"+CHAT_SHA,
                        "stream":False,"prompt":"","keep_alive":"5m","options":{"num_gpu":0,"num_ctx":2048}})
                    after_ready=ready(worker,key)
                    require(status==409 and blocked.get("code")=="shared_activation_or_intake_active"
                            and server.checked("/api/admission")==before_starter
                            and shared_usage(server)==before_starter_usage
                            and after_ready["burncloud_readiness_observation"]==prior_ready["burncloud_readiness_observation"]
                            and after_ready["burncloud_liveness_observation"]==prior_ready["burncloud_liveness_observation"]
                            and server.checked("/api/worker/consent")["accepting_shared_work"] is True,
                            "native marked starter preload disturbed active shared Worker")
                    report["native_warm_starter_preload"]={"http":409,"no_admission_or_usage":True,
                        "same_shared_readiness":True,"exact_alias_reused":True}
                    windows_worker_hold_probe(server,worker,key,report)
                else:
                    verified_resident_activation_probe(server, worker, key, args.embed, report)
                require(send(worker,"/v1/models")[0] == 401,"missing authentication accepted")
                require(send(worker,"/v1/models",key="missing-"+key)[0] == 401,"wrong authentication accepted")
                require(duplicate_auth(worker,key)==401,"duplicate authentication accepted")
                require(send(worker,"/v1/models",key=key,headers={"Host":"invalid.example"})[0] == 403,
                        "non-local Host accepted")
                require(send(worker,"/v1/models",key=key,headers={"Origin":"https://invalid.example"})[0] == 403,
                        "foreign Origin accepted")
                require(send(worker,"/api/admission",{"accepting_new_work":False},key=key)[0] == 404,
                        "owner control exposed on Worker")
                require(send(worker,"/api/worker/consent",key=key)[0] == 404,
                        "owner shared usage exposed on Worker listener")
                require(send(worker,"/api/tags",key=key)[0] == 404,"model catalog exposed")
                require(send(worker,PATH,{**payload(),"model":"other:latest"},key=key)[0] == 400,
                        "unconfigured model accepted")
                for field,value in (("keep_alive",0),("options",{"num_gpu":10000}),
                                    ("system","override"),("max_tokens",513)):
                    require(send(worker,PATH,{**payload(),field:value},key=key)[0] == 400,
                            "disallowed field or cap accepted: "+field)
                for tier in ("priority", "flex", "auto", None, False):
                    require(send(worker,PATH,{**payload(),"service_tier":tier},key=key)[0]==400,
                            "unsupported service tier accepted")
                before=server.checked("/api/admission")["state"]["accepted"]
                status,err=send(worker,PATH,payload(),key=key,headers={"X-BurnCloud-Model-SHA256":"sha256:"+"0"*64})
                require(status == 409 and err.get("error",{}).get("code") == "worker_artifact_pin_mismatch",
                        "wrong artifact pin admitted or not rejected with dedicated conflict code")
                status,err=send(worker,PATH,payload(),key=key,headers={"X-BurnCloud-Model-SHA256":"sha256:"+CHAT_SHA.upper()})
                require(status == 400 and err.get("error",{}).get("code") == "worker_artifact_pin_invalid",
                        "noncanonical artifact pin accepted or incorrectly classified")
                status,err=duplicate_pin(worker,key)
                require(status == 400 and err.get("error",{}).get("code") == "worker_artifact_pin_invalid",
                        "duplicate artifact pin accepted or incorrectly classified")
                require(server.checked("/api/admission")["state"]["accepted"] == before,
                        "rejected artifact pin changed admitted count")
                observed_before_json=ready(worker,key)["burncloud_readiness_observation"]
                usage_before=require_zero_shared_usage(server)
                trace_json="12345678-1234-4abc-8abc-123456789abc"
                trace_sse="12345678-1234-4abc-8abc-123456789abd"
                pin={"X-BurnCloud-Model-SHA256":"sha256:"+CHAT_SHA}
                before_trace=server.checked("/api/admission")
                status,err=send(worker,PATH,payload(),key=key,headers={**pin,"x-client-request-id":"invalid-test-trace"})
                require(status==400 and err.get("error",{}).get("code")=="worker_attempt_invalid",
                        "malformed local attempt trace admitted")
                require(server.checked("/api/admission")==before_trace and shared_usage(server)==usage_before,
                        "invalid attempt trace changed admission or usage")
                profile_header="x-burncloud-serving-profile-sha256"
                instance_header="x-burncloud-worker-instance"
                epoch_header="x-burncloud-worker-consent-epoch"
                bound_headers={profile_header:observed_before_json["serving_profile_sha256"],
                    instance_header:observed_before_json["instance_id"],
                    epoch_header:observed_before_json["consent_epoch"]}
                capacity_before=ready(worker,key)["burncloud_chat_attempt_capacity"]
                for bad,expected_status,expected_code in (
                    ({**bound_headers,profile_header:"sha256:"+"0"*64},409,"worker_serving_profile_pin_mismatch"),
                    ({**bound_headers,profile_header:"sha256:"+"A"*64},400,"worker_serving_profile_pin_invalid"),
                    ({**bound_headers,instance_header:"0"*32},409,"worker_readiness_binding_mismatch"),
                    ({**bound_headers,epoch_header:str(int(bound_headers[epoch_header])+1)},409,"worker_readiness_binding_mismatch"),
                    ({**bound_headers,epoch_header:"01"},400,"worker_readiness_binding_invalid"),
                    ({instance_header:bound_headers[instance_header]},400,"worker_readiness_binding_invalid"),
                    ({epoch_header:bound_headers[epoch_header]},400,"worker_readiness_binding_invalid"),
                ):
                    status,err=send(worker,PATH,payload(),key=key,
                        headers={**pin,**bad,"x-client-request-id":trace_json})
                    require(status==expected_status and err.get("error",{}).get("code")==expected_code,
                        "wrong or malformed explicit chat readiness binding admitted")
                status,err=duplicate_pin(worker,key,profile_header,bound_headers[profile_header])
                require(status==400 and err.get("error",{}).get("code")=="worker_serving_profile_pin_invalid",
                    "duplicate serving profile pin admitted")
                require(server.checked("/api/admission")==before_trace and shared_usage(server)==usage_before
                    and ready(worker,key)["burncloud_chat_attempt_capacity"]==capacity_before,
                    "rejected readiness binding changed admission, usage or trace capacity")
                first_status,first_body,trace_binding=send(worker,PATH,{**payload(),"service_tier":"default"},key=key,
                    headers={**pin,**bound_headers,"x-client-request-id":trace_json},correlation=True)
                first=(first_status,first_body)
                require(trace_binding["x-client-request-id"]==trace_json and
                    trace_binding["x-burncloud-model-sha256"]=="sha256:"+CHAT_SHA and
                    re.fullmatch(r"[a-f0-9]{32}",trace_binding["x-burncloud-worker-instance"] or "") and
                    (trace_binding["x-burncloud-worker-consent-epoch"] or "").isdigit() and
                    int(trace_binding["x-burncloud-worker-consent-epoch"])>0,
                    "actual JSON request attempt not correlated to the verified resident epoch")
                require(trace_binding["x-burncloud-worker-instance"]==observed_before_json["instance_id"]
                        and trace_binding["x-burncloud-worker-consent-epoch"]==observed_before_json["consent_epoch"]
                        and trace_binding["x-burncloud-model-sha256"]==observed_before_json["model_sha256"]
                        and trace_binding["x-burncloud-serving-profile-sha256"]==observed_before_json["serving_profile_sha256"],
                        "actual JSON head differs from authenticated readiness observation")
                tokens=assert_real(first)
                usage_after=shared_usage(server)
                assert_shared_chat_delta(usage_before,usage_after,first[1]['usage'])
                report['shared_usage_observation']={'warmup_local_and_refused_excluded':True,
                    'actual_json_terminal':usage_after['chat']}
                technical=server.checked("/api/worker/consent")["verified_serving_profile"]
                require(trace_binding["x-burncloud-serving-profile-sha256"]==technical["profile_sha256"],
                        "correlated response profile does not match owner-verified resident profile")
                after_first=server.checked("/api/admission")
                status,err=send(worker,PATH,payload(),key=key,headers={**pin,"x-client-request-id":trace_json})
                require(status==409 and err.get("error",{}).get("code")=="worker_attempt_replayed"
                        and "usage" not in err,"same trace admitted a second inference")
                require(server.checked("/api/admission")==after_first and shared_usage(server)==usage_after,
                        "attempt replay changed admission or usage")
                report["router_trace_observation"]={"scope":"same-host synthetic Router trace; not actual external identity, region, GPU, billing or durable replay prevention",
                    "valid_json_head_bound_to_resident_profile":True,"malformed_trace_refused":True,
                    "duplicate_trace_refused_without_new_admission_or_usage":True,
                    "explicit_readiness_binding_refusals_without_admission_usage_or_trace":True}
                record=technical["profile"]
                report["verified_local_serving_profile"]={"profile_sha256":technical["profile_sha256"],
                    "model_pin_verified":record["weight_sha256"]=="sha256:"+CHAT_SHA,
                    "tokenizer_binding_verified":record["tokenizer_binding_sha256"]=="sha256:"+CHAT_SHA,
                    "template_binding_verified":record["template_binding_sha256"]=="sha256:"+CHAT_SHA,
                    "engine_executable_sha256":record["engine"]["executable_sha256"],
                    "actual_full_gpu_offload_observed":record["full_gpu_offload_observed"],
                    "context_length":record["context_length"]}
                encoded=json.dumps(record,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()
                require(technical["profile_sha256"]=="sha256:"+hashlib.sha256(encoded).hexdigest() and
                        record["weight_sha256"]==record["tokenizer_binding_sha256"]==record["template_binding_sha256"]=="sha256:"+CHAT_SHA and
                        record["engine"]["executable_sha256"]==server.external_engine["executable_sha256"] and
                        record["full_gpu_offload_observed"] is False and record["context_length"]>0,
                        "verified local technical profile evidence differs")
                report["artifact_pin"]={"schema":1,"verified_ready_digest":"sha256:"+CHAT_SHA,
                                        "mismatch_http":409,"mismatch_code":"worker_artifact_pin_mismatch",
                                        "invalid_and_duplicate_http":400,"invalid_code":"worker_artifact_pin_invalid",
                                        "rejected_admission_delta":0,"matching_pin_inference":True}
                if native_windows:
                    # Changed synthetic marker or access policy after the
                    # listener started must revoke intake, not merely affect startup.
                    for change in ("marker", "acl"):
                        if change == "marker":
                            marker_file.write_bytes(b"x"*40)
                        else:
                            result = subprocess.run(["icacls.exe", str(key_file), "/grant", "*S-1-1-0:R"],
                                                    capture_output=True, timeout=20)
                            require(result.returncode == 0, "could not prepare live broad synthetic ACL")
                        try:
                            require(send(worker,PATH,payload(),key=key)[0] == 401,
                                    "live credential drift accepted authenticated inference")
                            require(server.checked("/api/worker/consent")["accepting_shared_work"] is False,
                                    "live credential drift did not revoke shared consent")
                            status,_=server.request("/api/worker/consent",{"accepting_shared_work":True})
                            require(status==503, "invalid live credential reactivated Worker")
                        finally:
                            if change == "marker":
                                marker_file.write_bytes(original_marker)
                            else:
                                result = subprocess.run(["icacls.exe", str(key_file), "/remove:g", "*S-1-1-0"],
                                                        capture_output=True, timeout=20)
                                require(result.returncode == 0, "live synthetic ACL restore failed")
                        ready(worker,key,False)
                        require(send(worker,PATH,payload(),key=key)[0] == 503,
                                "credential restoration silently reopened shared intake")
                        server.checked("/api/worker/consent",{"accepting_shared_work":True})
                        ready(worker,key)
                        tokens+=assert_real(send(worker,PATH,payload(),key=key))
                if os.name == "posix":
                    # All mutations concern a freshly generated isolated key.
                    # A credential becoming unsafe must revoke shared intake,
                    # and restoring the original bytes must not reopen it.
                    original_key = key_file.read_bytes()
                    alias = root / "worker-key-alias"
                    for change in ("mode", "content", "removed", "hardlink", "symlink"):
                        try:
                            if change == "mode":
                                key_file.chmod(0o644)
                            elif change == "content":
                                key_file.write_text(secrets.token_hex(32)+"\n")
                            elif change == "removed":
                                key_file.unlink()
                            elif change == "hardlink":
                                os.link(key_file, alias)
                            else:
                                key_file.rename(alias)
                                key_file.symlink_to(alias)
                            if change == "removed":
                                require(server.checked("/api/worker/consent")["accepting_shared_work"] is False,
                                        "local owner status did not observe missing credential")
                            require(send(worker,PATH,payload(),key=key)[0] == 401,
                                    "unsafe or changed live POSIX credential accepted inference")
                            require(server.checked("/api/worker/consent")["accepting_shared_work"] is False,
                                    "live POSIX credential drift did not revoke shared intake")
                            status,_=server.request("/api/worker/consent",{"accepting_shared_work":True})
                            require(status==503, "invalid live POSIX credential reactivated Worker")
                        finally:
                            key_file.unlink(missing_ok=True)
                            alias.unlink(missing_ok=True)
                            fd=os.open(key_file,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
                            with os.fdopen(fd,"wb") as out:
                                out.write(original_key)
                        ready(worker,key,False)
                        require(send(worker,PATH,payload(),key=key)[0]==503,
                                "POSIX credential restoration silently reopened shared intake")
                        server.checked("/api/worker/consent",{"accepting_shared_work":True})
                        ready(worker,key)
                        tokens+=assert_real(send(worker,PATH,payload(),key=key))
                sse=payload(16,True)
                sse["service_tier"]="default"
                sse["stream_options"]={"include_usage":True}
                usage_before=shared_usage(server)
                observed_before_sse=ready(worker,key)["burncloud_readiness_observation"]
                sse_bound_headers={profile_header:observed_before_sse["serving_profile_sha256"],
                    instance_header:observed_before_sse["instance_id"],
                    epoch_header:observed_before_sse["consent_epoch"]}
                status,raw,sse_binding=send(worker,PATH,sse,key=key,stream=True,
                    headers={**pin,**sse_bound_headers,"x-client-request-id":trace_sse},correlation=True)
                require(status==200 and "data: [DONE]" in raw,"invalid real SSE")
                current_profile=server.checked("/api/worker/consent")["verified_serving_profile"]["profile_sha256"]
                require(sse_binding["x-client-request-id"]==trace_sse and
                    sse_binding["x-burncloud-model-sha256"]=="sha256:"+CHAT_SHA and
                    sse_binding["x-burncloud-serving-profile-sha256"]==current_profile and
                    sse_binding["x-burncloud-worker-instance"]==trace_binding["x-burncloud-worker-instance"] and
                    (sse_binding["x-burncloud-worker-consent-epoch"] or "").isdigit(),
                    "actual SSE attempt not correlated to resident context")
                require(sse_binding["x-burncloud-worker-instance"]==observed_before_sse["instance_id"]
                        and sse_binding["x-burncloud-worker-consent-epoch"]==observed_before_sse["consent_epoch"]
                        and sse_binding["x-burncloud-model-sha256"]==observed_before_sse["model_sha256"]
                        and sse_binding["x-burncloud-serving-profile-sha256"]==observed_before_sse["serving_profile_sha256"],
                        "actual SSE head differs from authenticated readiness observation")
                report["router_trace_observation"]["readiness_observation_matches_actual_json_sse_heads"]=True
                report["router_trace_observation"]["valid_sse_head_and_actual_terminal"]=True
                frames=[json.loads(line[6:]) for line in raw.splitlines()
                        if line.startswith("data: ") and line!="data: [DONE]"]
                usage_frames=[frame["usage"] for frame in frames if isinstance(frame.get("usage"),dict)]
                require(len(usage_frames)==1 and usage_frames[0].get("total_tokens",0)>0,
                        "missing or duplicate SSE usage")
                assert_meter(usage_frames[0])
                usage_after=shared_usage(server)
                assert_shared_chat_delta(usage_before,usage_after,usage_frames[0])
                report['shared_usage_observation']['actual_sse_terminal_delta']={k:usage_after['chat'][k]-usage_before['chat'][k] for k in usage_after['chat']}
                guard_before_local_pause = owner_guard(server)
                tokens+=queue_drain_probe(server,worker,key,report)
                server.checked("/api/admission",{"accepting_new_work":True})
                ready(worker,key,False)
                require(send(worker,PATH,payload(),key=key)[0] == 503,
                        "local resume silently re-enabled shared work")
                guarded_denied(server, worker, key, guard_before_local_pause, 409)
                activate_with_fresh_guard(server, worker, key, exercise_invalid=True)
                before_replay=server.checked("/api/admission")
                usage_before_replay=shared_usage(server)
                status,err=send(worker,PATH,payload(),key=key,headers={**pin,"x-client-request-id":trace_sse})
                require(status==409 and err.get("error",{}).get("code")=="worker_attempt_replayed"
                        and server.checked("/api/admission")==before_replay and shared_usage(server)==usage_before_replay,
                        "fresh owner consent silently re-enabled an old process trace")
                report["router_trace_observation"]["old_trace_refused_after_new_owner_consent"]=True
                fresh_binding=ready(worker,key)["burncloud_readiness_observation"]
                require(fresh_binding["consent_epoch"]!=sse_bound_headers[epoch_header],
                    "fresh owner activation retained the old consent epoch")
                capacity_before=ready(worker,key)["burncloud_chat_attempt_capacity"]
                status,err=send(worker,PATH,payload(),key=key,headers={**pin,**sse_bound_headers,
                    "x-client-request-id":"12345678-1234-4abc-8abc-123456789abe"})
                require(status==409 and err.get("error",{}).get("code")=="worker_readiness_binding_mismatch"
                    and server.checked("/api/admission")==before_replay
                    and shared_usage(server)==usage_before_replay
                    and ready(worker,key)["burncloud_chat_attempt_capacity"]==capacity_before,
                    "stale consent binding with a new trace admitted after owner reactivation")
                report["router_trace_observation"]["stale_consent_binding_refused_before_admission"]=True
                report["owner_activation_guard"] = {
                    "scope": "same-host owner freshness only; not a credential or attestation",
                    "stale_after_local_pause_and_resume_refused": True,
                    "wrong_instance_model_and_malformed_refused": True,
                    "unsupported_cpu_thermal_selection_refused": True,
                    "fresh_activation_and_replay_refusal": True,
                    "already_open_guard_does_not_warm_up": True,
                    "rejections_do_not_change_admission_or_shared_usage": True,
                }
                listing = ready(worker,key)
                require(listing.get("burncloud_model_pin_required") is False
                        and server.checked("/api/worker/consent").get("model_pin_required") is False,
                        "legacy model pin policy was not explicitly indicated")
                tokens+=assert_real(send(worker,PATH,payload(),key=key,headers={}))
                # Reboot while explicitly paused. Switch only this synthetic
                # Worker to strict pin policy; retain the original real job.
                report["strict_model_pin"] = {"legacy_unpinned_inference": True}
                # Existing local API reopens as documented; shared eligibility stays closed.
                paused = server.checked("/api/worker/consent",{"accepting_shared_work":False})
                require(paused["owner_shared_lease"] == {"schema":1,"state":"closed","duration_seconds":None,"remaining_ms":None},
                        "explicit pause did not revoke bounded lease")
                report["owner_shared_lease"] = {
                    "scope": "actual same-host bounded consent; expiry race proven by deterministic Rust tests",
                    "unguarded_lease_refused_without_admission_or_usage": True,
                    "actual_guarded_bounded_activation": True,
                    "replay_did_not_extend": True,
                    "pause_cleared_lease": True,
                }
                ready(worker,key,False)
                before_local=shared_usage(server)
                local=server.checked('/api/generate',{'model':ALIAS,'prompt':'hello','options':{'num_predict':2},'stream':False})
                require(local.get('done') is True and local.get('prompt_eval_count',0)>0,
                        'ordinary local generation did not exercise actual input tokens')
                require(shared_usage(server)==before_local,'ordinary local inference counted as shared work')
                report['shared_usage_observation']['ordinary_local_excluded']=True
                old_process_guard = owner_guard(server)
                server.stop()
                server.env["BURNCLOUD_WORKER_REQUIRE_MODEL_PIN"] = "true"
                server.start()
                worker=locate_worker(server)
                require(server.checked("/api/admission")["state"]["accepting_new_work"],
                        "existing local restart semantics changed")
                ready(worker,key,False)
                require(send(worker,PATH,payload(),key=key)[0] == 503,
                        "restarted paused Worker silently accepted shared work")
                require(server.checked("/api/worker/consent")["accepting_shared_work"] is False,
                        "shared consent did not fail closed on reboot")
                require_zero_shared_usage(server)
                report['shared_usage_observation']['restart_reset']=True
                require(server.checked("/api/worker/consent")["owner_shared_lease"]["state"] == "closed",
                        "restart restored bounded lease")
                report["owner_shared_lease"]["restart_closed"] = True
                require(owner_guard(server)["instance_id"] != old_process_guard["instance_id"],
                        "owner consent instance did not change on restart")
                guarded_denied(server, worker, key, old_process_guard, 409)
                activate_with_fresh_guard(server, worker, key)
                report["owner_activation_guard"]["old_process_snapshot_refused"] = True
                listing = ready(worker,key)
                new_observation=listing["burncloud_readiness_observation"]
                require(new_observation["instance_id"]!=observed_before_sse["instance_id"]
                        and new_observation["instance_id"]==owner_guard(server)["instance_id"]
                        and new_observation["consent_epoch"]==owner_guard(server)["revision"],
                        "fresh authenticated readiness did not identify the new process and consent")
                report["router_trace_observation"]["restart_closed_and_new_instance_observed"]=True
                require(listing.get("burncloud_model_pin_required") is True
                        and server.checked("/api/worker/consent").get("model_pin_required") is True,
                        "strict model pin policy not indicated")
                before = wait_state(server, lambda s:s["state"]["active"]==0 and s["state"]["queued"]==0)
                usage_before=shared_usage(server)
                status,err=send(worker,PATH,payload(),key=key,headers={})
                require(status==400 and err.get("error",{}).get("code")=="worker_artifact_pin_required",
                        "strict Worker did not refuse missing model pin")
                require(server.checked("/api/admission")==before and shared_usage(server)==usage_before,
                        "missing required artifact pin changed admission or shared usage")
                tokens+=assert_real(send(worker,PATH,payload(),key=key))
                report["strict_model_pin"].update({"strict_readiness_advertised":True,
                    "missing_pin_refused_before_admission":True,"matching_pin_inference":True})
                if sys.platform.startswith("linux"):
                    tokens+=active_child_crash_probe(server,worker,key,report)
                    tokens+=idle_child_crash_probe(server,worker,key,report)
                server.checked("/api/generate",{"model":ALIAS,"keep_alive":0,"stream":False})
                ready(worker,key,False)
                require(server.checked("/api/worker/consent")["accepting_shared_work"] is False,
                        "explicit local unload failed to revoke shared consent")
                require(send(worker,PATH,payload(),key=key)[0]==503,"evicted shared model accepted")
                if native_windows:
                    windows_worker_hold_release_probe(server,worker,key,report)
                server.checked("/api/generate",{"model":ALIAS,"keep_alive":"5m","stream":False})
                ready(worker,key,False)
                require(send(worker,PATH,payload(),key=key)[0]==503,"local preload re-enabled shared work")
                server.checked("/api/worker/consent",{"accepting_shared_work":True})
                ready(worker,key)
                # Change the configured manifest with same weight; old verified setup
                # must not silently continue under altered template/parameters.
                manifest_path=root/'models'/'manifests'/(hashlib.sha256(ALIAS.encode()).hexdigest()+'.json')
                original=manifest_path.read_bytes()
                server.checked("/api/create",{"model":ALIAS,"from":ALIAS,
                                              "system":"changed owner configuration","stream":False})
                ready(worker,key,False)
                require(send(worker,PATH,payload(),key=key)[0]==503,"changed manifest accepted")
                require(server.checked("/api/worker/consent")["accepting_shared_work"] is False,
                        "manifest drift did not revoke consent")
                # Restore exact bytes in this isolated model store, without an API
                # regeneration that would change catalog timestamps.
                restore=manifest_path.with_suffix('.restore')
                restore.write_bytes(original)
                os.replace(restore,manifest_path)
                require(manifest_path.read_bytes()==original,"test manifest restore differed")
                ready(worker,key,False)
                require(send(worker,PATH,payload(),key=key)[0]==503,"restored manifest reopened shared intake")
                server.checked("/api/worker/consent",{"accepting_shared_work":True})
                ready(worker,key)
                if os.name=="posix":
                    # Keep the old inode alive for the mmap; replace the path by
                    # a same-size altered file with exactly the old mtime.
                    weight=root/'models'/'blobs'/('sha256-'+CHAT_SHA)
                    baseline=weight.stat()
                    altered=weight.with_suffix('.altered-test')
                    retained=weight.with_suffix('.retained-test')
                    shutil.copyfile(weight,altered)
                    with altered.open('r+b') as f:
                        first=f.read(1);require(bool(first),"empty weight test fixture")
                        f.seek(0);f.write(bytes([first[0]^1]))
                    os.utime(altered,ns=(baseline.st_atime_ns,baseline.st_mtime_ns))
                    os.replace(weight,retained)
                    try:
                        os.replace(altered,weight)
                        changed=weight.stat()
                        require(changed.st_size==baseline.st_size and changed.st_mtime_ns==baseline.st_mtime_ns,
                                "same-size/mtime test fixture differs")
                        require(BASE["file_sha"](weight)!=CHAT_SHA,"test weight not changed")
                        ready(worker,key,False)
                        require(send(worker,PATH,payload(),key=key)[0]==503,"same-size/mtime weight replacement accepted")
                        require(server.checked("/api/worker/consent")["accepting_shared_work"] is False,
                                "weight replacement did not revoke consent")
                    finally:
                        os.replace(retained,weight)
                    require(BASE["file_sha"](weight)==CHAT_SHA,"test weight restore differed")
                    ready(worker,key,False)
                    require(send(worker,PATH,payload(),key=key)[0]==503,"restored weight reopened intake")
                    server.checked("/api/worker/consent",{"accepting_shared_work":True})
                    ready(worker,key)
                require("ready" not in server.checked("/v1/models"),"normal local catalog altered")
                tokens+=attempt_capacity_probe(server,key,report)
                report.update(passed=True,actual_completed_tokens_subset=tokens,
                              checks=["partial/non-private key config and wrong weight pin refused","separate opt-in listener","exact alias","auth incl duplicate","local-only",
                                      "no management routes","bounded input","Router default tier real JSON/SSE with exact meter details; non-default rejected",
                                      "bounded process-local attempt capacity advertises withdrawal, actual last SSE completes; new and legacy at capacity refused without admission/usage; explicit same-process reactivation refused and restart is closed",
                                      "actual owner-local completed shared terminal token counters agree with JSON and SSE; exclude warmup and refusals; reset after restart",
                                      "actual full shared queue HTTP 429 without admission/usage and owner pause HTTP 503/drain/resume","explicit shared consent",
                                      "actual local owner activation guarded by exact instance, revision and model pin; stale/malformed/refused requests do not warm up, reopen or count work",
                                      "paused restart stays unavailable","explicit unload revokes, local preload cannot reopen",
                                      "manifest drift revokes consent; exact byte restoration requires explicit reactivation",
                                      "verified readiness artifact digest and optional exact admission pin; mismatched/malformed/duplicate rejected before admission; matching actual inference"])
                if os.name=="posix":
                    report["checks"].append("same-size/mtime weight replacement revokes consent; digest restoration requires explicit reactivation")
                    report["checks"].append("owner activation cold-loads the true pinned mapping, not the stale locally preloaded alternate GGUF")
                if native_windows:
                    report["checks"].append("native generated credential; duplicate, broad key/marker/root ACL, marker tamper, hardlink, directory junction, legacy key refused")
                    report["checks"].append("live key ACL and commit drift revoke shared consent; restoring credential does not reopen intake")
                    report["checks"].append("Windows verified resident blocks model write/rename/delete and catalog replacement before mutation; unload releases guard and owner maintenance works")
            finally:
                server.stop()
                if os.name == "posix" and report["passed"]:
                    report["checks"].append("live POSIX key mode/content/deletion/hardlink/symlink revoke consent; restoration does not reopen")
                # Never record the key or raw environment/config in evidence.
                for log in root.glob("server-*.log"):
                    content=log.read_text(errors="replace")
                    require(key not in content,"key leaked to runtime log")
                    if not report["passed"]:
                        # Only allowlisted diagnostic categories; no raw logs or paths.
                        for code in re.findall(r"(?m)^worker_activation_failed stage=([a-z_]+)$",content):
                            report.setdefault("activation_failure_stages",[]).append(code)
                            print("Worker activation failure stage:",code)
    except Exception as exc:
        # Error classes and controlled assertion texts only; no secret or raw payload.
        report["failure"] = type(exc).__name__ + ": " + (str(exc) if isinstance(exc,AssertionError) else "test error")
        raise
    finally:
        args.report.write_text(json.dumps(report,indent=2)+"\n")


if __name__=="__main__":
    main()
