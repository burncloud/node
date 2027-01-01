#!/usr/bin/env python3
"""Actual local owner pause/drain/resume through browser against a pinned CPU candidate."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
import secrets
from pathlib import Path
import runpy
import tempfile
import urllib.request
import urllib.error

from playwright.sync_api import expect, sync_playwright

base = runpy.run_path(str(Path(__file__).with_name("test-runtime-resilience.py")))
owner_test = runpy.run_path(str(Path(__file__).with_name("test-owner-admission.py")))


def support_route(route, base_url, state):
    if route.request.url != base_url + "/api/diagnostics":
        return False
    state["requests"].append(route.request.method)
    if state.get("bad"):
        forged = {**state["good"], "engine_install_failure": {
            "job_id": 1, "stage": "acquisition", "code": "source-refused",
            "next_step": "check-current-owner-authorization", "raw": "synthetic-secret"}}
        route.fulfill(status=200, content_type="application/json", body=json.dumps(forged))
    elif state.get("bad_model"):
        forged = {**state["good"], "model_transfer_failure": {
            "local_resource_task_id":"1"*64, "stage":"acquisition", "code":"integrity-rejected",
            "next_step":"verify-pinned-resource-and-retain-cache", "raw":"synthetic-secret"}}
        route.fulfill(status=200, content_type="application/json",body=json.dumps(forged))
    elif state.get("bad_start"):
        forged = {**state["good"], "engine_start_failure":{
            "local_attempt": 2, "stage":"readiness", "code":"engine-readiness-failed",
            "next_step":"check-verified-engine-model-and-local-resources", "raw":"synthetic-secret"}}
        route.fulfill(status=200, content_type="application/json",body=json.dumps(forged))
    elif state.get("typed_fixture"):
        fixture = {**state["good"], "engine_install_failure": {
            "job_id": 3, "stage": "acquisition", "code": "source-refused",
            "next_step": "check-current-owner-authorization"},
            "model_transfer_failure":{"local_resource_task_id":"1"*64,"stage":"acquisition",
                "code":"integrity-rejected","next_step":"verify-pinned-resource-and-retain-cache"},
            "engine_start_failure":{"local_attempt":2,"stage":"readiness","code":"engine-readiness-failed",
                "next_step":"check-verified-engine-model-and-local-resources"}}
        route.fulfill(status=200, content_type="application/json", body=json.dumps(fixture))
    else:
        route.continue_()
    return True


def check_support_ui(ctx, page, server, state):
    """An explicit actual local GET, review/copy/clear and fail-closed schema."""
    assert state["requests"] == []
    expect(page.locator("#supportResult")).to_be_hidden()
    ctx.grant_permissions(["clipboard-read", "clipboard-write"], origin=server.base)
    page.locator("#supportGenerate").click()
    expect(page.locator("#supportCopy")).to_be_enabled(timeout=15000)
    raw = page.locator("#supportReport").input_value()
    report = json.loads(raw)
    state["good"] = report
    assert report["schema"] == 4 and report["product"] == "BurnCloud Node"
    assert report["engine_install_failure"] is None and report["model_transfer_failure"] is None and report["engine_start_failure"] is None
    assert report["local_service"]["status"] == "connected"
    assert report["local_service"]["inference"] is True
    assert report["local_service"]["gpu_offload_supported"] is False
    assert report["local_service"]["admission"]["active"] == 0
    assert "resilience-chat" not in raw and "127.0.0.1" not in raw
    assert state["requests"] == ["GET"]
    page.locator("#supportCopy").click()
    page.wait_for_function("(expected) => navigator.clipboard.readText().then(value => value === expected)", arg=raw, timeout=15000)
    page.locator("#manager .close").click()
    expect(page.locator("#supportResult")).to_be_hidden()
    expect(page.locator("#supportReport")).to_have_value("")
    page.locator("#manage").click()
    expect(page.locator("#supportResult")).to_be_hidden()
    assert state["requests"] == ["GET"]
    state["bad"] = True
    page.locator("#supportGenerate").click()
    expect(page.locator("#supportState")).to_contain_text("Diagnostics unavailable", timeout=15000)
    expect(page.locator("#supportCopy")).to_be_disabled()
    assert page.locator("#supportReport").input_value() == ""
    assert "synthetic-secret" not in page.locator("#supportState").inner_text()
    assert state["requests"] == ["GET", "GET"]
    page.locator("#supportClear").click()
    expect(page.locator("#supportResult")).to_be_hidden()
    state["bad"] = False
    state["bad_model"] = True
    page.locator("#supportGenerate").click()
    expect(page.locator("#supportState")).to_contain_text("Diagnostics unavailable", timeout=15000)
    expect(page.locator("#supportCopy")).to_be_disabled()
    assert page.locator("#supportReport").input_value()==""
    assert "synthetic-secret" not in page.locator("#supportState").inner_text()
    page.locator("#supportClear").click()
    state["bad_model"] = False
    state["bad_start"] = True
    page.locator("#supportGenerate").click()
    expect(page.locator("#supportState")).to_contain_text("Diagnostics unavailable", timeout=15000)
    expect(page.locator("#supportCopy")).to_be_disabled()
    assert page.locator("#supportReport").input_value() == ""
    assert "synthetic-secret" not in page.locator("#supportState").inner_text()
    page.locator("#supportClear").click()
    state["bad_start"] = False
    # Browser schema control only; not a claim that this real source refused.
    state["typed_fixture"] = True
    page.locator("#supportGenerate").click()
    expect(page.locator("#supportCopy")).to_be_enabled(timeout=15000)
    assert json.loads(page.locator("#supportReport").input_value())["engine_install_failure"] == {
        "job_id": 3, "stage": "acquisition", "code": "source-refused",
        "next_step": "check-current-owner-authorization"}
    assert json.loads(page.locator("#supportReport").input_value())["model_transfer_failure"] == {
        "local_resource_task_id":"1"*64, "stage":"acquisition", "code":"integrity-rejected",
        "next_step":"verify-pinned-resource-and-retain-cache"}
    assert json.loads(page.locator("#supportReport").input_value())["engine_start_failure"] == {
        "local_attempt":2,"stage":"readiness","code":"engine-readiness-failed",
        "next_step":"check-verified-engine-model-and-local-resources"}
    page.locator("#supportClear").click()
    state["typed_fixture"] = False


def check_shared_usage_ui(browser, server, out):
    """Real CPU Worker, owner-only GET in browser, no real Router or customer."""
    # The original test has returned intake to accepting and finished all work.
    # Restart only our isolated candidate, retaining its verified test model.
    assert os.name == "posix"
    server.stop()
    key_path = server.root / "owner-ui-worker-fixture.key"
    key = secrets.token_hex(32)
    fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(key + "\n")
    alias = "resilience-chat:latest"
    server.env.update(BURNCLOUD_P2P="direct", BURNCLOUD_P2P_PORT="0",
                      BURNCLOUD_WORKER_PORT="0", BURNCLOUD_WORKER_MODEL=alias,
                      BURNCLOUD_WORKER_SHA256="sha256:" + base["CHAT_SHA"],
                      BURNCLOUD_WORKER_KEY_FILE=str(key_path),
                      BURNCLOUD_WORKER_MAX_TOKENS="32", BURNCLOUD_WORKER_REQUIRE_MODEL_PIN="true")
    server.start()
    helper = runpy.run_path(str(Path(__file__).with_name("test-router-worker.py")))
    worker = helper["locate_worker"](server)
    ctx = browser.new_context(viewport={"width": 1280, "height": 800}, locale="en-US", color_scheme="light")
    requests, external, errors, owner_posts, consent_posts = [], [], [], [], []
    forged = {"enabled": False}
    dialog_choice = {"accept": True}
    prompts = []
    try:
        def route(r):
            req = r.request
            if not req.url.startswith(server.base + "/"):
                external.append(True)
                r.abort()
                return
            if req.url == server.base + '/api/admission' and req.method == 'POST':
                owner_posts.append(req.post_data_json)
            if req.url == server.base + "/api/worker/consent":
                requests.append(req.method)
                if req.method == "POST":
                    consent_posts.append(req.post_data_json)
                if forged["enabled"]:
                    r.fulfill(status=200, json={"shared_usage_observation": {"schema": 1,
                              "available": True, "chat": {"completed_jobs": "synthetic-private-value"}}})
                    return
            r.continue_()
        ctx.route("**/*", route)
        page = ctx.new_page()
        page.on("pageerror", lambda _: errors.append(True))
        def confirm_owner(dialog):
            prompts.append(dialog.message)
            dialog.accept() if dialog_choice["accept"] else dialog.dismiss()
        page.on("dialog", confirm_owner)
        page.goto(server.base + "/ui", wait_until="networkidle")
        if page.locator("html").get_attribute("lang") != "en":
            page.locator("#lang").click()
        page.locator("#manage").click()
        assert requests == []
        expect(page.locator("#sharedUsageResult")).to_be_hidden()
        page.locator("#sharedUsageRead").click()
        expect(page.locator("#sharedUsageState")).to_contain_text("Shared intake closed", timeout=15000)
        expect(page.locator("#sharedUsageChat")).to_have_text("Chat completed 0 · Input tokens 0 · Output tokens 0")
        expect(page.locator("#sharedUsageEmbed")).to_have_text("Embedding completed 0 · Input tokens 0")
        # Owner sees the exact local model pin and explicitly confirms. A
        # dismissed confirmation must not POST, and an intervening local
        # pause/resume makes the displayed snapshot stale.
        expect(page.locator("#sharedConsentEnable")).to_be_enabled(timeout=15000)
        stale_guard = server.checked("/api/worker/consent")["owner_activation_guard"]
        expect(page.locator("#sharedConsentTarget")).to_contain_text("sha256:" + base["CHAT_SHA"])
        # The full pin must be readable, not horizontally clipped by the
        # manager. Check real rendered text rectangles at desktop and mobile.
        def check_pin_wrap():
            target = page.locator("#sharedConsentTarget")
            expect(target).to_contain_text("sha256:" + base["CHAT_SHA"])
            assert target.evaluate("""el => {
                const box = el.getBoundingClientRect();
                const range = document.createRange(); range.selectNodeContents(el);
                const lines = Array.from(range.getClientRects());
                return el.clientWidth > 0 && el.scrollWidth <= el.clientWidth + 1 &&
                    lines.length > 0 && lines.every(r => r.left >= box.left - 1 &&
                    r.right <= box.right + 1 && r.right <= window.innerWidth + 1);
            }"""), "rendered model pin overflows its visible width"
        check_pin_wrap()
        expect(page.locator("#sharedConsentTarget")).to_contain_text("Request weight pin required")
        page.set_viewport_size({"width": 390, "height": 844})
        check_pin_wrap()
        page.set_viewport_size({"width": 1280, "height": 800})
        expect(page.locator("#sharedLeaseSeconds")).to_have_value("1800")
        expect(page.locator("#sharedLeaseSeconds")).to_be_enabled()
        assert stale_guard["instance_id"] not in page.locator("#ownerPanel").inner_text()
        dialog_choice["accept"] = False
        page.locator("#sharedConsentEnable").click()
        assert requests == ["GET"] and not consent_posts
        assert alias in prompts[-1] and base["CHAT_SHA"] in prompts[-1]
        assert "Maximum sharing minutes (includes verification and warm-up, no renewal): 30" in prompts[-1]
        assert "Every shared request requires the correct weight pin." in prompts[-1]
        dialog_choice["accept"] = True
        server.checked("/api/admission", {"accepting_new_work": False})
        server.checked("/api/admission", {"accepting_new_work": True})
        expect(page.locator("#sharedConsentEnable")).to_be_enabled(timeout=15000)
        page.locator("#sharedConsentEnable").click()
        expect(page.locator("#sharedConsentState")).to_contain_text("Intake changed", timeout=15000)
        expect(page.locator("#sharedUsageResult")).to_be_hidden()
        assert requests == ["GET", "POST"]
        assert consent_posts == [{"accepting_shared_work": True, "expected_owner_guard": stale_guard, "lease_seconds": 1800}]
        assert server.checked("/api/worker/consent")["accepting_shared_work"] is False
        # Only a fresh read and second explicit confirmation may activate.
        page.locator("#sharedUsageRead").click()
        expect(page.locator("#sharedConsentEnable")).to_be_enabled(timeout=15000)
        fresh_guard = server.checked("/api/worker/consent")["owner_activation_guard"]
        page.locator("#sharedConsentEnable").click()
        expect(page.locator("#sharedConsentState")).to_contain_text("confirmed ready", timeout=45000)
        assert requests == ["GET", "POST", "GET", "POST"]
        assert consent_posts[-1] == {"accepting_shared_work": True, "expected_owner_guard": fresh_guard, "lease_seconds": 1800}
        active = server.checked("/api/worker/consent")
        assert active["ready"] is True
        assert active["owner_shared_lease"]["state"] == "bounded" and active["owner_shared_lease"]["duration_seconds"] == 1800
        assert 0 < active["owner_shared_lease"]["remaining_ms"] <= 1800000
        expect(page.locator("#sharedLeaseStatus")).to_contain_text("Remaining at observation")
        # This isolated direct-capable Node has active shared intake. A new
        # official engine operation must refuse before source/driver preflight
        # or payload even though the explicit local install route is enabled.
        prior_peer=server.checked("/api/p2p")
        prior_job=server.checked("/api/engine/install")
        engine_request={"backend":"cpu","generation":1,"owner_confirmed":True,
                        "owner_intent_guard":prior_job["owner_intent_guard"]}
        def engine_post():
            req=urllib.request.Request(server.base+"/api/engine/install",
                data=json.dumps(engine_request).encode(),
                headers={"Content-Type":"application/json","Origin":server.base})
            try:
                with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req,timeout=10) as result:
                    return result.status,json.load(result)
            except urllib.error.HTTPError as result:
                with result:return result.code,json.load(result)
        engine_status,engine_denied=engine_post()
        assert engine_status==409 and engine_denied["phase"]=="failed"
        assert engine_denied["failure"]=={"job_id":engine_denied["job_id"],"stage":"preflight",
            "code":"shared-intake-active","next_step":"pause-shared-intake-before-deployment"}
        replay_status,replay=engine_post()
        assert replay_status==200 and replay["existing_job"] is True and replay["job_id"]==engine_denied["job_id"]
        assert server.checked("/api/diagnostics")["engine_install_failure"]==engine_denied["failure"]
        peer_after=server.checked("/api/p2p")
        assert all(peer_after[k]==prior_peer[k] for k in ("node_id","uploaded","downloaded","shares"))
        assert server.checked("/api/worker/consent")["accepting_shared_work"]
        # Execute one bounded authenticated synthetic chat over the separate
        # loopback listener; the read-only counters update only on click.
        status, response = helper["send"](worker, "/v1/chat/completions",
            {"model": alias, "messages": [{"role": "user", "content": "Hello"}], "max_tokens": 8, "stream": False},
            key=key, headers={"X-BurnCloud-Model-SHA256": "sha256:" + base["CHAT_SHA"]})
        assert status == 200
        usage = response["usage"]
        helper["assert_meter"](usage)
        assert usage["prompt_tokens"] > 0 and usage["completion_tokens"] > 0
        assert usage["total_tokens"] == usage["prompt_tokens"] + usage["completion_tokens"]
        # No polling or automatic freshness inference. The previous snapshot
        # remains labelled and only another explicit GET exposes new counts.
        expect(page.locator("#sharedUsageChat")).to_have_text("Chat completed 0 · Input tokens 0 · Output tokens 0")
        assert requests == ["GET", "POST", "GET", "POST"]
        page.locator("#sharedUsageRead").click()
        expected = f'Chat completed 1 · Input tokens {usage["prompt_tokens"]} · Output tokens {usage["completion_tokens"]}'
        expect(page.locator("#sharedUsageChat")).to_have_text(expected, timeout=15000)
        expect(page.locator("#sharedUsageState")).to_contain_text("Local shared intake ready")
        expect(page.locator("#sharedUsageNote")).to_contain_text("Not customer delivery, billing, or earnings")
        # The language selector is outside the native modal. Close it as
        # a person would, switch language, reopen and explicitly read again.
        page.locator("#manager .close").click()
        page.locator("#lang").click()
        page.locator("#manage").click()
        expect(page.locator("#sharedUsageResult")).to_be_hidden()
        assert requests.count("GET") == 3 and requests.count("POST") == 2
        page.locator("#sharedUsageRead").click()
        expect(page.locator("#sharedUsageChat")).to_contain_text("对话完成数 1", timeout=15000)
        expect(page.locator("#sharedUsageNote")).to_contain_text("不代表客户收到结果、计费或收益")
        page.locator("#manager .close").click()
        page.locator("#lang").click()
        page.locator("#manage").click()
        expect(page.locator("#sharedUsageResult")).to_be_hidden()
        assert requests.count("GET") == 4 and requests.count("POST") == 2
        page.locator("#sharedUsageRead").click()
        expect(page.locator("#sharedUsageChat")).to_have_text(expected, timeout=15000)
        # Actual browser local pause also revokes shared consent. A local
        # resume must not reauthorize sharing, and both clear old snapshots.
        expect(page.locator("#ownerPause")).to_be_enabled(timeout=15000)
        page.locator("#ownerPause").click()
        expect(page.locator("#ownerState")).to_contain_text("Paused;", timeout=15000)
        expect(page.locator("#sharedUsageResult")).to_be_hidden()
        page.locator("#sharedUsageRead").click()
        expect(page.locator("#sharedUsageState")).to_contain_text("Shared intake closed", timeout=15000)
        expect(page.locator("#sharedUsageChat")).to_have_text(expected)
        page.locator("#ownerResume").click()
        expect(page.locator("#ownerState")).to_contain_text("Accepting new work", timeout=15000)
        expect(page.locator("#sharedUsageResult")).to_be_hidden()
        page.locator("#sharedUsageRead").click()
        expect(page.locator("#sharedUsageState")).to_contain_text("Shared intake closed", timeout=15000)
        expect(page.locator("#sharedUsageChat")).to_have_text(expected)
        assert owner_posts == [{"accepting_new_work": False}, {"accepting_new_work": True}]
        # A fresh guarded enable can be explicitly followed by a shared-only
        # pause. Neither warm-up nor pausing credits another chat job, and
        # local intake remains available.
        again_guard = server.checked("/api/worker/consent")["owner_activation_guard"]
        page.locator("#sharedLeaseSeconds").select_option("900")
        page.locator("#sharedConsentEnable").click()
        expect(page.locator("#sharedConsentState")).to_contain_text("confirmed ready", timeout=45000)
        expect(page.locator("#sharedUsageChat")).to_have_text(expected)
        assert consent_posts[-1] == {"accepting_shared_work": True, "expected_owner_guard": again_guard, "lease_seconds": 900}
        selected = server.checked("/api/worker/consent")["owner_shared_lease"]
        assert selected["state"] == "bounded" and selected["duration_seconds"] == 900 and 0 < selected["remaining_ms"] <= 900000
        assert "Maximum sharing minutes (includes verification and warm-up, no renewal): 15" in prompts[-1]
        expect(page.locator("#sharedLeaseStatus")).to_contain_text("Bounded sharing")
        page.locator("#sharedLeaseStatus").scroll_into_view_if_needed()
        png = out / "shared-usage.png"
        page.screenshot(path=str(png), animations="disabled")
        page.locator("#sharedConsentPause").click()
        expect(page.locator("#sharedConsentState")).to_contain_text("confirmed closed", timeout=15000)
        expect(page.locator("#sharedUsageChat")).to_have_text(expected)
        assert consent_posts[-1] == {"accepting_shared_work": False}
        assert server.checked("/api/admission")["state"]["accepting_new_work"] is True
        cleared = server.checked("/api/worker/consent")
        assert cleared["accepting_shared_work"] is False and cleared["owner_shared_lease"]["state"] == "closed"
        expect(page.locator("#sharedLeaseStatus")).to_contain_text("No sharing lease is open")
        forged["enabled"] = True
        page.locator("#sharedUsageRead").click()
        expect(page.locator("#sharedUsageState")).to_contain_text("Observation unconfirmed", timeout=15000)
        expect(page.locator("#sharedUsageResult")).to_be_hidden()
        expect(page.locator("#sharedUsageChat")).to_have_text("")
        assert "synthetic-private-value" not in page.locator("#ownerPanel").inner_text()
        page.locator("#manager .close").click()
        page.locator("#manage").click()
        expect(page.locator("#sharedUsageResult")).to_be_hidden()
        assert requests == ["GET", "POST", "GET", "POST", "GET", "GET", "GET", "GET", "GET", "POST", "POST", "GET"] and not external and not errors
        assert len(consent_posts) == 4
        return {"method": "GET", "read_count": requests.count("GET"), "actual_chat_jobs": 1,
                "owner_consent_post_count": len(consent_posts), "dismissed_no_post": True,
                "active_shared_engine_install_http":engine_status,"engine_install_replay_http":replay_status,
                "engine_install_refused_before_preflight_payload":True, "engine_install_typed_diagnostic":True,
                "stale_guard_refused_without_reopen": True, "fresh_guard_activated": True,
                "shared_only_pause_kept_local_intake": True, "guard_not_rendered": True, "full_pin_wrap_desktop_and_mobile": True, "strict_model_pin_visible_and_confirmed": True,
                "default_bounded_lease_seconds": 1800, "explicit_selected_lease_seconds": 900,
                "bounded_lease_confirmed_by_local_status": True, "pause_cleared_lease": True,
                "screenshot_scope": "active bounded local CPU sharing before explicit pause",
                "input_tokens": usage["prompt_tokens"], "output_tokens": usage["completion_tokens"],
                "warmup_excluded": True, "pause_kept_counters": True, "local_resume_did_not_reauthorize": True, "invalid_cleared": True,
                "explicit_only": True, "screenshot_sha256": hashlib.sha256(png.read_bytes()).hexdigest(),
                "scope": "same-host real CPU Worker observation and owner consent; not GPU, WAN, delivery or earnings"}
    finally:
        ctx.close()
        server.stop()
        key_path.unlink()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("binary", "manifest", "browser", "chat", "embed", "evidence-dir"):
        parser.add_argument("--" + key, type=Path, required=True)
    args = parser.parse_args()
    for key in ("binary", "manifest", "browser", "chat", "embed"):
        setattr(args, key, getattr(args, key).resolve(strict=True))
    identity = base["candidate"](args)
    if args.evidence_dir.exists() or args.evidence_dir.is_symlink():
        raise ValueError("evidence directory must not already exist")
    args.evidence_dir.parent.mkdir(parents=True, exist_ok=True)
    engine_startup = base["engine_startup_diagnostic"](args.binary, args.embed)
    print(json.dumps({"engine_startup_diagnostic":engine_startup}), flush=True)
    with base["isolated"](args.binary, 2) as (server, runtime):
        assert runtime["gpu_offload_supported"] is False
        server.install("resilience-chat", args.chat, base["CHAT_SHA"])
        with sync_playwright() as pw:
            browser = pw.chromium.launch(executable_path=str(args.browser), headless=True,
                                         args=["--disable-dev-shm-usage"])
            try:
                ctx = browser.new_context(viewport={"width": 1280, "height": 800},
                                          locale="en-US", color_scheme="light")
                external, errors, posts = [], [], []
                inject_invalid = True
                support = {"requests": [], "bad": False, "good": None}
                absent_shared_reads = []

                def route(r):
                    if not r.request.url.startswith(server.base + "/"):
                        external.append(True)
                        r.abort()
                        return
                    if r.request.url == server.base + '/api/worker/consent':
                        absent_shared_reads.append(r.request.method)
                    if support_route(r, server.base, support):
                        return
                    if r.request.url == server.base + "/api/admission":
                        if r.request.method == "POST":
                            posts.append(r.request.post_data_json)
                        elif inject_invalid:
                            # Fail-closed UI test, not the actual control action.
                            r.fulfill(status=200, content_type="application/json",
                                      body='{"drained":true,"state":{"accepting_new_work":true}}')
                            return
                    r.continue_()

                ctx.route("**/*", route)
                page = ctx.new_page()
                page.on("pageerror", lambda _: errors.append(True))
                page.on("dialog", lambda d: d.accept())
                page.goto(server.base + "/ui", wait_until="networkidle")
                if page.locator("html").get_attribute("lang") != "en":
                    page.locator("#lang").click()
                page.locator("#manage").click()
                expect(page.locator("#ownerState")).to_contain_text("Intake unconfirmed", timeout=15000)
                expect(page.locator("#ownerPause")).to_be_disabled()
                expect(page.locator("#ownerResume")).to_be_disabled()
                assert not posts
                inject_invalid = False
                expect(page.locator("#ownerPause")).to_be_enabled(timeout=15000)
                expect(page.locator("#ownerState")).to_contain_text("Accepting new work")
                check_support_ui(ctx, page, server, support)
                assert not absent_shared_reads
                page.locator("#sharedUsageRead").click()
                expect(page.locator("#sharedUsageState")).to_contain_text("not available on this node", timeout=15000)
                expect(page.locator("#sharedUsageResult")).to_be_hidden()
                assert absent_shared_reads == ["GET"]
                expect(page.locator("#ownerPause")).to_be_enabled(timeout=15000)
                native = base["native_payload"]
                long = native(512)
                long["prompt"] = "List the integers from 1 to 500, separated by commas. Start with 1, 2, 3,"
                with ThreadPoolExecutor(max_workers=2) as pool:
                    active = pool.submit(server.request, "/api/generate", long)
                    owner_test["wait_state"](server, lambda s: s["state"]["active"] == 1)
                    queued = pool.submit(server.request, "/api/generate", native(32))
                    owner_test["wait_state"](server, lambda s: s["state"]["active"] == 1 and s["state"]["queued"] == 1)
                    page.locator("#ownerPause").click()
                    expect(page.locator("#ownerState")).to_contain_text("Paused;", timeout=15000)
                    expect(page.locator("#ownerPause")).to_be_disabled()
                    expect(page.locator("#ownerResume")).to_be_enabled()
                    assert server.checked("/api/admission")["state"]["accepting_new_work"] is False
                    status, _ = server.request("/api/generate", native(8))
                    assert status == 503
                    for task in (active, queued):
                        status, value = task.result(timeout=120)
                        assert status == 200
                        base["require_real_text"](value)
                expect(page.locator("#ownerState")).to_contain_text("admitted work finished", timeout=15000)
                expect(page.locator("#ownerCounts")).to_contain_text("Active 0")
                expect(page.locator("#ownerCounts")).to_contain_text("Queued 0/")
                with tempfile.TemporaryDirectory(dir=args.evidence_dir.parent, prefix=".owner-ui-") as tmp:
                    out = Path(tmp) / "evidence"
                    out.mkdir()
                    png = out / "owner-control.png"
                    page.screenshot(path=str(png), animations="disabled")
                    page.locator("#ownerResume").click()
                    expect(page.locator("#ownerState")).to_contain_text("Accepting new work", timeout=15000)
                    base["require_real_text"](server.checked("/api/generate", native(8)))
                    assert posts == [{"accepting_new_work": False}, {"accepting_new_work": True}]
                    assert not external and not errors
                    assert absent_shared_reads == ["GET"]
                    viewport = page.viewport_size
                    ctx.close()
                    shared_usage = check_shared_usage_ui(browser, server, out)
                    report = {
                        "result": "pass",
                        "candidate": {k: identity[k] for k in ("source_sha", "ci_run_id", "version", "archive_sha256", "binary_sha256")},
                        "browser_version": browser.version,
                        "screenshot_sha256": hashlib.sha256(png.read_bytes()).hexdigest(),
                        "viewport": viewport,
                        "shared_usage_observation": shared_usage,
                        "engine_startup_diagnostic": engine_startup,
                        "checks": [
                            "invalid simulated status disables owner actions",
                            "one real active and queued request drained after explicit browser pause",
                            "new valid inference refused and old tasks completed",
                            "browser resume and real inference",
                            "exact two POST actions; no external requests or JS errors",
                            "explicit local diagnostic GET and actual clipboard copy; no automatic request or raw sensitive fields",
                            "closing report discards text; unknown schema rejected without revealing unexpected value",
                            "actual exact official CPU loader refusal; warm unaffected model and new-start recovery; redacted typed browser validation",
                            "explicit actual shared CPU Worker token snapshot, guarded bounded owner activation and stale rejection, cancel does not POST, 30-minute default and 15-minute explicit choice, shared-only pause clears lease and preserves local intake, no automatic refresh or currency",
                            "unconfigured 404, invalid snapshot clears previous counts, closing dialog discards observation",
                        ],
                        "scope": "actual local Chromium and same-host CPU intake; not GPU memory release, WAN, or customer workloads",
                    }
                    (out / "owner-ui-evidence.json").write_text(json.dumps(report, indent=2) + "\n")
                    out.rename(args.evidence_dir)
                    print(json.dumps(report, indent=2))
            finally:
                browser.close()


if __name__ == "__main__":
    main()
