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

from playwright.sync_api import expect, sync_playwright

base = runpy.run_path(str(Path(__file__).with_name("test-runtime-resilience.py")))
owner_test = runpy.run_path(str(Path(__file__).with_name("test-owner-admission.py")))


def support_route(route, base_url, state):
    if route.request.url != base_url + "/api/diagnostics":
        return False
    state["requests"].append(route.request.method)
    if state.get("bad"):
        forged = {**state["good"], "unexpected_private_value": "synthetic-secret"}
        route.fulfill(status=200, content_type="application/json", body=json.dumps(forged))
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
    assert report["schema"] == 1 and report["product"] == "BurnCloud Node"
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
    server.env.update(BURNCLOUD_WORKER_PORT="0", BURNCLOUD_WORKER_MODEL=alias,
                      BURNCLOUD_WORKER_SHA256="sha256:" + base["CHAT_SHA"],
                      BURNCLOUD_WORKER_KEY_FILE=str(key_path),
                      BURNCLOUD_WORKER_MAX_TOKENS="32")
    server.start()
    helper = runpy.run_path(str(Path(__file__).with_name("test-router-worker.py")))
    worker = helper["locate_worker"](server)
    ctx = browser.new_context(viewport={"width": 1280, "height": 800}, locale="en-US", color_scheme="light")
    requests, external, errors, owner_posts = [], [], [], []
    forged = {"enabled": False}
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
                if forged["enabled"]:
                    r.fulfill(status=200, json={"shared_usage_observation": {"schema": 1,
                              "available": True, "chat": {"completed_jobs": "synthetic-private-value"}}})
                    return
            r.continue_()
        ctx.route("**/*", route)
        page = ctx.new_page()
        page.on("pageerror", lambda _: errors.append(True))
        page.on("dialog", lambda dialog: dialog.accept())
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
        # Activate explicitly outside the browser, then execute one bounded
        # authenticated synthetic chat over the separate loopback listener.
        active = server.checked("/api/worker/consent", {"accepting_shared_work": True})
        assert active["ready"] is True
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
        assert requests == ["GET"]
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
        assert requests == ["GET"] * 2
        page.locator("#sharedUsageRead").click()
        expect(page.locator("#sharedUsageChat")).to_contain_text("对话完成数 1", timeout=15000)
        expect(page.locator("#sharedUsageNote")).to_contain_text("不代表客户收到结果、计费或收益")
        page.locator("#manager .close").click()
        page.locator("#lang").click()
        page.locator("#manage").click()
        expect(page.locator("#sharedUsageResult")).to_be_hidden()
        assert requests == ["GET"] * 3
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
        page.locator("#ownerPanel").scroll_into_view_if_needed()
        png = out / "shared-usage.png"
        page.screenshot(path=str(png), animations="disabled")
        forged["enabled"] = True
        page.locator("#sharedUsageRead").click()
        expect(page.locator("#sharedUsageState")).to_contain_text("Observation unconfirmed", timeout=15000)
        expect(page.locator("#sharedUsageResult")).to_be_hidden()
        expect(page.locator("#sharedUsageChat")).to_have_text("")
        assert "synthetic-private-value" not in page.locator("#ownerPanel").inner_text()
        page.locator("#manager .close").click()
        page.locator("#manage").click()
        expect(page.locator("#sharedUsageResult")).to_be_hidden()
        assert requests == ["GET"] * 7 and not external and not errors
        return {"method": "GET", "read_count": len(requests), "actual_chat_jobs": 1,
                "input_tokens": usage["prompt_tokens"], "output_tokens": usage["completion_tokens"],
                "warmup_excluded": True, "pause_kept_counters": True, "local_resume_did_not_reauthorize": True, "invalid_cleared": True,
                "explicit_only": True, "screenshot_sha256": hashlib.sha256(png.read_bytes()).hexdigest(),
                "scope": "same-host real CPU Worker observation; not GPU, WAN, delivery or earnings"}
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
                        "checks": [
                            "invalid simulated status disables owner actions",
                            "one real active and queued request drained after explicit browser pause",
                            "new valid inference refused and old tasks completed",
                            "browser resume and real inference",
                            "exact two POST actions; no external requests or JS errors",
                            "explicit local diagnostic GET and actual clipboard copy; no automatic request or raw sensitive fields",
                            "closing report discards text; unknown schema rejected without revealing unexpected value",
                            "explicit actual shared CPU Worker read-only token snapshot, auth workload and owner pause, no automatic refresh or currency",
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
