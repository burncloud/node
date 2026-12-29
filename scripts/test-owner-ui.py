#!/usr/bin/env python3
"""Actual local owner pause/drain/resume through browser against a pinned CPU candidate."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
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

                def route(r):
                    if not r.request.url.startswith(server.base + "/"):
                        external.append(True)
                        r.abort()
                        return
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
                    report = {
                        "result": "pass",
                        "candidate": {k: identity[k] for k in ("source_sha", "ci_run_id", "version", "archive_sha256", "binary_sha256")},
                        "browser_version": browser.version,
                        "screenshot_sha256": hashlib.sha256(png.read_bytes()).hexdigest(),
                        "viewport": page.viewport_size,
                        "checks": [
                            "invalid simulated status disables owner actions",
                            "one real active and queued request drained after explicit browser pause",
                            "new valid inference refused and old tasks completed",
                            "browser resume and real inference",
                            "exact two POST actions; no external requests or JS errors",
                            "explicit local diagnostic GET and actual clipboard copy; no automatic request or raw sensitive fields",
                            "closing report discards text; unknown schema rejected without revealing unexpected value",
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
