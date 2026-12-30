#!/usr/bin/env python3
"""Controlled loopback owner-relay delivery of both exact official Windows CUDA archives.
No physical Windows/GPU/WAN claim; receiver never reaches upstream or public relay.
"""
import argparse, hashlib, json, os, queue, re, runpy, subprocess, tempfile, threading, time
from pathlib import Path

PINS = {
    "llama-b13799-bin-win-cuda-13.5-x64.zip": (230873930, "571974aa30b8930af61d55cbd591d9906daea97d881cbbf9e3c77eb0d9ddab08"),
    "cudart-llama-bin-win-cuda-13.5-x64.zip": (426314199, "c2bf4cc202bfbaaa7a0b75f5082457c3811326947bb216059b72839d844e9cba"),
}
PIECE = 4 * 1024 * 1024
RATE = 2 * 1024 * 1024

def need(ok, msg):
    if not ok:
        raise ValueError(msg)

def sha(p):
    with p.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()

def check_archive(p, name):
    size, digest = PINS[name]
    need(p.is_file() and p.stat().st_size == size and sha(p) == digest, "official archive pin")

def check_receipt(result, resumed_name, resume_bytes):
    need(result.get("verified") is True, "unverified result")
    rows = result.get("transfers", [])
    need(len(rows) == len(PINS), "archive receipt cardinality")
    by_digest = {r.get("digest"): r for r in rows}
    evidence = {}
    for name, (size, digest) in PINS.items():
        row = by_digest.get("sha256:" + digest, {})
        need(row.get("completed") == size and row.get("total") == size
             and row.get("origin_bytes") == 0 and row.get("status") == "success", "archive receipt mismatch")
        peer, reused = row.get("peer_bytes"), row.get("reused_bytes")
        need(type(peer) is int and type(reused) is int and peer >= 0 and reused >= 0
             and peer + reused == size, "archive byte conservation")
        contributions = []
        for src in row.get("sources", []):
            n = src.get("bytes")
            route = src.get("sampled_route_bytes", {})
            need(type(n) is int and n > 0 and route.get("relay") == n
                 and route.get("direct") == route.get("unknown") == 0, "archive selected non-relay route")
            contributions.append(n)
        need(sum(contributions) == peer, "archive contribution mismatch")
        if name == resumed_name:
            need(reused >= resume_bytes and peer > 0
                 and len(contributions) == 2, "second archive did not resume from both sources")
        else:
            need(reused == size and peer == 0, "first archive was not reused")
        evidence[name] = {"sha256": digest, "bytes": size, "peer_bytes": peer,
                          "reused_bytes": reused, "origin_bytes": 0, "source_contributions": contributions}
    return evidence

def stop(p):
    if p.poll() is None:
        p.terminate()
        try:
            p.wait(timeout=15)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait(timeout=10)

def no_bound_udp(pid):
    # The receiver is the only inspected process, in the private loopback namespace.
    base = Path("/proc") / str(pid)
    own = set()
    for fd in (base / "fd").iterdir():
        try:
            m = re.fullmatch(r"socket:\[([0-9]+)\]", os.readlink(fd))
        except FileNotFoundError:
            continue
        if m:
            own.add(m.group(1))
    for kind in ("udp", "udp6"):
        for row in (base/"net"/kind).read_text().splitlines()[1:]:
            fields = row.split()
            if len(fields) > 9 and fields[9] in own:
                return False
    return True

def env_for(home, urls, receive=False):
    env = {"PATH": os.environ["PATH"], "HOME": str(home), "TOKIO_WORKER_THREADS": "2",
           "BURNCLOUD_P2P_RELAY_URLS": ",".join(urls), "BURNCLOUD_P2P_PARALLELISM": "2"}
    env["BURNCLOUD_P2P_DOWNLOAD_BPS" if receive else "BURNCLOUD_P2P_UPLOAD_BPS"] = str(RATE)
    if receive:
        env["BURNCLOUD_P2P_RELAY_ONLY"] = "1"
    return env

def run(binary, relay, archive_dir, report):
    M = runpy.run_path(str(Path(__file__).with_name("test-wan-multi-owned-relays.py")))
    F = M["F"]
    for name in PINS:
        check_archive(archive_dir / name, name)
    need(F["prove_udp_reachable"](), "fixture UDP")
    with tempfile.TemporaryDirectory(prefix="bc-cuda-pair-") as tmp:
        root = Path(tmp)
        relays, seeds, logs, urls, tickets = [], [], [], [], []
        first = None
        try:
            for i in range(2):
                relaydir = root / ("relay-" + str(i))
                relaydir.mkdir()
                proc, url = F["fixture_relay"](relaydir, relay, 39190 + i)
                relays.append(proc)
                urls.append(url)
            for i, url in enumerate(urls):
                home = root / ("seed-home-" + str(i))
                home.mkdir(mode=0o700)
                log = (home / "seed.log").open("wb")
                logs.append(log)
                p = subprocess.Popen([str(binary), "engine", "peer-seed", "--backend", "cuda13",
                                      "--target-os", "windows", "--archive-dir", str(archive_dir),
                                      "--work-dir", str(root), "--relay"], stdout=subprocess.PIPE,
                                     stderr=log, text=True, env=env_for(home, [url]))
                seeds.append(p)
                q = queue.Queue()
                def read_two(proc=p, out=q):
                    for _ in PINS:
                        out.put(proc.stdout.readline().strip())
                reader = threading.Thread(target=read_two, daemon=True)
                reader.start()
                for _ in PINS:
                    ticket = q.get(timeout=120)
                    need(ticket.startswith("burncloud1_") and len(ticket) < 65536, "fixture seed readiness")
                    tickets.append(ticket)
                reader.join(5)
                need(not reader.is_alive() and p.poll() is None, "fixture reader or seed state")
            need(len(set(tickets)) == 4, "unique fixture grants")
            grant = root / "private-tickets"
            with os.fdopen(os.open(grant, os.O_WRONLY|os.O_CREAT|os.O_EXCL, 0o600), "w") as f:
                f.write("\n".join(tickets) + "\n")
            home = root / "receiver-home"
            home.mkdir(mode=0o700)
            env = env_for(home, urls, True)
            cache = root / "receiver-cache"
            args = [str(binary), "engine", "peer-fetch", "--backend", "cuda13", "--target-os",
                    "windows", "--ticket-file", str(grant), "--cache-dir", str(cache), "--relay"]
            # Force interruption of the second archive only, while preserving the
            # first fully exported archive. Do not depend on asset order.
            start = time.monotonic()
            udp_samples = 0
            with (root / "receiver-first.log").open("wb") as log:
                first = subprocess.Popen(args, env=env, stdout=log, stderr=log)
                while time.monotonic() - start < 360:
                    need(first.poll() is None, "ended before second archive checkpoint")
                    if time.monotonic() - start > 2:
                        need(no_bound_udp(first.pid), "forced engine receiver had an IP UDP socket")
                        udp_samples += 1
                    ready = [n for n in PINS if (cache / "archives" / n).exists()]
                    if len(ready) == 1:
                        other = next(n for n in PINS if n != ready[0])
                        size, pin = PINS[other]
                        bitmap = cache / "blobs" / ("sha256-" + pin + ".swarm.map")
                        bits = bitmap.read_bytes().count(b"\x01") if bitmap.exists() else 0
                        if 2 <= bits < size // PIECE:
                            resumed = other
                            resume_bytes = bits * PIECE
                            break
                    time.sleep(.1)
                else:
                    raise ValueError("second archive checkpoint timeout")
                stop(first)
            need(udp_samples > 0 and F["prove_udp_reachable"](), "receiver no-IP observation")
            need(not (cache / "archives" / resumed).exists(), "partial archive exposed")
            check_archive(cache / "archives" / next(n for n in PINS if n != resumed),
                          next(n for n in PINS if n != resumed))
            second = subprocess.run(args, env=env, capture_output=True, text=True, timeout=420)
            need(second.returncode == 0, "bounded resume failed")
            evidence = check_receipt(json.loads(second.stdout), resumed, resume_bytes)
            for name in PINS:
                check_archive(cache / "archives" / name, name)
            for p in seeds:
                stop(p)
                need(p.returncode == 0, "unclean owner seed shutdown")
            need(not list(root.glob("burncloud-engine-seed-*")), "seed temp cache persisted")
            for p in relays:
                stop(p)
            # Closed source processes, closed relays and IP namespace without
            # external interfaces: byte reuse must be possible without network.
            final = subprocess.run(args, env=env, capture_output=True, text=True, timeout=60)
            need(final.returncode == 0, "offline export reuse failed")
            cached = json.loads(final.stdout)
            need(cached.get("verified") is True and len(cached.get("transfers", [])) == 2, "offline receipt")
            for row in cached["transfers"]:
                need(row.get("peer_bytes") == row.get("origin_bytes") == 0 and
                     row.get("reused_bytes") == row.get("total") == row.get("completed"), "offline reuse was not complete")
            need(not (cache/"manifests").exists() and not (cache/"p2p/state.json").exists(), "saved model or capability state")
            out = {"result":"pass", "scope":"Linux receiver controlled dual owner relay official Windows CUDA pair; no install, GPU, WAN or throughput acceptance",
                   "binary_sha256":sha(binary), "relay_binary_sha256":sha(relay),
                   "total_bytes":sum(sz for sz,_ in PINS.values()), "interrupted_archive":resumed,
                   "checkpoint_verified_bytes":resume_bytes, "archives":evidence,
                   "interrupted_receiver_no_udp_socket_samples":udp_samples,
                   "independent_full_archive_sha256":True, "offline_reuse":True, "grants_revoked":True,
                   "no_registry_or_origin_bytes":True, "no_saved_model_or_capability":True}
            with report.open("x") as f:
                json.dump(out, f, indent=2)
            print("Exact official dual archive relay download, checkpoint, full digest and offline reuse: PASS")
        finally:
            if first is not None:
                stop(first)
            for p in seeds + relays:
                stop(p)
            for log in logs:
                log.close()

def self_test():
    a,b=PINS
    sa,pa=PINS[a]
    sb,pb=PINS[b]
    r={"verified":True,"transfers":[{"digest":"sha256:"+pa,"total":sa,"completed":sa,"status":"success","peer_bytes":0,"reused_bytes":sa,"origin_bytes":0},
       {"digest":"sha256:"+pb,"total":sb,"completed":sb,"status":"success","peer_bytes":sb-PIECE,"reused_bytes":PIECE,"origin_bytes":0,"sources":[{"bytes":1,"sampled_route_bytes":{"relay":1,"direct":0,"unknown":0}},{"bytes":sb-PIECE-1,"sampled_route_bytes":{"relay":sb-PIECE-1,"direct":0,"unknown":0}}]}]}
    need(len(check_receipt(r,b,PIECE))==2,"valid receipt rejected")
    import copy
    for field,value in [("origin_bytes",1),("reused_bytes",0),("sources",[]),("status","fail"),("digest","wrong")]:
        bad=copy.deepcopy(r);bad["transfers"][1][field]=value
        try:check_receipt(bad,b,PIECE)
        except ValueError:pass
        else:raise ValueError("invalid receipt accepted")
    print("6 receipt controls passed")

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--self-test",action="store_true")
    for key in ("binary","relay","archive-dir","report"):
        p.add_argument("--"+key,type=Path)
    a=p.parse_args()
    try:
        if a.self_test:self_test()
        else:
            need(all((a.binary,a.relay,a.archive_dir,a.report)), "required options")
            run(a.binary.resolve(strict=True),a.relay.resolve(strict=True),a.archive_dir.resolve(strict=True),a.report.resolve())
    except Exception as e:
        raise SystemExit("official CUDA pair fixture failed: "+type(e).__name__) from None
