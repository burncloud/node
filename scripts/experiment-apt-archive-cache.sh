#!/usr/bin/env bash
set -euo pipefail
mode=${1:?};root=${2:?}
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_OS:-}" == Linux && "${RUNNER_ENVIRONMENT:-}" == github-hosted && "${GITHUB_REF:-}" == refs/heads/test/ci-apt-archive-cache-20261229 ]]
[[ "$mode" == seed || "$mode" == warm ]]
[[ "$root" == "$RUNNER_TEMP/apt-archive-exp" ]]
image='ubuntu:22.04@sha256:9040fa528ca1bf83869d9572c53fa2047335e980ac5606774b369d3363d97591'
script="$(pwd)/scripts/experiment-apt-archive-cache-container.sh"
clock_ns(){ python3 -c 'import time;print(time.monotonic_ns())'; }
if [[ "$mode" == seed ]]; then
    test ! -e "$root"
    mkdir -p "$root/archives"
    chmod 755 "$root/archives"
    docker pull --platform linux/amd64 "$image"
    start=$(clock_ns)
    docker run --rm --pull never --platform linux/amd64 --mount "type=bind,source=$root/archives,target=/archives" --mount "type=bind,source=$script,target=/probe.sh,readonly" "$image" /bin/bash /probe.sh seed
    end=$(clock_ns)
    # Independent host-side complete bounded manifest. Exclude no file except
    # manifest itself on readback. Public package archive cache <= 250 MB.
    python3 - "$root/archives" <<'PY'
import hashlib,json,pathlib,re,stat,sys
root=pathlib.Path(sys.argv[1]);entries=[]
for p in sorted(root.iterdir()):
    s=p.lstat()
    assert stat.S_ISREG(s.st_mode) and s.st_nlink==1 and re.fullmatch(r'[A-Za-z0-9.+_%~-]+\.deb',p.name)
    assert 0<s.st_size<=100_000_000
    entries.append({'name':p.name,'size':s.st_size,'sha256':hashlib.file_digest(p.open('rb'),'sha256').hexdigest()})
assert 30<len(entries)<300 and sum(x['size'] for x in entries)<=250_000_000
(root/'verified-manifest.json').write_text(json.dumps(entries,sort_keys=True,separators=(',',':'))+'\n')
print('Exact public distro archives',len(entries),'bytes',sum(x['size'] for x in entries))
PY
    cache_bytes=$(python3 -c 'import json,sys; print(sum(x["size"] for x in json.load(open(sys.argv[1]))))' "$root/archives/verified-manifest.json")
    manifest_sha=$(sha256sum "$root/archives/verified-manifest.json" | cut -d' ' -f1)
    echo "manifest_sha=$manifest_sha" >> "$GITHUB_OUTPUT"
    echo "cold_ms=$(((end-start)/1000000))" >> "$GITHUB_OUTPUT"
    echo "cache_bytes=$cache_bytes" >> "$GITHUB_OUTPUT"
else
    test "$EXACT_CACHE_HIT" = true
    [[ "$EXPECTED_MANIFEST_SHA" =~ ^[a-f0-9]{64}$ && "$COLD_MS" =~ ^[1-9][0-9]*$ && "$CACHE_BYTES" =~ ^[1-9][0-9]*$ ]]
    # Trust the exact seed digest via workflow outputs, never cache self-report.
    python3 - "$root/archives" "$EXPECTED_MANIFEST_SHA" "$CACHE_BYTES" <<'PY'
import hashlib,json,pathlib,stat,sys,re
root=pathlib.Path(sys.argv[1]);p=root/'verified-manifest.json'
assert p.is_file() and not p.is_symlink() and p.stat().st_size<100_000
raw=p.read_bytes();assert hashlib.sha256(raw).hexdigest()==sys.argv[2]
entries=json.loads(raw); assert 30<len(entries)<300
names=set()
for e in entries:
    name=e['name'];assert re.fullmatch(r'[A-Za-z0-9.+_%~-]+\.deb',name) and name not in names
    names.add(name);f=root/name;s=f.lstat()
    assert stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_size==e['size'] and 0<s.st_size<=100_000_000
    assert hashlib.file_digest(f.open('rb'),'sha256').hexdigest()==e['sha256']
assert {x.name for x in root.iterdir()}==names|{'verified-manifest.json'}
assert sum(e['size'] for e in entries)==int(sys.argv[3])<=250_000_000
print('All restored public distro archives match exact seed manifest before parsing')
PY
    start=$(cat "$root/start")
    restore_end=$(clock_ns)
    signed_script="$(pwd)/scripts/ci-apt-install-signed.sh"
    bash scripts/test-ci-apt-install-signed.sh
    signed_start=$(clock_ns)
    docker run --rm --pull never --platform linux/amd64 \
      --mount "type=bind,source=$root/archives,target=/archives,readonly" \
      --mount "type=bind,source=$signed_script,target=/verify.sh,readonly" \
      "$image" /bin/bash -ec 'apt-get -o APT::Update::Error-Mode=any update && /bin/bash /verify.sh verify /archives' | tee "$root/signed.log"
    signed_end=$(clock_ns)
    grep -Fx "Fresh signed metadata exactly matched 95 archives (184624642 bytes)" "$root/signed.log"
    python3 - "$root" "$start" "$restore_end" "$signed_start" "$signed_end" <<'PY'
import json,os,pathlib,sys
root=pathlib.Path(sys.argv[1]);start,restore,sstart,send=map(int,sys.argv[2:])
r={'result':'fresh-signed-index-matched-all-archives-before-parsing','scope':'exact previously verified public Ubuntu archives; native signed index lookup, no package parser, apt install, product build or ABI claim','workflow_sha':os.environ['GITHUB_SHA'],'run_id':os.environ['GITHUB_RUN_ID'],'cache_bytes':int(os.environ['CACHE_BYTES']),'manifest_sha256':os.environ['EXPECTED_MANIFEST_SHA'],'warm_restore_and_hash_ms':(restore-start)/1e6,'fresh_index_and_exact_verification_ms':(send-sstart)/1e6,'matched_archives':95}
(root/'evidence/report.json').write_text(json.dumps(r,indent=2)+'\n')
print(json.dumps(r,indent=2))
PY
fi
