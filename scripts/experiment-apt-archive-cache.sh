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
    # Build only the actual portable builder image from the exact checked
    # recipe, replacing the duplicate apt layer with a bind-mounted cache.
    # The original runtime stage is kept intact; mounted .debs are not copied
    # into image layers, and the isolated install helper revalidates signed metadata.
    context="$root/context";mkdir -m 700 "$context"
    cp -a "$root/archives" "$context/archives"
    cp -- "$script" "$context/probe.sh"
    python3 - deploy/portable-build/Dockerfile "$context/Dockerfile" <<'PY'
import pathlib,sys,os
src,dst=map(pathlib.Path,sys.argv[1:]);s=src.read_text()
start=s.index('FROM runtime AS builder')
end=s.index('COPY --from=rust-toolchain',start)
old=s[start:end]
assert old.count('RUN apt-get update')==1 and 'build-essential cmake clang libclang-dev pkg-config git' in old
base='ubuntu:22.04@sha256:9040fa528ca1bf83869d9572c53fa2047335e980ac5606774b369d3363d97591'
run=os.environ['GITHUB_RUN_ID'];assert run.isdecimal()
cache='burncloud-apt-export-exp-'+run
mount='--mount=type=cache,id='+cache+',target=/export-archives,sharing=locked'
b='FROM '+base+' AS builder\nRUN --mount=type=bind,source=archives,target=/archives,readonly --mount=type=bind,source=probe.sh,target=/probe.sh,readonly '+mount+' mkdir -p /evidence && /bin/bash /probe.sh warm && cp /archives/*.deb /archives/verified-manifest.json /export-archives/ && rm -rf /evidence /var/lib/apt/lists/* /var/cache/apt/archives/*.deb\n'
export='\nFROM '+base+' AS collect-apt-cache\nRUN '+mount+' mkdir /out && cp /export-archives/*.deb /export-archives/verified-manifest.json /out/\nFROM scratch AS apt-cache-export\nCOPY --from=collect-apt-cache /out/ /\n'
dst.write_text(s[:start]+b+s[end:]+export)
PY
    docker build --no-cache --progress=plain --platform linux/amd64 --target builder --tag burncloud-builder-cache-ab:local "$context"
    end=$(clock_ns)
    # Export only the verified archive transport from the shared BuildKit
    # cache mount after the actual builder image completed, no package download.
    export_start=$(clock_ns)
    docker build --no-cache --progress=plain --platform linux/amd64 --target apt-cache-export --output "type=local,dest=$root/exported" "$context"
    export_end=$(clock_ns)
    container=(docker run --rm --pull never --network none --platform linux/amd64 burncloud-builder-cache-ab:local)
    "${container[@]}" dpkg-query -W '-f=${Package}\t${Version}\t${Architecture}\n' | LC_ALL=C sort > "$root/evidence/packages.txt"
    "${container[@]}" sh -ec '
      export LC_ALL=C
      rustc -vV
      cargo --version
      rustfmt --version
      cargo clippy --version
      gcc --version
      g++ --version
      clang --version
      cmake --version
      ldd --version
      pkg-config --version
      sha256sum "$(command -v rustc)" "$(command -v cargo)" "$(command -v rustfmt)" "$(command -v clippy-driver)" "$(command -v gcc)" "$(command -v g++)" "$(command -v clang)" "$(command -v cmake)"
    ' > "$root/evidence/tools.txt"
    python3 - "$root" "$start" "$restore_end" "$end" "$export_start" "$export_end" <<'PY'
import hashlib,json,os,pathlib,sys,stat
root=pathlib.Path(sys.argv[1]);start,restore,end,exstart,exend=map(int,sys.argv[2:])
d=(root/'evidence/packages.txt').read_bytes()
sha=hashlib.sha256(d).hexdigest()
original=root/'archives';exported=root/'exported'
names={x.name for x in original.iterdir()}
assert {x.name for x in exported.iterdir()}==names
for name in names:
    a=original/name;b=exported/name
    st=b.lstat()
    assert stat.S_ISREG(st.st_mode) and st.st_size==a.stat().st_size
    assert hashlib.file_digest(a.open('rb'),'sha256').hexdigest()==hashlib.file_digest(b.open('rb'),'sha256').hexdigest()
r={'result':'verified-warm-builder-image-and-cache-export','export_ms':(exend-exstart)/1e6,'exported_files':len(names),'exported_manifest_sha256':hashlib.sha256((exported/'verified-manifest.json').read_bytes()).hexdigest(),'scope':'hosted warm exact cache restore, fresh signed index, actual portable builder image only; no product build or ABI assertion','workflow_sha':os.environ['GITHUB_SHA'],'run_id':os.environ['GITHUB_RUN_ID'],'cache_bytes':int(os.environ['CACHE_BYTES']),'manifest_sha256':os.environ['EXPECTED_MANIFEST_SHA'],'cold_download_only_ms':int(os.environ['COLD_MS']),'warm_restore_and_hash_ms':(restore-start)/1e6,'warm_total_with_builder_image_ms':(end-start)/1e6,'package_count':len(d.splitlines()),'packages_sha256':sha,'matches_prior_baseline_package_set':sha=='56de35d7667544f06be96b79c7e0bcc7ec94daa9c168cee8085894e4ef8cf167','tools_sha256':hashlib.sha256((root/'evidence/tools.txt').read_bytes()).hexdigest()}
(root/'evidence/report.json').write_text(json.dumps(r,indent=2)+'\n')
print(json.dumps(r,indent=2))
assert r['matches_prior_baseline_package_set'] and r['tools_sha256']=='43153b51e4e74f9f096aa4718cab3026690633b01477cd6cfebc3358b1126c4e'
PY
fi
