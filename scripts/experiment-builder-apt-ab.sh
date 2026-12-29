#!/usr/bin/env bash
# Disposable hosted runner only. No application code is built or published.
set -euo pipefail
mode=${1:?};root=${2:?}
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_OS:-}" == Linux && "${RUNNER_ENVIRONMENT:-}" == github-hosted && "${GITHUB_REF:-}" == refs/heads/test/ci-builder-apt-ab-20261229 ]]
[[ "$mode" == baseline || "$mode" == combined ]]
[[ "$root" == "$RUNNER_TEMP/builder-apt-ab" && ! -e "$root" ]]
mkdir -m 700 "$root";mkdir -m 700 "$root/evidence"
dockerfile=deploy/portable-build/Dockerfile
stage="$root/Dockerfile"
if [[ "$mode" == baseline ]]; then
    cp "$dockerfile" "$stage"
else
    python3 - "$dockerfile" "$stage" <<'PY'
import pathlib,sys
src,dst=map(pathlib.Path,sys.argv[1:])
s=src.read_text()
base='FROM ubuntu:22.04@sha256:9040fa528ca1bf83869d9572c53fa2047335e980ac5606774b369d3363d97591'
a='FROM runtime AS builder'
b='--no-install-recommends build-essential cmake clang libclang-dev pkg-config git'
assert s.count(a)==1 and s.count(b)==1 and s.count(base+' AS runtime')==1
s=s.replace(a,base+' AS builder').replace(b,'--no-install-recommends libstdc++6 libgcc-s1 ca-certificates build-essential cmake clang libclang-dev pkg-config git')
dst.write_text(s)
PY
fi
start=$(python3 -c 'import time;print(time.monotonic_ns())')
docker build --no-cache --progress=plain --platform linux/amd64 --target builder --tag burncloud-builder-apt-ab:local -f "$stage" deploy/portable-build 2>&1 | tee "$root/build.log"
end=$(python3 -c 'import time;print(time.monotonic_ns())')
container=(docker run --rm --pull never --network none --platform linux/amd64 burncloud-builder-apt-ab:local)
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
python3 - "$mode" "$root" "$start" "$end" <<'PY'
import json,os,pathlib,sys,re,hashlib
mode,root,start,end=sys.argv[1:];root=pathlib.Path(root)
lines=(root/'build.log').read_text().splitlines()
ids={}
for line in lines:
    m=re.match(r'^(#\d+) \[(runtime 2/2|builder 1/3)\] RUN apt-get update',line)
    if m:ids[m[1]]=m[2]
times={}
for line in lines:
    m=re.match(r'^(#\d+) DONE (\d+(?:\.\d+)?)s$',line)
    if m and m[1] in ids:times[ids[m[1]]]=float(m[2])
assert len(times)==(2 if mode=='baseline' else 1) and 'builder 1/3' in times
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
e=root/'evidence';count=len((e/'packages.txt').read_text().splitlines())
assert count>100 and 'rustc 1.92.0' in (e/'tools.txt').read_text()
r={'result':'built-toolchain-only','mode':mode,'source_sha':os.environ['GITHUB_SHA'],'run_id':os.environ['GITHUB_RUN_ID'],'dockerfile_sha256':sha(root/'Dockerfile'),'build_ms':(int(end)-int(start))/1e6,'apt_stage_seconds':times,'apt_total_seconds':sum(times.values()),'package_count':count,'packages_sha256':sha(e/'packages.txt'),'tools_sha256':sha(e/'tools.txt')}
(e/'report.json').write_text(json.dumps(r,indent=2)+'\n')
print(json.dumps(r,indent=2))
PY
