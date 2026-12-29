#!/usr/bin/env bash
# CI-only local builder wrapper. Exact recipe stays unchanged in source and
# on cold fallback. No Docker image is published and no token enters a build.
set -euo pipefail
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)

make_context() {
    local mode=${1:?} context=${2:?} run=${3:?} attempt=${4:?}
    [[ "$mode" == warm || "$mode" == seed ]] || return 1
    [[ "$run" =~ ^[1-9][0-9]*$ && "$attempt" =~ ^[1-9][0-9]*$ ]] || return 1
    [[ ! -e "$context" && ! -L "$context" ]] || return 1
    mkdir -m 700 -- "$context" || return
    cp -- "$root/scripts/ci-apt-install-signed.sh" "$context/verify.sh" || return
    python3 - "$root/deploy/portable-build/Dockerfile" "$context/Dockerfile" "$mode" "$run" "$attempt" <<'PY'
import pathlib,re,sys
source,out=map(pathlib.Path,sys.argv[1:3]); mode,run,attempt=sys.argv[3:]
assert mode in {'warm','seed'} and run.isdecimal() and attempt.isdecimal()
text=source.read_text()
runtime='libstdc++6 libgcc-s1 ca-certificates'
builder='build-essential cmake clang libclang-dev pkg-config git'
# Only substitute the two exact package-install instructions. A changed
# source recipe is a normal cold fallback, never a speculative rewrite.
def original(packages):
    return f'RUN apt-get update && \\\n    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends {packages} && \\\n    rm -rf /var/lib/apt/lists/*'
verify='--mount=type=bind,source=verify.sh,target=/verify.sh,readonly'
cache='--mount=type=cache,id=burncloud-ci-apt-'+run+'-'+attempt+',target=/apt-archives,sharing=locked'
stage='ubuntu:22.04@sha256:9040fa528ca1bf83869d9572c53fa2047335e980ac5606774b369d3363d97591'
def replacement(packages):
    prefix='apt-get -o APT::Update::Error-Mode=any update'
    setup='mkdir -p /apt-archives/partial && chown _apt:root /apt-archives/partial'
    apt='DEBIAN_FRONTEND=noninteractive apt-get -o Dir::Cache::archives=/apt-archives'
    if mode=='warm':
        return ('RUN '+verify+' --mount=type=bind,source=archives,target=/verified-archives,readonly '
                +'--mount=type=tmpfs,target=/apt-archives '+prefix
                +' && /bin/bash /verify.sh verify /verified-archives && '+setup
                +' && cp -- /verified-archives/*.deb /apt-archives/ && '+apt
                +' --no-download install -y --no-install-recommends '+packages
                +' && rm -rf /var/lib/apt/lists/*')
    return ('RUN '+verify+' '+cache+' '+prefix+' && '+setup+' && '+apt
            +' --download-only install -y --no-install-recommends '+packages
            +' && ( set -- /apt-archives/*.deb; if [ -e "$1" ] || [ -L "$1" ]; then /bin/bash /verify.sh verify /apt-archives; fi )'
            +' && '+apt+' --no-download install -y --no-install-recommends '+packages
            +' && rm -rf /var/lib/apt/lists/*')
assert text.count('FROM '+stage+' AS runtime')==1
assert text.count('FROM runtime AS builder')==1
for packages in (runtime,builder):
    old=original(packages)
    assert text.count(old)==1, 'recipe changed: cold fallback'
    text=text.replace(old,replacement(packages))
if mode=='seed':
    # Collector is another target on the same builder, never a second
    # --no-cache invocation. It only exports verified public .deb bytes.
    text+='\nFROM '+stage+' AS collect-apt-cache\nRUN '+cache+' mkdir /out && cp -- /apt-archives/*.deb /out/\nFROM scratch AS apt-cache-export\nCOPY --from=collect-apt-cache /out/ /\n'
out.write_text(text)
PY
}

if [[ ${1:-} == make-context && $# == 5 ]]; then
    # Local offline fixture tests use only this generator.
    make_context "$2" "$3" "$4" "$5"
    exit
fi
[[ ${1:-} == build && $# == 1 ]] || { echo 'Invalid CI builder mode' >&2; exit 2; }
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_OS:-} == Linux && ${RUNNER_ENVIRONMENT:-} == github-hosted ]]
[[ ${GITHUB_RUN_ID:-} =~ ^[1-9][0-9]*$ && ${GITHUB_RUN_ATTEMPT:-} =~ ^[1-9][0-9]*$ ]]
apt_root="${RUNNER_TEMP:?}/burncloud-ci-apt"
# A missing/failed optional prepare step is an ordinary cold build.
clock_ms(){ python3 -c 'import time;print(time.monotonic_ns()//1000000)'; }
build_images() {
    local context=${1:?}
    docker build --platform linux/amd64 --target builder --tag burncloud-node-build:jammy "$context" || return
    if [[ "$GITHUB_EVENT_NAME" != pull_request ]]; then
        docker build --platform linux/amd64 --target runtime --tag burncloud-node-runtime:jammy "$context" || return
    fi
}
warm_build() {
    [[ ${APT_WARM_READY:-false} == true && -d "$apt_root" && ! -L "$apt_root" && -d "$apt_root/verified-archives" && ! -L "$apt_root/verified-archives" ]] || return
    local context="$apt_root/warm-context"
    make_context warm "$context" "$GITHUB_RUN_ID" "$GITHUB_RUN_ATTEMPT" || return
    cp -a -- "$apt_root/verified-archives" "$context/archives" || return
    build_images "$context"
}
seed_build() {
    [[ ${APT_SEED_ALLOWED:-false} == true && "$GITHUB_EVENT_NAME" == push && "$GITHUB_REF" == refs/heads/main
        && -d "$apt_root" && ! -L "$apt_root" ]] || return
    local context="$apt_root/seed-context"
    make_context seed "$context" "$GITHUB_RUN_ID" "$GITHUB_RUN_ATTEMPT" || return
    build_images "$context" || return
    # The actual product builder already succeeded. Export failures are
    # optional; never rebuild the product merely to seed a cache.
    if [[ ! -e "$apt_root/exported" && ! -L "$apt_root/exported" ]] &&
       docker build --platform linux/amd64 --target apt-cache-export --output "type=local,dest=$apt_root/exported" "$context"; then
        # Any old archive here came only from the bounded optional cache
        # restore; the dedicated owned directory is not the source checkout.
        if rm -f -- "$apt_root/archive.tar"; then
            echo 'seed_ready=true' >> "$GITHUB_OUTPUT"
        fi
    else
        echo 'Optional apt cache export unavailable; continuing with verified builder'
    fi
}
start=$(clock_ms)
mode=cold
if warm_build; then
    mode=warm
elif seed_build; then
    mode=seed
else
    echo 'Optional apt cache unusable; selecting unchanged pinned cold builder'
    build_images "$root/deploy/portable-build"
fi
echo "apt_builder_mode=$mode elapsed_ms=$(( $(clock_ms)-start ))"
bash "$root/scripts/run-portable-build.sh" rustc --version
if [[ "$GITHUB_EVENT_NAME" != pull_request ]]; then
    docker run --rm --pull never --network none burncloud-node-runtime:jammy ldd --version
fi
