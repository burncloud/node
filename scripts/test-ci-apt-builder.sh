#!/usr/bin/env bash
# Pure generator tests. No Docker, package manager or repo writes.
set -euo pipefail
root=$(mktemp -d);trap 'rm -rf -- "$root"' EXIT
script="$(dirname "$0")/ci-apt-builder.sh"
bash "$script" make-context warm "$root/warm" 123 1
bash "$script" make-context seed "$root/seed" 123 1
python3 - "$root" <<'PY'
import pathlib,sys
p=pathlib.Path(sys.argv[1]);w=(p/'warm/Dockerfile').read_text();s=(p/'seed/Dockerfile').read_text()
for x in (w,s):
    assert x.count('FROM runtime AS builder')==1
    assert x.count('apt-get -o APT::Update::Error-Mode=any update')==2
    assert x.count(' --no-download install -y --no-install-recommends ')==2
    assert x.count('libstdc++6 libgcc-s1 ca-certificates') in (1,2)
    assert x.count('build-essential cmake clang libclang-dev pkg-config git') in (1,2)
    assert x.count('COPY --from=rust-toolchain')==1
assert w.count('type=tmpfs,target=/apt-archives')==2 and w.count('/bin/bash /verify.sh verify /verified-archives')==2
assert '--download-only' not in w and 'apt-cache-export' not in w
assert s.count('id=burncloud-ci-apt-123-1')==3 and s.count(' --download-only install')==2
assert s.count('/bin/bash /verify.sh verify /apt-archives')==2 and 'FROM scratch AS apt-cache-export' in s
assert 'compgen' not in s and s.count('set -- /apt-archives/*.deb')==2
assert (p/'warm/verify.sh').read_bytes()==(p/'seed/verify.sh').read_bytes()
PY
for arg in 'warm 0 1' 'warm 123 0' 'bogus 123 1' 'seed 12x 1'; do
 read -r mode run attempt <<< "$arg"
 if bash "$script" make-context "$mode" "$root/bad" "$run" "$attempt"; then echo 'Unexpected acceptance' >&2; exit 1; fi
 test ! -e "$root/bad"
done
if bash "$script" make-context warm "$root/warm" 123 1; then echo 'Reused context unexpectedly' >&2; exit 1; fi
if bash "$script" run; then echo 'Unexpected execution mode' >&2; exit 1; fi
echo 'Two-phase builder generator and six refusal controls pass (no Docker)'
# Hosted selection controls with a fake Docker executable. No real image run,
# network, cache or install; exercise the same shell branch and status handling.
mkdir -p "$root/bin"
cat > "$root/bin/docker" <<'MOCK'
#!/bin/bash
printf '%s\n' "$*" >> "$MOCK_DOCKER_LOG"
case "$*" in
  *warm-context*) [[ "${MOCK_WARM_FAIL:-false}" != true ]] ;;
  *apt-cache-export*) [[ "${MOCK_EXPORT_FAIL:-false}" != true ]] ;;
  *seed-context*) [[ "${MOCK_SEED_FAIL:-false}" != true ]] ;;
  *) exit 0 ;;
esac
MOCK
chmod +x "$root/bin/docker"
export PATH="$root/bin:$PATH" GITHUB_ACTIONS=true RUNNER_OS=Linux RUNNER_ENVIRONMENT=github-hosted GITHUB_RUN_ID=123 GITHUB_RUN_ATTEMPT=1
run_case() {
  local name=$1 event=$2 warm=$3 seed=$4 warm_fail=$5 seed_fail=$6 export_fail=$7 expected=$8
  export RUNNER_TEMP="$root/$name" MOCK_DOCKER_LOG="$root/$name/docker.log" GITHUB_OUTPUT="$root/$name/outputs"
  export GITHUB_EVENT_NAME="$event" GITHUB_REF=refs/heads/main APT_WARM_READY="$warm" APT_SEED_ALLOWED="$seed"
  export MOCK_WARM_FAIL="$warm_fail" MOCK_SEED_FAIL="$seed_fail" MOCK_EXPORT_FAIL="$export_fail"
  mkdir -p "$RUNNER_TEMP/burncloud-ci-apt/verified-archives"
  result=$(bash "$script" build)
  grep -F "apt_builder_mode=$expected " <<< "$result"
}
run_case pr-warm pull_request true false false false false warm
! grep -F 'seed-context' "$MOCK_DOCKER_LOG"
run_case pr-cold pull_request false true false false false cold
! grep -F 'seed-context' "$MOCK_DOCKER_LOG"
run_case main-seed push false true false false false seed
grep -Fx 'seed_ready=true' "$GITHUB_OUTPUT"
run_case main-export-fail push false true false false true seed
! grep -F 'deploy/portable-build' "$MOCK_DOCKER_LOG"
test ! -e "$GITHUB_OUTPUT"
run_case main-fallback push true true true true false cold
grep -F 'deploy/portable-build' "$MOCK_DOCKER_LOG"
run_case main-refresh push true true true false false seed
grep -Fx 'seed_ready=true' "$GITHUB_OUTPUT"
echo 'Six simulated builder/fallback routing cases passed'
