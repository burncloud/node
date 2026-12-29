#!/usr/bin/env bash
# Disposable Ubuntu hosted runner experiment only. Never used by release gate.
# Exact official Noble package pin from distro-signed noble-updates InRelease
# and indexed SHA-256 (verified 2026-12-29); fail closed on digest/version drift.
set -euo pipefail
root=${1:?owned experiment directory required}
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_OS:-}" == Linux && "${RUNNER_ENVIRONMENT:-}" == github-hosted && "${GITHUB_REF:-}" == refs/heads/test/qemu-install-ab-20261229 ]]
[[ "$root" == "$RUNNER_TEMP/qemu-ab" && -d "$root" && ! -L "$root" ]]
cd "$root"
mkdir -m 700 evidence
version='1:8.2.2+ds-0ubuntu1.20'
deb='qemu-user-static_8.2.2+ds-0ubuntu1.20_amd64.deb'
deb_sha='e94a0792dcb65442162635e5c59edde797de30e883e3b6f41927cb9fcdd1dcb2'
emu_sha='0e377037141d7fa7da4d4ca86ce3417db6f79d75035784f613126885cd00fe12'
candidate="$root/burncloud-node-0.3.2-linux-x86_64"
[[ -x "$candidate/burncloud" && -f "$candidate/scripts/test-cpu-isa.py" ]]
sha256sum -c <<<"63f5b38f41e35d5a721b1ff3e5fc1ccb7a99bc2618001bc0b0a5c3a6c0d33a01  $candidate/burncloud"
sha256sum -c <<<"797b70c4edf85907fe0a49eb85811256f65fa0f7bf52166b147fd16be2be4662  $root/embed.gguf"
# Baseline must really install; do not treat an already installed package as a
# valid timing comparison, or remove packages from a runner.
if dpkg-query -W -f='${db:Status-Abbrev}' qemu-user-static 2>/dev/null | grep -q '^ii'; then
  echo 'Baseline already installed; invalid cold comparison' >&2
  exit 1
fi
clock_ns() { python3 -c 'import time; print(time.monotonic_ns())'; }
record() {
  python3 - "$@" <<'PY'
import json,pathlib,sys
name,start,end=sys.argv[1:]
p=pathlib.Path('evidence')/(name+'.json')
p.write_text(json.dumps({'phase':name,'elapsed_ms':(int(end)-int(start))/1e6})+'\n')
PY
}
start=$(clock_ns)
curl --fail --silent --show-error --location --max-time 90 "https://archive.ubuntu.com/ubuntu/pool/universe/q/qemu/$deb" -o "$deb"
[[ "$(stat -c %s "$deb")" == 14701852 ]]
sha256sum -c <<<"$deb_sha  $deb"
[[ "$(dpkg-deb -f "$deb" Version)" == "$version" ]]
dpkg-deb -x "$deb" extracted
direct="$root/extracted/usr/bin/qemu-x86_64-static"
[[ -f "$direct" && ! -L "$direct" && -x "$direct" && "$(stat -c %s "$direct")" == 3751320 ]]
sha256sum -c <<<"$emu_sha  $direct"
"$direct" --version
record direct_setup "$start" "$(clock_ns)"
start=$(clock_ns)
python3 "$candidate/scripts/test-cpu-isa.py" --qemu "$direct" --binary "$candidate/burncloud" --embed "$root/embed.gguf" | tee evidence/direct_isa.log
record direct_isa "$start" "$(clock_ns)"
# The existing baseline uses apt's signed index and global installation on
# this disposable hosted runner only. Pin exact version for same-byte A/B.
start=$(clock_ns)
sudo apt-get update
sudo apt-get install -y --no-install-recommends "qemu-user-static=$version"
baseline=$(command -v qemu-x86_64-static)
sha256sum -c <<<"$emu_sha  $baseline"
cmp "$direct" "$baseline"
"$baseline" --version
record apt_setup "$start" "$(clock_ns)"
start=$(clock_ns)
python3 "$candidate/scripts/test-cpu-isa.py" --qemu "$baseline" --binary "$candidate/burncloud" --embed "$root/embed.gguf" | tee evidence/apt_isa.log
record apt_isa "$start" "$(clock_ns)"
python3 - <<'PY'
import hashlib,json,os,pathlib
root=pathlib.Path('evidence')
def load(name): return json.loads((root/(name+'.json')).read_text())['elapsed_ms']
def digest(name):return hashlib.file_digest((root/name).open('rb'),'sha256').hexdigest()
d,a=load('direct_setup'),load('apt_setup')
assert d>0 and a>0
for name in ('direct_isa.log','apt_isa.log'):
    lines=(root/name).read_text().splitlines()
    assert len(lines)==9 and all('PASS' in s for s in lines)
    assert '384 finite embedding dimensions PASS' in lines[-1]
report={'result':'pass','scope':'same disposable ubuntu-24.04 hosted runner; same historical CPU candidate and exact emulator; not physical CPU/GPU or whole-CI acceleration','workflow_commit':os.environ['GITHUB_SHA'],'run_id':os.environ['GITHUB_RUN_ID'],'candidate_source':'ff74f18c185c5548f843def5e5fd60bcb60ec5fa','candidate_sha256':'63f5b38f41e35d5a721b1ff3e5fc1ccb7a99bc2618001bc0b0a5c3a6c0d33a01','qemu_package_version':'1:8.2.2+ds-0ubuntu1.20','qemu_sha256':'0e377037141d7fa7da4d4ca86ce3417db6f79d75035784f613126885cd00fe12','direct_setup_ms':d,'apt_setup_ms':a,'setup_reduction_pct':100*(1-d/a),'direct_isa_ms':load('direct_isa'),'apt_isa_ms':load('apt_isa'),'direct_isa_sha256':digest('direct_isa.log'),'apt_isa_sha256':digest('apt_isa.log')}
(root/'report.json').write_text(json.dumps(report,indent=2)+'\n')
print(json.dumps(report,indent=2))
PY
