#!/usr/bin/env bash
# Explicit Linux-only isolated developer acceptance. Not bundled with the runtime.
set -euo pipefail
umask 077
[[ $# -eq 2 ]] || { echo "usage: $0 /path/to/iroh-relay /path/to/pinned-embedding.gguf" >&2; exit 2; }
relay=$(realpath -- "$1")
embed=$(realpath -- "$2")
[[ -x "$relay" && -f "$embed" ]]
[[ "$("$relay" --version)" == "iroh-relay 1.7.0" ]]
pin=797b70c4edf85907fe0a49eb85811256f65fa0f7bf52166b147fd16be2be4662
printf '%s  %s\n' "$pin" "$embed" | sha256sum -c -
root=$(mktemp -d)
pid=
cleanup() {
  local rc=$?
  if [[ -n "$pid" ]]; then
    if kill -0 "$pid" 2>/dev/null; then kill -TERM "$pid"; wait "$pid" || true; fi
    if kill -0 "$pid" 2>/dev/null; then
      echo "owned loopback relay cleanup failed" >&2
      exit 1
    fi
    echo "owned loopback relay stopped"
  fi
  rm -rf -- "$root"
  return "$rc"
}
trap cleanup EXIT
port=$(python3 - <<'PY'
import socket
with socket.socket() as s:
    s.bind(("127.0.0.1", 0))
    print(s.getsockname()[1])
PY
)
cat > "$root/relay.toml" <<CFG
http_bind_addr = "127.0.0.1:$port"
enable_relay = true
enable_quic_addr_discovery = false
enable_metrics = false
relay_urls = ["http://127.0.0.1:$port/"]
CFG
RUST_LOG=warn "$relay" --dev --config-path "$root/relay.toml" > "$root/relay.log" 2>&1 &
pid=$!
python3 - "$port" "$pid" <<'PY'
import os, socket, sys, time
from pathlib import Path
port, pid = map(int, sys.argv[1:])
for _ in range(100):
    os.kill(pid, 0)
    state = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0]
    if state in ("Z", "X"):
        raise SystemExit("owned relay exited before readiness")
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=.1):
            break
    except OSError:
        time.sleep(.1)
else:
    raise SystemExit("owned loopback relay not ready")
PY
kill -0 "$pid"
export BURNCLOUD_TEST_RELAY_URL="http://127.0.0.1:$port/"
export BURNCLOUD_TEST_EMBED="$embed"
cd "$(dirname "$0")/.."
timeout --signal=TERM --kill-after=5s 180 cargo test --locked --test peer_transfer custom_relay -- --ignored --test-threads=1 --nocapture
# Cargo integration tests use this default debug binary; the checks above
# never substitute a release or unrelated server executable.
target=${CARGO_TARGET_DIR:-target}
if [[ -f "$target/debug/burncloud" ]]; then
  sha256sum "$target/debug/burncloud"
fi
