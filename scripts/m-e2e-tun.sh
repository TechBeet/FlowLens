#!/usr/bin/env bash
# Linux TUN datapath end-to-end (spec complete-optional-scope task 7).
#
# Proves the full gVisor data path on a real host:
#   7.1  plaintext HTTP through the TUN lands as a complete transaction in
#        the session list, with a bounded event count (no route/forward
#        loop);
#   7.2  HTTPS through the TUN is MITM-decrypted (curl trusts the FlowLens
#        CA via the machine store — no --cacert) and the decrypted
#        transaction appears;
#   7.3  explicit preflight probes with a skip notice per missing
#        prerequisite, so a runner without TUN support annotates instead
#        of failing red.
#
# Run as root:  sudo -E bash scripts/m-e2e-tun.sh
set -uo pipefail

log()   { echo "[tun-e2e] $*"; }
skip()  {
  echo "::notice title=TUN e2e skipped::$*"
  # On CI a skip means the gate never ran: fail loudly instead of
  # reporting a green lane that proved nothing.
  if [ -n "${FLOWLENS_E2E_STRICT:-}" ]; then
    echo "::error title=TUN e2e strict mode::refusing to skip ($*)"
    exit 1
  fi
  exit 0
}
fail()  { echo "::error title=TUN e2e failed::$*"; exit 1; }

# ---- Preflight: one explicit reason per missing prerequisite (7.3) ----
[ "$(uname -s)" = "Linux" ]      || skip "not Linux ($(uname -s))"
[ -e /dev/net/tun ]              || skip "/dev/net/tun absent (kernel without TUN or module unloaded)"
command -v ip >/dev/null 2>&1    || skip "iproute2 not installed (no 'ip' command)"
[ "$(id -u)" -eq 0 ]             || skip "root required for TUN device + default-route takeover (run under sudo)"
command -v curl >/dev/null 2>&1  || skip "curl not installed"

cd "$(dirname "$0")/.." || fail "cannot cd to repo root"

# sudo may reset PATH via secure_path even with -E; pin the toolchain
# dirs the CI setup steps installed (setup-go's shim is already global).
export PATH="$HOME/.cargo/bin:$HOME/go/bin:$PATH"

CARGO_BIN="$(command -v cargo || true)"
[ -n "$CARGO_BIN" ] || CARGO_BIN="$HOME/.cargo/bin/cargo"
[ -x "$CARGO_BIN" ] || skip "cargo not found on PATH"
GO_BIN="$(command -v go || true)"
[ -n "$GO_BIN" ] || skip "go toolchain not found on PATH"

# ---- Build the pieces under test ----
log "building flowlens-svc / flowlens-cli / flowlens-datapath"
"$CARGO_BIN" build -q -p flowlens-svc -p flowlens-cli || fail "cargo build failed"
(cd datapath && "$GO_BIN" build -mod=vendor -o ../target/debug/flowlens-datapath .) \
    || fail "go build of datapath failed"

BIN="$PWD/target/debug"
export FLOWLENS_DATAPATH="$BIN/flowlens-datapath"
export FLOWLENS_PIPE="flowlens-e2e-$$"     # isolated control socket
export FLOWLENS_TUN_NAME="fl-e2e0"

EVENTS="$(mktemp /tmp/flowlens-e2e-events.XXXXXX)"
SVC_LOG="$(mktemp /tmp/flowlens-e2e-svc.XXXXXX)"
CLI_LOG="$(mktemp /tmp/flowlens-e2e-cli.XXXXXX)"
SVC_PID=""; CAP_PID=""

cleanup() {
    log "cleanup"
    [ -n "$CAP_PID" ]  && kill "$CAP_PID" 2>/dev/null
    [ -n "$SVC_PID" ]  && kill -TERM "$SVC_PID" 2>/dev/null
    # Give the datapath time to observe the dead IPC link and restore the
    # original default route before this shell exits.
    sleep 3
    wait 2>/dev/null
    return 0
}
trap cleanup EXIT

dump_logs() {
    # Print the FULL service log: a Go fatal traceback spans hundreds of
    # lines and eliding the middle hid the frames identifying which
    # goroutine corrupted memory. Keep the fatal-pattern grep too — it
    # surfaces as ::error annotations in the Actions UI.
    echo "--- svc log ($(wc -l < "$SVC_LOG" 2>/dev/null || echo 0) lines) ---"
    cat "$SVC_LOG" 2>/dev/null || true
    echo "--- svc fatal patterns ---"
    grep -nE "panic|SIGQUIT|fatal|Fatal|error|ERROR|failed" "$SVC_LOG" 2>/dev/null | head -40 || true
    echo "--- cli log (tail -40) ---"; tail -40 "$CLI_LOG" || true
    echo "--- events (wc -l): $(wc -l < "$EVENTS" || echo 0)"
}

# ---- Plaintext origin ----
# The test must exercise the TUN: 127.0.0.1 AND the host's own LAN
# address both stay in the local route table and never enter the device,
# so a self-hosted server would pass without touching the data plane.
# A public plaintext HTTP origin (same external dependency as the HTTPS
# leg below) is the only address class that actually rides the default
# route into the TUN.

# ---- Service (TUN engine) ----
log "starting flowlens-svc --console --engine tun"
"$BIN/flowlens-svc" --console --engine tun >"$SVC_LOG" 2>&1 &
SVC_PID=$!

# Ready = the control socket answers. Retry instead of racing the bind.
ready=0
for _ in $(seq 1 60); do
    if "$BIN/flowlens-cli" sessions >/dev/null 2>&1; then ready=1; break; fi
    kill -0 "$SVC_PID" 2>/dev/null || { dump_logs; fail "service died during startup"; }
    sleep 0.5
done
[ "$ready" -eq 1 ] || { dump_logs; fail "service control socket never came up"; }
log "service is up"

# Machine-scope CA so curl's system store trusts the MITM (7.2). The
# auto_start path prefers CurrentUser, which curl does not consult.
"$BIN/flowlens-cli" ca-install --scope machine >>"$CLI_LOG" 2>&1 \
    || log "warning: machine CA install failed (HTTPS leg will report)"

# ---- Capture (starts the TUN engine) ----
# Limit stays ABOVE the anti-loop storm threshold below, otherwise a
# runaway engine would stop itself before the assertion could see it.
# (No --timeout flag exists on this CLI; the kill below stops it.)
"$BIN/flowlens-cli" capture --engine tun --limit 1000 \
    >"$EVENTS" 2>"$CLI_LOG" &
CAP_PID=$!

# Ready = the default route points at the TUN device (route takeover
# finished inside capture_start).
ready=0
for _ in $(seq 1 60); do
    if ip route show default 2>/dev/null | grep -q "$FLOWLENS_TUN_NAME"; then ready=1; break; fi
    kill -0 "$CAP_PID" 2>/dev/null || { dump_logs; fail "capture exited before route takeover"; }
    sleep 0.5
done
[ "$ready" -eq 1 ] || { dump_logs; fail "default route never moved into the TUN"; }
log "route takeover active ($FLOWLENS_TUN_NAME)"

# Network-level context for any failure below: rules, tables, resolver
# state and live sockets say which leg (TUN, DNS, MITM upstream) broke.
dump_net_diag() {
    echo "--- ip rule ---";        ip rule show 2>&1 || true
    echo "--- routes (all) ---";   ip route show table all 2>&1 | head -40 || true
    echo "--- resolv.conf ---";    cat /etc/resolv.conf 2>&1 || true
    echo "--- DNS probe ---";      getent hosts example.org 2>&1 || true
    echo "--- TUN counters ---";   ip -s link show dev "$FLOWLENS_TUN_NAME" 2>&1 || true
    echo "--- sockets ---";        ss -tnp 2>&1 | head -30 || true
}

# ---- 7.1: plaintext through the TUN ----
log "plaintext GET http://example.com/ (public origin, must ride the TUN)"
if ! curl -sS -v --max-time 15 http://example.com/ -o /dev/null; then
    dump_net_diag
    dump_logs
    fail "plaintext curl through the TUN failed (forwarding broken or loop)"
fi

# ---- 7.2: HTTPS through the TUN, decrypted (no --cacert: system trust) ----
log "HTTPS GET https://example.org/ (no --cacert)"
if ! curl -sS -v --max-time 20 https://example.org/ -o /dev/null; then
    dump_net_diag
    dump_logs
    fail "HTTPS curl through the TUN failed (MITM/CA/decryption broken)"
fi

# Let the events drain, then stop the capture cleanly.
sleep 3
kill "$CAP_PID" 2>/dev/null
wait "$CAP_PID" 2>/dev/null
CAP_PID=""

# ---- Assertions ----
[ -s "$EVENTS" ] || { dump_logs; fail "capture produced no events"; }
LINES="$(wc -l < "$EVENTS")"
log "captured $LINES event line(s)"

# A decrypted transaction carries host+path; an undecrypted TLS handshake
# record only carries "sni" — match the host field so the HTTPS assertion
# cannot pass on a mere handshake record (events split URL into host/path,
# there is no full "url" key in this schema).
grep -qE '"host":"example\.com"' "$EVENTS" \
    || { echo "--- events stream:"; cat "$EVENTS"; dump_net_diag; dump_logs; fail "no plaintext transaction (host example.com) in the event stream"; }
log "7.1 PASS: plaintext transaction present"

grep -qE '"host":"example\.org"' "$EVENTS" \
    || { echo "--- events stream:"; cat "$EVENTS"; dump_logs; fail "no decrypted example.org transaction (MITM/CA/decryption broken)"; }
log "7.2 PASS: decrypted HTTPS transaction present"

# Anti-loop: a forwarding/mark loop produces an event storm (each hop
# re-enters the TUN). Two curls must stay far below this bound.
if [ "$LINES" -gt 500 ]; then
    dump_logs
    fail "event storm ($LINES lines for 2 requests) — anti-loop bypass broken"
fi
log "7.1 PASS: bounded event count ($LINES <= 500)"

log "TUN e2e: ALL PASS"
exit 0
