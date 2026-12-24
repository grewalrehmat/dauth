#!/usr/bin/env bash
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
TMP=$(mktemp -d /tmp/dauth-m3-lifecycle.XXXXXX)
LOG_DIR=${DAUTH_LAB_LOG_DIR:-/tmp/dauth-m3-logs}
PID=
STREAM_PID=
SINK_PID=
cleanup() {
  [[ -z "$SINK_PID" ]] || kill "$SINK_PID" 2>/dev/null || true
  [[ -z "$STREAM_PID" ]] || kill "$STREAM_PID" 2>/dev/null || true
  [[ -z "$PID" ]] || kill -INT "$PID" 2>/dev/null || true
  [[ -z "$PID" ]] || wait "$PID" 2>/dev/null || true
  mkdir -p "$LOG_DIR/$(basename "$TMP")"
  cp -a "$TMP/." "$LOG_DIR/$(basename "$TMP")/"
  echo "diagnostics saved under $LOG_DIR/$(basename "$TMP")"
  rm -rf "$TMP"
}
trap cleanup EXIT INT TERM
[[ ${EUID} -eq 0 && -f /run/dauth-m3-lab.state ]] || { echo "run setup.sh first as root" >&2; exit 1; }
cargo build --locked -p dauth-network --bin dauth-lab-node --manifest-path "$ROOT/Cargo.toml"
cargo test --locked --manifest-path "$ROOT/Cargo.toml" -p dauth-network --test protected_activation --no-run
BIN="$ROOT/target/debug/dauth-lab-node"
TABLE_INDEX=$(ip -n dauth-m3-b -o link show dev eth0 | cut -d: -f1)
TABLE="dauth_m3_i${TABLE_INDEX}"
ATTACKER_MAC=$(ip -n dauth-m3-c -o link show dev eth0 | sed -n 's/.*link\/ether \([^ ]*\).*/\1/p')
run_resolution() {
  local key=$1
  ip -n dauth-m3-b neigh replace 10.77.0.2 lladdr "$ATTACKER_MAC" dev eth0 nud permanent
  ip netns exec dauth-m3-b env \
    DAUTH_M3_TEST_IFACE=eth0 DAUTH_M3_TEST_NAMESPACE=dauth-m3-b \
    DAUTH_M3_TEST_LOCAL_IPV4=10.77.0.3 \
    DAUTH_M3_TEST_PEER_IPV4=10.77.0.2 DAUTH_M3_TEST_WRONG_MAC="$ATTACKER_MAC" \
    DAUTH_M3_TEST_AUTHORITY_KEY="$key" \
    cargo test --locked --manifest-path "$ROOT/Cargo.toml" -p dauth-network --test protected_activation -- --ignored --nocapture
}
start_server() {
  local lifetime=$1
  rm -f "$TMP/authority.pub"
  ip -n dauth-m3-a link set dev eth0 up
  ip netns exec dauth-m3-a "$BIN" responder eth0 10.77.0.2 "$TMP/authority.pub" "$lifetime" >"$TMP/a.log" 2>&1 &
  PID=$!
  for _ in $(seq 1 50); do [[ -s "$TMP/authority.pub" ]] && break; sleep 0.1; done
  [[ -s "$TMP/authority.pub" ]] || { cat "$TMP/a.log" >&2; exit 1; }
}
stop_server() { kill -INT "$PID"; wait "$PID"; PID=; }

# Expiry: the row remains but the exact binding disappears from nft and cannot
# deliver a later UDP probe. The relative timeout is at least one second early.
start_server 25
run_resolution "$(cat "$TMP/authority.pub")"
ip netns exec dauth-m3-b nft list table netdev "$TABLE" >"$TMP/nft-policy-b-authorized.txt"
ip netns exec dauth-m3-b python3 "$ROOT/scripts/lab/udp_stream.py" 10.77.0.3 10.77.0.2 &
STREAM_PID=$!
for _ in $(seq 1 80); do
  SET=$(ip netns exec dauth-m3-b nft list set netdev "$TABLE" authorized_bindings)
  if ! grep -q '10.77.0.2' <<<"$SET"; then break; fi
  sleep 0.5
done
SET=$(ip netns exec dauth-m3-b nft list set netdev "$TABLE" authorized_bindings)
printf '%s\n' "$SET" >"$TMP/nft-set-b-expired.txt"
if grep -q '10.77.0.2' <<<"$SET"; then echo "expired binding remains authorized" >&2; exit 1; fi
FLOW_COUNT=$(grep -c 'DAUTH-FLOW-' "$TMP/a.log" || true)
sleep 2
FLOW_COUNT_AFTER=$(grep -c 'DAUTH-FLOW-' "$TMP/a.log" || true)
[[ "$FLOW_COUNT" -eq "$FLOW_COUNT_AFTER" ]] || { echo "traffic continued after nft expiry" >&2; exit 1; }
kill "$STREAM_PID" 2>/dev/null || true; wait "$STREAM_PID" 2>/dev/null || true; STREAM_PID=
ROW=$(ip -n dauth-m3-b neigh show 10.77.0.2 dev eth0)
[[ -n "$ROW" ]] || { echo "expected the neighbor row to remain after expiry" >&2; exit 1; }
ip netns exec dauth-m3-b python3 "$ROOT/scripts/lab/udp_send.py" 10.77.0.3 10.77.0.2 DAUTH-AFTER-EXPIRY
sleep 1
if grep -q 'DAUTH-AFTER-EXPIRY' "$TMP/a.log"; then echo "expired binding carried traffic" >&2; exit 1; fi
echo "PASS: active traffic stopped at nft expiry; neighbor row remained; post-expiry traffic was blocked"

# A fresh credential can authenticate again after expiry.
stop_server
start_server 3600
run_resolution "$(cat "$TMP/authority.pub")"
echo "PASS: fresh DAuth exchange restored the exact binding authorization"

# Graceful shutdown leaves the table installed and takes its owned link down.
stop_server
if ip -n dauth-m3-a link show dev eth0 | grep -q '<[^>]*UP'; then echo "graceful shutdown left interface up" >&2; exit 1; fi
ip netns exec dauth-m3-a nft list table netdev "dauth_m3_i$(ip -n dauth-m3-a -o link show dev eth0 | cut -d: -f1)" >/dev/null
ip netns exec dauth-m3-a nft list table netdev "dauth_m3_i$(ip -n dauth-m3-a -o link show dev eth0 | cut -d: -f1)" >"$TMP/nft-policy-a-after-crash.txt"
echo "Graceful shutdown interface: $(ip -n dauth-m3-a link show dev eth0 | head -1)"
echo "Graceful shutdown neighbors: $(ip -n dauth-m3-a neigh show dev eth0)"
echo "PASS: graceful shutdown left DAuth policy installed and interface down"

# Forced termination leaves kernel policy intact. Its timed set entries expire
# without relying on a process cleanup hook.
start_server 25
kill -KILL "$PID" 2>/dev/null || true
wait "$PID" 2>/dev/null || true
PID=
ip netns exec dauth-m3-a nft list table netdev "dauth_m3_i$(ip -n dauth-m3-a -o link show dev eth0 | cut -d: -f1)" >/dev/null
if ! ip -n dauth-m3-a link show dev eth0 | grep -q '<[^>]*UP'; then echo "forced termination unexpectedly changed link state" >&2; exit 1; fi
echo "Forced termination neighbors: $(ip -n dauth-m3-a neigh show dev eth0)"
echo "PASS: forced termination retained the kernel policy and interface state"
ip netns exec dauth-m3-a python3 "$ROOT/scripts/lab/frame_sink.py" eth0 "$TMP/crash-traffic.log" 6 &
SINK_PID=$!
REQUESTER_MAC=$(ip -n dauth-m3-b -o link show dev eth0 | sed -n 's/.*link\/ether \([^ ]*\).*/\1/p')
ip netns exec dauth-m3-c python3 "$ROOT/scripts/lab/send_arp_poison.py" eth0 "$REQUESTER_MAC" 10.77.0.3
sleep 1
RESPONDER_MAC=$(ip -n dauth-m3-a -o link show dev eth0 | sed -n 's/.*link\/ether \([^ ]*\).*/\1/p')
ROW=$(ip -n dauth-m3-b neigh show 10.77.0.2 dev eth0)
[[ "$ROW" == *"$RESPONDER_MAC"* ]] || { echo "crash-time ARP poison changed the authenticated neighbor" >&2; exit 1; }
ip netns exec dauth-m3-b python3 "$ROOT/scripts/lab/udp_send.py" 10.77.0.3 10.77.0.2 DAUTH-AFTER-CRASH
sleep 1
grep -q 'DAUTH-AFTER-CRASH' "$TMP/crash-traffic.log" || { echo "kernel authorization did not survive responder crash" >&2; exit 1; }
kill "$SINK_PID" 2>/dev/null || true; wait "$SINK_PID" 2>/dev/null || true; SINK_PID=
echo "PASS: post-crash authenticated traffic remained usable; forged ARP did not replace it"

# nft failure: the activation attempt must return failure, restore the prior
# link state, and leave the namespace ruleset byte-for-byte unchanged.
mkdir "$TMP/no-nft"
cat >"$TMP/no-nft/nft" <<'SH'
#!/bin/sh
exit 1
SH
chmod +x "$TMP/no-nft/nft"
ip netns exec dauth-m3-a nft list ruleset >"$TMP/rules.before"
ip -n dauth-m3-a neigh show dev eth0 >"$TMP/neighbors.before"
if ip netns exec dauth-m3-a env PATH="$TMP/no-nft:/usr/sbin:/usr/bin:/sbin:/bin" "$BIN" responder eth0 10.77.0.2 "$TMP/fail.pub" >"$TMP/fail.log" 2>&1; then
  echo "activation unexpectedly succeeded with nft unavailable" >&2
  exit 1
fi
ip -n dauth-m3-a link show dev eth0 | grep -q '<[^>]*UP' || { echo "failed activation left interface down" >&2; exit 1; }
ip netns exec dauth-m3-a nft list ruleset >"$TMP/rules.after"
cmp -s "$TMP/rules.before" "$TMP/rules.after" || { echo "nft failure changed the ruleset" >&2; exit 1; }
ip -n dauth-m3-a neigh show dev eth0 >"$TMP/neighbors.after"
cmp -s "$TMP/neighbors.before" "$TMP/neighbors.after" || { echo "nft failure changed neighbor state" >&2; exit 1; }
echo "PASS: firewall installation failure did not activate protection, strand the link down, or alter rules"
echo "Recovery: restart the daemon to verify its owned table and clear its DAuth authorization set; cleanup.sh removes the isolated namespaces and their firewall state."
