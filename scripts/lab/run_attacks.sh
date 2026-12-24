#!/usr/bin/env bash
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
TMP=$(mktemp -d /tmp/dauth-m3-attacks.XXXXXX)
LOG_DIR=${DAUTH_LAB_LOG_DIR:-/tmp/dauth-m3-logs}
RESPONDER_PID=; SINK_PID=; B_TEST_PID=
finish() {
  [[ -z "$B_TEST_PID" ]] || kill "$B_TEST_PID" 2>/dev/null || true
  [[ -z "$SINK_PID" ]] || kill "$SINK_PID" 2>/dev/null || true
  [[ -z "$RESPONDER_PID" ]] || kill -INT "$RESPONDER_PID" 2>/dev/null || true
  [[ -z "$RESPONDER_PID" ]] || wait "$RESPONDER_PID" 2>/dev/null || true
  mkdir -p "$LOG_DIR/$(basename "$TMP")"
  cp -a "$TMP/." "$LOG_DIR/$(basename "$TMP")/"
  echo "diagnostics saved under $LOG_DIR/$(basename "$TMP")"
  rm -rf "$TMP"
}
trap finish EXIT INT TERM
[[ ${EUID} -eq 0 && -f /run/dauth-m3-lab.state ]] || { echo "run setup.sh first as root" >&2; exit 1; }
cargo build --locked -p dauth-network --bin dauth-lab-node --manifest-path "$ROOT/Cargo.toml"
BIN="$ROOT/target/debug/dauth-lab-node"
ip netns exec dauth-m3-a "$BIN" responder eth0 10.77.0.2 "$TMP/authority.pub" >"$TMP/a.log" 2>&1 &
RESPONDER_PID=$!
for _ in $(seq 1 50); do [[ -s "$TMP/authority.pub" ]] && break; sleep 0.1; done
[[ -s "$TMP/authority.pub" ]] || { cat "$TMP/a.log" >&2; exit 1; }
kill -INT "$RESPONDER_PID"; wait "$RESPONDER_PID"; RESPONDER_PID=
ip netns exec dauth-m3-c python3 "$ROOT/scripts/lab/frame_sink.py" eth0 "$TMP/c.log" 25 >"$TMP/c.out" 2>&1 &
SINK_PID=$!
ATTACKER_MAC=$(ip -n dauth-m3-c -o link show dev eth0 | sed -n 's/.*link\/ether \([^ ]*\).*/\1/p')
run_resolution() {
  local authority_key=$1
  ip -n dauth-m3-b neigh replace 10.77.0.2 lladdr "$ATTACKER_MAC" dev eth0 nud permanent
  ip netns exec dauth-m3-b env \
    DAUTH_M3_TEST_IFACE=eth0 DAUTH_M3_TEST_NAMESPACE=dauth-m3-b \
    DAUTH_M3_TEST_LOCAL_IPV4=10.77.0.3 \
    DAUTH_M3_TEST_PEER_IPV4=10.77.0.2 DAUTH_M3_TEST_WRONG_MAC="$ATTACKER_MAC" \
    DAUTH_M3_TEST_AUTHORITY_KEY="$authority_key" \
    cargo test --locked --manifest-path "$ROOT/Cargo.toml" -p dauth-network --test protected_activation -- --ignored --nocapture
}
ip -n dauth-m3-b neigh replace 10.77.0.2 lladdr "$ATTACKER_MAC" dev eth0 nud permanent
AUTHORITY_KEY=$(cat "$TMP/authority.pub")
ip netns exec dauth-m3-b env \
  DAUTH_M3_TEST_IFACE=eth0 DAUTH_M3_TEST_NAMESPACE=dauth-m3-b \
  DAUTH_M3_TEST_LOCAL_IPV4=10.77.0.3 \
  DAUTH_M3_TEST_PEER_IPV4=10.77.0.2 DAUTH_M3_TEST_WRONG_MAC="$ATTACKER_MAC" \
  DAUTH_M3_TEST_AUTHORITY_KEY="$AUTHORITY_KEY" \
  cargo test --locked --manifest-path "$ROOT/Cargo.toml" -p dauth-network --test protected_activation -- --ignored --nocapture >"$TMP/rejected.log" 2>&1 &
B_TEST_PID=$!
sleep 2
REQUESTER_MAC=$(ip -n dauth-m3-b -o link show dev eth0 | sed -n 's/.*link\/ether \([^ ]*\).*/\1/p')
NEIGHBOR_BEFORE_FORGERY=$(ip -n dauth-m3-b neigh show 10.77.0.2 dev eth0)
ip netns exec dauth-m3-c python3 "$ROOT/scripts/lab/send_forged_response.py" eth0 "$REQUESTER_MAC" "$ATTACKER_MAC"
if wait "$B_TEST_PID"; then
  echo "forged DAuth response unexpectedly completed the no-responder test" >&2
  exit 1
fi
B_TEST_PID=
NEIGHBOR_AFTER_FORGERY=$(ip -n dauth-m3-b neigh show 10.77.0.2 dev eth0)
[[ "$NEIGHBOR_AFTER_FORGERY" == "$NEIGHBOR_BEFORE_FORGERY" ]] || { echo "forged response changed the neighbor state" >&2; exit 1; }
TABLE_INDEX=$(ip -n dauth-m3-b -o link show dev eth0 | cut -d: -f1)
AUTH_SET=$(ip netns exec dauth-m3-b nft list set netdev "dauth_m3_i${TABLE_INDEX}" authorized_bindings)
if grep -q '10.77.0.2' <<<"$AUTH_SET"; then echo "forged response created nft authorization" >&2; exit 1; fi
grep -q 'candidate response rejected' "$TMP/rejected.log" || { cat "$TMP/rejected.log" >&2; echo "client did not report forged response rejection" >&2; exit 1; }
echo "PASS: forged DAuth response was rejected without changing neighbor or nft authorization"

rm -f "$TMP/authority.pub"
ip netns exec dauth-m3-a "$BIN" responder eth0 10.77.0.2 "$TMP/authority.pub" >"$TMP/a.log" 2>&1 &
RESPONDER_PID=$!
for _ in $(seq 1 50); do [[ -s "$TMP/authority.pub" ]] && break; sleep 0.1; done
[[ -s "$TMP/authority.pub" ]] || { cat "$TMP/a.log" >&2; exit 1; }
run_resolution "$(cat "$TMP/authority.pub")"
TABLE_INDEX=$(ip -n dauth-m3-b -o link show dev eth0 | cut -d: -f1)
ip netns exec dauth-m3-b nft list table netdev "dauth_m3_i${TABLE_INDEX}" >"$TMP/nft-policy-b-authorized.txt"
TABLE_INDEX=$(ip -n dauth-m3-a -o link show dev eth0 | cut -d: -f1)
ip netns exec dauth-m3-a nft list table netdev "dauth_m3_i${TABLE_INDEX}" >"$TMP/nft-policy-a.txt"
ip netns exec dauth-m3-c python3 "$ROOT/scripts/lab/send_dauth_request.py" eth0 truncated
ip netns exec dauth-m3-c python3 "$ROOT/scripts/lab/send_dauth_request.py" eth0 unrelated
sleep 1
REJECTIONS=$(grep -c 'request rejected' "$TMP/a.log" || true)
[[ "$REJECTIONS" -ge 2 ]] || { cat "$TMP/a.log" >&2; echo "malformed/unrelated request was not safely rejected" >&2; exit 1; }
sleep 1
RESPONDER_MAC=$(ip -n dauth-m3-a -o link show dev eth0 | sed -n 's/.*link\/ether \([^ ]*\).*/\1/p')
ip netns exec dauth-m3-c python3 "$ROOT/scripts/lab/send_arp_poison.py" eth0 "$(ip -n dauth-m3-b -o link show dev eth0 | sed -n 's/.*link\/ether \([^ ]*\).*/\1/p')" 10.77.0.3
sleep 1
NEIGHBOR=$(ip -n dauth-m3-b neigh show 10.77.0.2 dev eth0)
[[ "$NEIGHBOR" == *"$RESPONDER_MAC"* ]] || { echo "ARP attack changed the authenticated neighbor: $NEIGHBOR" >&2; exit 1; }

# Simulate a later wrong kernel mapping. The authenticated IP/MAC tuple must
# still block the frame even though the IP remains in the authorization set.
ip -n dauth-m3-b neigh replace 10.77.0.2 lladdr "$ATTACKER_MAC" dev eth0 nud permanent
ip netns exec dauth-m3-b python3 "$ROOT/scripts/lab/udp_send.py" 10.77.0.3 10.77.0.2 DAUTH-WRONG-MAC
sleep 1
if grep -q 'DAUTH-WRONG-MAC' "$TMP/c.log" 2>/dev/null; then echo "wrong-MAC egress escaped the nft tuple check" >&2; exit 1; fi
echo "PASS: ordinary ARP did not replace the mapping; wrong-MAC egress was blocked"
