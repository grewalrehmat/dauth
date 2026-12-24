#!/usr/bin/env bash
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
STATE=/run/dauth-m3-lab.state
BIN="$ROOT/target/debug/dauth-lab-node"
TMP=$(mktemp -d /tmp/dauth-m3-success.XXXXXX)
LOG_DIR=${DAUTH_LAB_LOG_DIR:-/tmp/dauth-m3-logs}
RESPONDER_PID=; SINK_PID=
cleanup_processes() {
  [[ -z "$SINK_PID" ]] || kill "$SINK_PID" 2>/dev/null || true
  [[ -z "$RESPONDER_PID" ]] || kill -INT "$RESPONDER_PID" 2>/dev/null || true
  [[ -z "$RESPONDER_PID" ]] || wait "$RESPONDER_PID" 2>/dev/null || true
  mkdir -p "$LOG_DIR/$(basename "$TMP")"
  cp -a "$TMP/." "$LOG_DIR/$(basename "$TMP")/"
  echo "diagnostics saved under $LOG_DIR/$(basename "$TMP")"
  rm -rf "$TMP"
}
trap cleanup_processes EXIT INT TERM
if [[ ${EUID} -ne 0 || ! -f "$STATE" ]]; then echo "run setup.sh first as root" >&2; exit 1; fi
cargo build --locked -p dauth-network --bin dauth-lab-node --manifest-path "$ROOT/Cargo.toml"
ip netns exec dauth-m3-a "$BIN" responder eth0 10.77.0.2 "$TMP/authority.pub" >"$TMP/a.log" 2>&1 &
RESPONDER_PID=$!
for _ in $(seq 1 50); do [[ -s "$TMP/authority.pub" ]] && break; sleep 0.1; done
[[ -s "$TMP/authority.pub" ]] || { cat "$TMP/a.log" >&2; echo "responder did not start" >&2; exit 1; }
ip netns exec dauth-m3-c python3 "$ROOT/scripts/lab/frame_sink.py" eth0 "$TMP/c.log" 8 >"$TMP/c.out" 2>&1 &
SINK_PID=$!
ATTACKER_MAC=$(ip -n dauth-m3-c -o link show dev eth0 | sed -n 's/.*link\/ether \([^ ]*\).*/\1/p')
ip -n dauth-m3-b neigh replace 10.77.0.2 lladdr "$ATTACKER_MAC" dev eth0 nud permanent
WRONG_MAC=$ATTACKER_MAC
AUTHORITY_KEY=$(cat "$TMP/authority.pub")
ip netns exec dauth-m3-b env \
  DAUTH_M3_TEST_IFACE=eth0 \
  DAUTH_M3_TEST_NAMESPACE=dauth-m3-b \
  DAUTH_M3_TEST_LOCAL_IPV4=10.77.0.3 \
  DAUTH_M3_TEST_PEER_IPV4=10.77.0.2 \
  DAUTH_M3_TEST_WRONG_MAC="$WRONG_MAC" \
  DAUTH_M3_TEST_AUTHORITY_KEY="$AUTHORITY_KEY" \
  cargo test --locked --manifest-path "$ROOT/Cargo.toml" -p dauth-network --test protected_activation -- --ignored --nocapture | tee "$TMP/b.log"
sleep 1
RESPONDER_MAC=$(ip -n dauth-m3-a -o link show dev eth0 | sed -n 's/.*link\/ether \([^ ]*\).*/\1/p')
NEIGHBOR=$(ip -n dauth-m3-b neigh show 10.77.0.2 dev eth0)
[[ "$NEIGHBOR" == *"$RESPONDER_MAC"* ]] || { echo "neighbor mismatch: $NEIGHBOR" >&2; exit 1; }
TABLE_INDEX=$(ip -n dauth-m3-b -o link show dev eth0 | cut -d: -f1)
POLICY=$(ip netns exec dauth-m3-b nft list table netdev "dauth_m3_i${TABLE_INDEX}")
printf '%s\n' "$POLICY" | tee "$TMP/nft-policy-b.txt"
grep -q 'hook ingress' <<<"$POLICY" && grep -q 'hook egress' <<<"$POLICY" || { echo "expected both interface-scoped nft hooks" >&2; exit 1; }
[[ $(grep -c 'ether type arp drop' <<<"$POLICY") -eq 2 ]] || { echo "ARP is not dropped in both packet directions" >&2; exit 1; }
[[ $(grep -c 'ether type 8021q drop' <<<"$POLICY") -eq 2 && $(grep -c 'ether type 8021ad drop' <<<"$POLICY") -eq 2 ]] || { echo "VLAN/QinQ is not rejected in both packet directions" >&2; exit 1; }
grep -q 'ip daddr . ether daddr @authorized_bindings accept' <<<"$POLICY" || { echo "exact IP/MAC egress rule is missing" >&2; exit 1; }
grep -q 'ether type ip drop' <<<"$POLICY" || { echo "default-deny IPv4 egress rule is missing" >&2; exit 1; }
if grep -Eq 'ingress .*ether type ip .* drop' <<<"$POLICY"; then echo "ordinary IPv4 ingress was unexpectedly blocked" >&2; exit 1; fi
[[ $(grep -Ec '^[[:space:]].* accept$' <<<"$POLICY") -eq 3 ]] || { echo "unexpected accept rule could weaken policy" >&2; exit 1; }
grep -q 'DAUTH-AUTHORIZED' "$TMP/a.log" || { cat "$TMP/a.log" >&2; echo "authorized UDP probe did not reach Host A" >&2; exit 1; }
if grep -q 'DAUTH-PREAUTH' "$TMP/c.log" 2>/dev/null; then echo "pre-auth probe escaped to Attacker C" >&2; exit 1; fi
echo "PASS: pre-auth packet blocked; authenticated IP/MAC reached Host A; poisoned row replaced after verification"
cat "$TMP/a.log"
