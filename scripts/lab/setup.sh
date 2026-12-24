#!/usr/bin/env bash
set -euo pipefail
STATE=/run/dauth-m3-lab.state
NS_A=dauth-m3-a; NS_B=dauth-m3-b; NS_C=dauth-m3-c; BR=d3br0
if [[ ${EUID} -ne 0 ]]; then echo "setup must run as root" >&2; exit 1; fi
if [[ -e "$STATE" ]]; then echo "lab state already exists at $STATE; inspect it or run cleanup.sh" >&2; exit 1; fi
for ns in "$NS_A" "$NS_B" "$NS_C"; do
  if ip netns list | awk '{print $1}' | grep -Fxq "$ns"; then echo "namespace collision: $ns" >&2; exit 1; fi
done
for dev in "$BR" d3a d3b d3c v3a v3b v3c; do
  if ip link show dev "$dev" >/dev/null 2>&1; then echo "interface collision: $dev" >&2; exit 1; fi
done
: >"$STATE"
rollback() { echo "setup failed; removing only recorded DAuth lab resources" >&2; "$(dirname "$0")/cleanup.sh" || true; }
trap rollback ERR
trap 'rollback; exit 1' INT TERM
ip link add name "$BR" type bridge; echo "bridge $BR" >>"$STATE"; ip link set dev "$BR" up
for ns in "$NS_A" "$NS_B" "$NS_C"; do ip netns add "$ns"; echo "namespace $ns" >>"$STATE"; done
create_link() {
  local host_dev=$1 ns=$2 ns_dev=$3 address=$4
  ip link add "$host_dev" type veth peer name "$ns_dev"; echo "interface $host_dev" >>"$STATE"
  ip link set dev "$host_dev" master "$BR"; ip link set dev "$host_dev" up
  ip link set dev "$ns_dev" netns "$ns"; ip -n "$ns" link set dev "$ns_dev" name eth0
  ip -n "$ns" address add "$address/24" dev eth0; ip -n "$ns" link set dev eth0 up; ip -n "$ns" link set dev lo up
}
create_link d3a "$NS_A" v3a 10.77.0.2
create_link d3b "$NS_B" v3b 10.77.0.3
create_link d3c "$NS_C" v3c 10.77.0.4
echo "created isolated topology: $NS_A .2, $NS_B .3, $NS_C .4 via $BR"
trap - ERR INT TERM
