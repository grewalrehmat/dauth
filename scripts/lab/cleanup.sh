#!/usr/bin/env bash
set -euo pipefail
STATE=/run/dauth-m3-lab.state
if [[ ${EUID} -ne 0 ]]; then echo "cleanup must run as root" >&2; exit 1; fi
if [[ ! -f "$STATE" ]]; then echo "no DAuth lab state file; nothing to clean"; exit 0; fi
while IFS=' ' read -r kind name; do
  case "$kind:$name" in
    namespace:dauth-m3-a|namespace:dauth-m3-b|namespace:dauth-m3-c)
      if ip netns list | awk '{print $1}' | grep -Fxq "$name"; then ip netns del "$name"; fi ;;
  esac
done <"$STATE"
while IFS=' ' read -r kind name; do
  case "$kind:$name" in interface:d3a|interface:d3b|interface:d3c) ip link del dev "$name" >/dev/null 2>&1 || true;; esac
done <"$STATE"
while IFS=' ' read -r kind name; do
  case "$kind:$name" in bridge:d3br0) ip link del dev "$name" type bridge >/dev/null 2>&1 || true;; esac
done <"$STATE"
rm -f "$STATE"
echo "removed resources recorded in lab state; unrelated resources were not targeted"
