#!/usr/bin/env python3
import socket
import struct
import sys

iface, kind = sys.argv[1:3]
source_mac = bytes.fromhex(open(f"/sys/class/net/{iface}/address", encoding="ascii").read().strip().replace(":", ""))
destination = b"\xff" * 6
if kind == "truncated":
    payload = bytes(47)
else:
    payload = struct.pack("!H4s6s4s32s", 1, socket.inet_aton("10.77.0.4"), source_mac,
                          socket.inet_aton("10.77.99.9"), bytes(range(32)))
frame = destination + source_mac + (0x88B5).to_bytes(2, "big") + payload
sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x88B5))
sock.bind((iface, 0))
sock.send(frame)
print(f"sent {kind} DAuth request")
