#!/usr/bin/env python3
import socket
import sys

iface, output, timeout = sys.argv[1], sys.argv[2], float(sys.argv[3])
sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
sock.bind((iface, 0))
sock.settimeout(timeout)
try:
    while True:
        frame, _ = sock.recvfrom(4096)
        if len(frame) < 42 or frame[12:14] != b"\x08\x00":
            continue
        ihl = (frame[14] & 0x0F) * 4
        if frame[14] >> 4 != 4 or frame[23] != 17 or len(frame) < 14 + ihl + 8:
            continue
        if frame[30:34] != socket.inet_aton("10.77.0.2"):
            continue
        udp = 14 + ihl
        if int.from_bytes(frame[udp + 2:udp + 4], "big") != 17777:
            continue
        payload = frame[udp + 8:].decode(errors="replace")
        with open(output, "a", encoding="utf-8") as log:
            log.write(f"dstmac={frame[:6].hex(':')} payload={payload}\n")
except TimeoutError:
    pass
