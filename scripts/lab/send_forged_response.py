#!/usr/bin/env python3
import socket
import sys

iface, dest_mac, source_mac = sys.argv[1:4]
mac = lambda text: bytes.fromhex(text.replace(":", ""))
payload = bytearray(286)
payload[0:2] = (1).to_bytes(2, "big")
payload[2:4] = (1).to_bytes(2, "big")
payload[4:8] = socket.inet_aton("10.77.0.2")
payload[8:14] = mac(source_mac)
frame = mac(dest_mac) + mac(source_mac) + (0x88B5).to_bytes(2, "big") + payload
sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x88B5))
sock.bind((iface, 0))
sock.send(frame)
print("forged response with invalid credential encoding sent")
