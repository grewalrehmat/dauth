#!/usr/bin/env python3
import socket
import sys
import time

source, destination = sys.argv[1:3]
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind((source, 0))
index = 0
while True:
    sock.sendto(f"DAUTH-FLOW-{index}".encode(), (destination, 17777))
    index += 1
    time.sleep(0.1)
