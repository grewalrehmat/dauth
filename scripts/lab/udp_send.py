#!/usr/bin/env python3
import socket
import sys

source, destination, payload = sys.argv[1:4]
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind((source, 0))
sock.sendto(payload.encode(), (destination, 17777))
