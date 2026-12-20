#!/usr/bin/env python3
"""Self-check: python3 test_catchall.py"""
import base64
import json
import socket
import ssl
import subprocess
import tempfile
import threading
import time

import catchall

catchall.IDLE = 1
catchall.BANNERS[20106] = catchall.BANNERS[25]
catchall.LINE_REPLIES[20107] = catchall.LINE_REPLIES[6379]
catchall.HTTP_STUBS[20108, b"/version"] = catchall.HTTP_STUBS[2375, b"/version"]
d = tempfile.mkdtemp()
cert, key, log = f"{d}/c.pem", f"{d}/k.pem", f"{d}/log.json"
subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=localhost",
                "-days", "1", "-keyout", key, "-out", cert], check=True, capture_output=True)
ready = threading.Event()
assert list(catchall.ports_in("1-3,9")) == [1, 2, 3, 9]
threading.Thread(target=catchall.serve, args=(catchall.ports_in("20100-20104,20105-20109"), log, cert, key, "127.0.0.1", ready, [20110]),
                 daemon=True).start()
assert ready.wait(5)

s = socket.create_connection(("127.0.0.1", 20101)); s.sendall(b"\x00\x01binary\xff"); s.close()

s = socket.create_connection(("127.0.0.1", 20102)); s.sendall(b"GET /x HTTP/1.1\r\nHost: a\r\n\r\n")
assert s.recv(100).startswith(b"HTTP/1.1 200 OK"); s.close()

c = ssl.create_default_context(); c.check_hostname = False; c.verify_mode = ssl.CERT_NONE
s = c.wrap_socket(socket.create_connection(("127.0.0.1", 20103)), server_hostname="victim.example")
s.sendall(b"POST /tls HTTP/1.1\r\n\r\nsecret"); assert b"200 OK" in s.recv(100); s.close()

socket.create_connection(("127.0.0.1", 20104)).close()  # port scan: no data
big = bytes(range(256)) * 1200  # ~300 KB "dropped binary"
s = socket.create_connection(("127.0.0.1", 20105)); s.sendall(big); s.close()

s = socket.create_connection(("127.0.0.1", 20106))  # server speaks first
assert s.recv(100).startswith(b"220 "); s.sendall(b"EHLO x\r\n"); s.close()

s = socket.create_connection(("127.0.0.1", 20107))  # +OK keeps the client sending
for cmd in (b"CONFIG SET dir /etc\r\n", b"SAVE\r\n"):
    s.sendall(cmd); assert s.recv(100) == b"+OK\r\n"
s.close()

s = socket.create_connection(("127.0.0.1", 20108)); s.sendall(b"GET /v1.43/version?x=1 HTTP/1.1\r\n\r\n")
r = s.recv(1000); assert b"Server: Docker" in r and b"application/json" in r and b'"ApiVersion"' in r; s.close()
s = socket.create_connection(("127.0.0.1", 20108)); s.sendall(b"GET /other HTTP/1.1\r\n\r\n")
assert b"It works!" in s.recv(1000); s.close()
assert catchall.reply(20109, b"hello") is None and catchall.reply(20109, b"GET / HTTP/1.0\r\n")

u = socket.socket(type=socket.SOCK_DGRAM); u.settimeout(1); u.sendto(b"\x17\x00\x03\x2a", ("127.0.0.1", 20110))
try:
    u.recvfrom(100); raise AssertionError("UDP listener must never reply")
except socket.timeout:
    pass

time.sleep(2)
recs = {r["dst_port"]: r for r in map(json.loads, open(log))}
assert base64.b64decode(recs[20101]["data"]) == b"\x00\x01binary\xff" and recs[20101]["proto"] == "raw"
assert recs[20102]["http"] and b"GET /x" in base64.b64decode(recs[20102]["data"])
assert recs[20103]["proto"] == "tls" and recs[20103]["sni"] == "victim.example"
assert base64.b64decode(recs[20103]["data"]).endswith(b"secret")
assert recs[20104]["bytes"] == 0
import hashlib
r = recs[20105]
assert r["bytes"] == len(big) and r["sample"] == hashlib.sha256(big).hexdigest() and len(base64.b64decode(r["data"])) == 65536
assert open(f"{d}/samples/{r['sample']}", "rb").read() == big
assert recs[20106]["data"] == base64.b64encode(b"EHLO x\r\n").decode()
assert base64.b64decode(recs[20107]["data"]) == b"CONFIG SET dir /etc\r\nSAVE\r\n"
assert recs[20108]["http"]
assert recs[20110]["proto"] == "udp" and base64.b64decode(recs[20110]["data"]) == b"\x17\x00\x03\x2a"
print("ok")
