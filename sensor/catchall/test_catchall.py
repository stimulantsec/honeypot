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
d = tempfile.mkdtemp()
cert, key, log = f"{d}/c.pem", f"{d}/k.pem", f"{d}/log.json"
subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=localhost",
                "-days", "1", "-keyout", key, "-out", cert], check=True, capture_output=True)
ready = threading.Event()
threading.Thread(target=catchall.serve, args=(20100, 20105, log, cert, key, "127.0.0.1", ready), daemon=True).start()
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
print("ok")
