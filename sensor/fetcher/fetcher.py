#!/usr/bin/env python3
"""Fetch the malware decoys were told to download (they have no egress themselves) and store it by sha256.

Never executes anything. Attacker-chosen URLs are an SSRF and reflection risk, so: public IPs only,
connect to the address that was checked, no redirects followed blindly, size cap, rate limits.
"""
import base64
import hashlib
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import time
from collections import defaultdict
from urllib.parse import urlsplit

OUT = os.environ.get("OUT", "/out")
SOURCES = {"cowrie": "/logs/cowrie/log/cowrie/cowrie.json", "catchall": "/logs/catchall/catchall.json"}
MAX_BYTES, PER_HOST_HOUR, GLOBAL_HOUR = 32 << 20, 3, 60
URL = r"""((?:https?://)?[\w.-]+\.[\w-]+(?::\d+)?/[^\s'"`;|&<>)\\]*)"""
DOWNLOAD_CMD = re.compile(r"(?:wget|curl|fetch|lwp-download|tftp)\b(?:\s+-\S+)*\s+['\"]?" + URL)
ANY_URL = re.compile(r"(https?://[^\s'\"`;|&<>)\\]+)")
UNVERIFIED = ssl._create_unverified_context()


def urls_in(source, event):
    if source == "cowrie":
        text = event.get("input", "") if event.get("eventid") == "cowrie.command.input" else ""
        return set(ANY_URL.findall(text)) | set(DOWNLOAD_CMD.findall(text))
    text = base64.b64decode(event.get("data", "")).decode("latin-1")
    return set(DOWNLOAD_CMD.findall(text))  # payloads are full of incidental URLs; only take download commands


def public_ip(host):
    """Resolve once and return an address only if it is globally routable (no loopback, RFC1918, metadata...)."""
    for *_, addr in socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM):
        if ipaddress.ip_address(addr[0]).is_global:
            return addr[0]
    raise ValueError("not a public address")


def fetch(url, hops=3):
    """-> (sha256, size, final_url). Stores the body under OUT/samples/<sha256>."""
    u = urlsplit(url if "://" in url else "http://" + url)
    ip = public_ip(u.hostname)
    if u.scheme == "https":
        conn = http.client.HTTPSConnection(ip, u.port or 443, timeout=20, context=UNVERIFIED)
    else:
        conn = http.client.HTTPConnection(ip, u.port or 80, timeout=20)
    try:
        conn.request("GET", (u.path or "/") + ("?" + u.query if u.query else ""),
                     headers={"Host": u.netloc, "User-Agent": "Wget/1.21.4", "Accept": "*/*"})
        r = conn.getresponse()
        if r.status in (301, 302, 303, 307, 308) and hops and r.getheader("Location"):
            return fetch(r.getheader("Location"), hops - 1)  # re-validated like any other URL
        h, size, tmp = hashlib.sha256(), 0, f"{OUT}/samples/.partial"
        with open(tmp, "wb") as f:
            while size < MAX_BYTES and (chunk := r.read(min(65536, MAX_BYTES - size))):
                f.write(chunk); h.update(chunk); size += len(chunk)
        os.replace(tmp, f"{OUT}/samples/{h.hexdigest()}")
        return h.hexdigest(), size, url, r.status
    finally:
        conn.close()


def main():
    os.makedirs(f"{OUT}/samples", exist_ok=True)
    seen, per_host, recent = set(), defaultdict(list), []
    offsets = {}  # shortcut: starts at end of file, URLs logged while the fetcher was down are skipped
    while True:
        for source, path in SOURCES.items():
            try:
                size = os.path.getsize(path)
            except OSError:
                continue
            pos = offsets.setdefault(path, size)
            if size < pos:  # rotated
                pos = 0
            with open(path, "rb") as f:
                f.seek(pos)
                lines = f.read().splitlines(keepends=True)
            if lines and not lines[-1].endswith(b"\n"):
                lines.pop()  # partial line, pick it up next round
            offsets[path] = pos + sum(map(len, lines))
            for line in lines:
                try:
                    event = json.loads(line)
                    found = urls_in(source, event)
                except ValueError:
                    continue
                for url in found - seen:
                    seen.add(url)
                    now = time.time()
                    host = urlsplit(url if "://" in url else "http://" + url).hostname or ""
                    recent[:] = [t for t in recent if now - t < 3600]
                    per_host[host] = [t for t in per_host[host] if now - t < 3600]
                    rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)), "url": url, "source": source,
                           "src_ip": event.get("src_ip"), "session": event.get("session")}
                    if len(recent) >= GLOBAL_HOUR or len(per_host[host]) >= PER_HOST_HOUR:
                        rec["error"] = "rate limited"  # don't let attackers aim us at third parties
                    else:
                        recent.append(now); per_host[host].append(now)
                        try:
                            rec["sha256"], rec["size"], rec["final_url"], rec["status"] = fetch(url)
                        except Exception as e:
                            rec["error"] = f"{type(e).__name__}: {e}"[:200]
                    with open(f"{OUT}/fetch.json", "a") as f:
                        f.write(json.dumps(rec) + "\n")
        time.sleep(5)


if __name__ == "__main__":
    main()
