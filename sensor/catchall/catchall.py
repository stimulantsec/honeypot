#!/usr/bin/env python3
"""Catch-all listener: binds every TCP port (and a few UDP ones) and records what clients send.

The host DNATs unassigned ports here port-preserving, so getsockname() is the
port the attacker aimed at. TLS is terminated so payloads are logged in clear.
A few ports get canned bytes back (a greeting, +OK, a JSON stub) so the client
goes on to send its real payload. UDP is recorded and never answered.
"""
import base64
import hashlib
import json
import logging.handlers
import os
import re
import selectors
import socket
import ssl
import threading
import time
from concurrent.futures import ThreadPoolExecutor

MAX_BYTES, IDLE, TOTAL, MAX_CONNS = 65536, 10, 300, 512  # MAX_BYTES: what goes in the log line
SAMPLE_MAX, SAMPLE_BUDGET = 32 << 20, 5 << 30            # larger streams are saved whole under SAMPLES
SAMPLES = "/log/samples"
_used, _lock = 0, threading.Lock()
HTTP_VERBS = (b"GET ", b"POST", b"HEAD", b"PUT ", b"DELE", b"OPTI", b"PATC", b"CONN", b"TRAC", b"PROP")
_BODY = b"<html><body><h1>It works!</h1></body></html>\n"
# Server speaks first on these ports; without a greeting the client never sends anything.
BANNERS = {25: b"220 mail.localdomain ESMTP Postfix\r\n", 587: b"220 mail.localdomain ESMTP Postfix\r\n",
           110: b"+OK Dovecot ready.\r\n", 143: b"* OK [CAPABILITY IMAP4rev1] Dovecot ready.\r\n",
           5900: b"RFB 003.008\n"}
# Sent after everything the client says, so it carries on to the commands that matter.
LINE_REPLIES = {6379: b"+OK\r\n", 25: b"250 OK\r\n", 587: b"250 OK\r\n", 110: b"+OK\r\n"}
# (port, path) -> (Server header or None, body): just enough for an exploit script to send its next request.
_DOCKER = b"Docker/24.0.7 (linux)"
HTTP_STUBS = {
    (2375, b"/_ping"): (_DOCKER, b"OK"),
    (2375, b"/version"): (_DOCKER, b'{"Version":"24.0.7","ApiVersion":"1.43","MinAPIVersion":"1.12","Os":"linux",'
                                   b'"Arch":"amd64","KernelVersion":"5.15.0-91-generic"}'),
    (2375, b"/containers/json"): (_DOCKER, b"[]"),
    (9200, b"/"): (None, b'{"name":"node-1","cluster_name":"elasticsearch","version":{"number":"7.17.9"},'
                         b'"tagline":"You Know, for Search"}'),
    (8088, b"/ws/v1/cluster/info"): (b"Jetty(9.4.51.v20230217)", b'{"clusterInfo":{"state":"STARTED",'
                                     b'"haState":"ACTIVE","hadoopVersion":"3.3.6"}}'),
    (10250, b"/pods"): (None, b'{"kind":"PodList","apiVersion":"v1","metadata":{},"items":[]}'),
    (8888, b"/api"): (b"TornadoServer/6.3.3", b'{"version":"2.7.4"}'),
}
UDP_RATE = 50  # datagrams logged per second, all ports together

_sni = threading.local()
_slots = threading.BoundedSemaphore(MAX_CONNS)


def tls_context(cert, key):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED  # old scanners are welcome
    ctx.load_cert_chain(cert, key)
    ctx.sni_callback = lambda sock, name, _ctx: setattr(_sni, "name", name)
    return ctx


def reply(port, chunk):
    """Canned bytes that keep the client talking, or None where we only listen."""
    if chunk[:4] not in HTTP_VERBS:
        return LINE_REPLIES.get(port)
    parts = chunk.split(None, 2)
    path = re.sub(rb"^/v\d\.\d+(?=/)", b"", parts[1].split(b"?")[0]) if len(parts) > 1 else b"/"  # Docker: /v1.43/...
    server, body = HTTP_STUBS.get((port, path), (b"nginx", _BODY))
    ctype = b"application/json" if body[:1] in (b"{", b"[") else b"text/html" if body[:1] == b"<" else b"text/plain"
    return (b"HTTP/1.1 200 OK\r\n" + (b"Server: %s\r\n" % server if server else b"")
            + b"Content-Type: %s\r\nContent-Length: %d\r\n\r\n" % (ctype, len(body)) + body)


def handle(conn, peer, ctx, log):
    start = time.time()
    local = conn.getsockname()
    rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(start)),
           "src_ip": peer[0], "src_port": peer[1], "dst_ip": local[0], "dst_port": local[1], "proto": "raw"}
    data, total, h, spool = b"", 0, hashlib.sha256(), None
    try:
        conn.settimeout(IDLE)
        if local[1] in BANNERS:
            conn.sendall(BANNERS[local[1]])
        head = conn.recv(3, socket.MSG_PEEK)
        if len(head) >= 2 and head[0] == 0x16 and head[1] == 0x03:  # TLS handshake record
            rec["proto"] = "tls"
            _sni.name = None
            conn = ctx.wrap_socket(conn, server_side=True)
            rec["tls_version"], rec["sni"] = conn.version(), _sni.name
        while total < SAMPLE_MAX and time.time() - start < TOTAL:
            chunk = conn.recv(65536)
            if not chunk:
                break
            h.update(chunk)
            total += len(chunk)
            head_part = chunk[:MAX_BYTES - len(data)]
            data += head_part
            if total > MAX_BYTES:  # too big for the log line: a dropped file, keep all of it on disk
                if spool is None and _reserve(SAMPLE_MAX):
                    spool = open(f"{SAMPLES}/.{threading.get_ident()}.part", "wb")
                    spool.write(data)
                    chunk = chunk[len(head_part):]
                if spool:
                    spool.write(chunk)
            if chunk[:4] in HTTP_VERBS:
                rec["http"] = True
            if out := reply(local[1], chunk):
                conn.sendall(out)
    except (OSError, ssl.SSLError) as e:  # idle timeout is the normal way out
        rec["end"] = type(e).__name__
    finally:
        try:
            conn.close()
        except OSError:
            pass
        _slots.release()
    sha = h.hexdigest()
    if spool:
        spool.close()
        os.replace(spool.name, f"{SAMPLES}/{sha}")
        _reserve(total - SAMPLE_MAX)  # give back the unused part of the reservation
        rec["sample"] = sha
    rec.update(bytes=total, sha256=sha, data=base64.b64encode(data).decode(), duration=round(time.time() - start, 3))
    log.info(json.dumps(rec))


def _reserve(n):
    """Disk budget for stored samples, so uploads cannot fill the sensor's disk."""
    global _used
    with _lock:
        if _used + n > SAMPLE_BUDGET:
            return False
        _used += n
        return True


def ports_in(spec):
    """'1-10000,37215' -> every port named; fewer ports is less memory under gVisor (~6 KB per listener)."""
    for part in spec.split(","):
        lo, _, hi = part.partition("-")
        yield from range(int(lo), int(hi or lo) + 1)


def serve_udp(ports, log, host):
    """Record datagrams. Never replies: UDP sources are spoofable, so any answer would make this a reflector."""
    sel = selectors.DefaultSelector()
    for port in ports:
        s = socket.socket(type=socket.SOCK_DGRAM)
        try:
            s.bind((host, port))
        except OSError:
            s.close()
            continue
        sel.register(s, selectors.EVENT_READ)
    sec = n = 0
    while True:
        for k, _ in sel.select():
            data, peer = k.fileobj.recvfrom(65535)
            now = time.time()
            if int(now) != sec:
                sec, n = int(now), 0
            n += 1
            if n > UDP_RATE:  # shortcut: one global cap so a flood cannot fill the log, per-source limits if floods hide real probes
                continue
            local = k.fileobj.getsockname()
            log.info(json.dumps({
                "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)), "src_ip": peer[0], "src_port": peer[1],
                "dst_ip": local[0], "dst_port": local[1], "proto": "udp", "bytes": len(data),
                "sha256": hashlib.sha256(data).hexdigest(), "data": base64.b64encode(data).decode(), "duration": 0}))


def serve(ports, log_path, cert, key, host="0.0.0.0", ready=None, udp_ports=()):
    log = logging.getLogger("catchall")
    log.setLevel(logging.INFO)
    log.addHandler(logging.handlers.RotatingFileHandler(log_path, maxBytes=100 << 20, backupCount=5))
    ctx = tls_context(cert, key)
    global SAMPLES, _used
    SAMPLES = os.path.join(os.path.dirname(log_path), "samples")
    os.makedirs(SAMPLES, exist_ok=True)
    _used = sum(e.stat().st_size for e in os.scandir(SAMPLES))
    if udp_ports:
        threading.Thread(target=serve_udp, args=(udp_ports, log, host), daemon=True).start()
    sel = selectors.DefaultSelector()
    bound = 0
    for port in ports:
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind((host, port))
            s.listen(64)
        except OSError:
            s.close()
            continue
        s.setblocking(False)
        sel.register(s, selectors.EVENT_READ)
        bound += 1
    print(f"catchall: listening on {bound} ports", flush=True)
    if ready:
        ready.set()
    pool = ThreadPoolExecutor(MAX_CONNS)
    while True:
        for k, _ in sel.select():
            try:
                conn, peer = k.fileobj.accept()
            except OSError:
                continue
            if not _slots.acquire(blocking=False):  # full: shed load rather than queue
                conn.close()
                continue
            pool.submit(handle, conn, peer, ctx, log)


if __name__ == "__main__":
    serve(ports_in(os.environ.get("PORTS") or "1-65535"), os.environ.get("LOG", "/log/catchall.json"),
          os.environ.get("CERT", "/tmp/cert.pem"), os.environ.get("KEY", "/tmp/key.pem"),
          udp_ports=list(ports_in(os.environ.get("UDP_PORTS") or "53,123,161,389,1900,11211")))  # same list as firewall.sh
