#!/usr/bin/env python3
"""Catch-all TCP listener: binds every port and records what clients send.

The host DNATs unassigned ports here port-preserving, so getsockname() is the
port the attacker aimed at. TLS is terminated so payloads are logged in clear.
"""
import base64
import hashlib
import json
import logging.handlers
import os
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
HTTP_REPLY = (b"HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Type: text/html\r\n"
              b"Content-Length: %d\r\n\r\n" % len(_BODY)) + _BODY

_sni = threading.local()
_slots = threading.BoundedSemaphore(MAX_CONNS)


def tls_context(cert, key):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED  # old scanners are welcome
    ctx.load_cert_chain(cert, key)
    ctx.sni_callback = lambda sock, name, _ctx: setattr(_sni, "name", name)
    return ctx


def handle(conn, peer, ctx, log):
    start = time.time()
    local = conn.getsockname()
    rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(start)),
           "src_ip": peer[0], "src_port": peer[1], "dst_ip": local[0], "dst_port": local[1], "proto": "raw"}
    data, total, h, spool = b"", 0, hashlib.sha256(), None
    try:
        conn.settimeout(IDLE)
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
                conn.sendall(HTTP_REPLY)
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


def serve(lo, hi, log_path, cert, key, host="0.0.0.0", ready=None):
    log = logging.getLogger("catchall")
    log.setLevel(logging.INFO)
    log.addHandler(logging.handlers.RotatingFileHandler(log_path, maxBytes=100 << 20, backupCount=5))
    ctx = tls_context(cert, key)
    global SAMPLES, _used
    SAMPLES = os.path.join(os.path.dirname(log_path), "samples")
    os.makedirs(SAMPLES, exist_ok=True)
    _used = sum(e.stat().st_size for e in os.scandir(SAMPLES))
    sel = selectors.DefaultSelector()
    bound = 0
    for port in range(lo, hi + 1):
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
    print(f"catchall: listening on {bound} ports ({lo}-{hi})", flush=True)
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
    lo, hi = (int(x) for x in os.environ.get("PORTS", "1-65535").split("-"))
    serve(lo, hi, os.environ.get("LOG", "/log/catchall.json"),
          os.environ.get("CERT", "/tmp/cert.pem"), os.environ.get("KEY", "/tmp/key.pem"))
