#!/usr/bin/env python3
"""Minimal zero-dependency Piping Server + ntfy-compatible rendezvous relay for CI tests.

Supports both:
- Piping Server semantics: POST /<ch> <-> GET /<ch> blocking rendezvous
- ntfy semantics: POST /<topic> + GET /<topic>/json?since=all (NDJSON stream, auto-attachment > 4 KiB at /file/<id>.txt)
"""

import http.server
import json
import select
import socket
import socketserver
import sys
import threading
import time
import urllib.parse
import uuid
from collections import deque


class Slot:
    def __init__(self, body=None):
        self.body = body
        self.event = threading.Event()
        self.paired = False
        self.cancelled = False


class RelayState:
    def __init__(self):
        self.lock = threading.Lock()
        self.senders = {}      # path -> deque[Slot]
        self.receivers = {}    # path -> deque[Slot]
        self.ntfy_cond = threading.Condition(self.lock)
        self.ntfy_msgs = {}    # topic -> list[dict]
        self.ntfy_files = {}   # file_id -> bytes


STATE = RelayState()
NTFY_INLINE_LIMIT = 4096


def peer_closed(sock):
    try:
        r, _, _ = select.select([sock], [], [], 0.2)
        if r:
            data = sock.recv(1, socket.MSG_PEEK)
            return len(data) == 0
    except OSError:
        return True
    return False


def wait_for_pair(sock, slot, queue, timeout=300.0):
    deadline = time.monotonic() + timeout
    while not slot.event.wait(0.05):
        if time.monotonic() >= deadline or peer_closed(sock):
            with STATE.lock:
                if not slot.paired:
                    slot.cancelled = True
                    try:
                        queue.remove(slot)
                    except ValueError:
                        pass
                    return False
            return True
    return slot.paired


class RelayHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    def _base_url(self):
        host = self.headers.get("Host") or f"{self.server.server_address[0]}:{self.server.server_address[1]}"
        return f"http://{host}"

    def _read_body(self):
        if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
            chunks = []
            while True:
                line = self.rfile.readline().strip()
                if not line:
                    break
                size = int(line.split(b";", 1)[0], 16)
                if size == 0:
                    self.rfile.readline()
                    break
                chunks.append(self.rfile.read(size))
                self.rfile.readline()
            return b"".join(chunks)
        length = int(self.headers.get("Content-Length", "0"))
        return self.rfile.read(length) if length > 0 else b""

    def _handle_ntfy_stream(self, topic):
        self.send_response(200)
        self.send_header("Content-Type", "application/x-ndjson; charset=utf-8")
        self.send_header("Connection", "close")
        self.end_headers()
        try:
            open_ev = json.dumps({"id": uuid.uuid4().hex[:12], "time": int(time.time()), "event": "open", "topic": topic}) + "\n"
            self.wfile.write(open_ev.encode("utf-8"))
            self.wfile.flush()
            idx = 0
            deadline = time.monotonic() + 120.0
            while time.monotonic() < deadline:
                with STATE.ntfy_cond:
                    msgs = STATE.ntfy_msgs.get(topic, [])
                    if idx < len(msgs):
                        batch = msgs[idx:]
                        idx = len(msgs)
                    else:
                        batch = []
                        STATE.ntfy_cond.wait(0.2)
                for ev in batch:
                    self.wfile.write((json.dumps(ev, separators=(",", ":")) + "\n").encode("utf-8"))
                    self.wfile.flush()
                if not batch and peer_closed(self.connection):
                    return
        except OSError:
            pass

    def do_GET(self):
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path

        if path == "/healthz" or path == "/version":
            body = b"ok\n"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
            return

        # ntfy attachment download: /file/<id>.txt or /ntfy/file/<id>.txt
        if path.startswith("/file/") or path.startswith("/ntfy/file/"):
            fid = path.rsplit("/", 1)[-1]
            with STATE.lock:
                blob = STATE.ntfy_files.get(fid)
            if blob is None:
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.send_header("Connection", "close")
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(blob)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(blob)
            self.wfile.flush()
            return

        # ntfy NDJSON stream: /<topic>/json?since=all
        if path.endswith("/json") and len(path) > 6:
            topic = path[1:-5]
            self._handle_ntfy_stream(topic)
            return

        # Piping Server blocking rendezvous GET /<ch>
        sender = None
        recv_slot = None
        with STATE.lock:
            sq = STATE.senders.get(path)
            while sq:
                cand = sq.popleft()
                if not cand.cancelled:
                    cand.paired = True
                    sender = cand
                    break
            if sender is None:
                recv_slot = Slot()
                STATE.receivers.setdefault(path, deque()).append(recv_slot)

        if sender is not None:
            data = sender.body
            sender.event.set()
        else:
            rq = STATE.receivers[path]
            if not wait_for_pair(self.connection, recv_slot, rq):
                return
            data = recv_slot.body

        try:
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(data)
            self.wfile.flush()
        except OSError:
            pass

    def do_POST(self):
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        data = self._read_body()

        # Always publish to ntfy store too if path starts with /ntfy/ (explicit ntfy prefix in CI)
        if path.startswith("/ntfy/"):
            topic = path[1:]
            mid = uuid.uuid4().hex[:12]
            if len(data) > NTFY_INLINE_LIMIT:
                fid = f"{mid}.txt"
                ev = {
                    "id": mid,
                    "time": int(time.time()),
                    "event": "message",
                    "topic": topic,
                    "message": "You received a file: attachment.txt",
                    "attachment": {
                        "name": "attachment.txt",
                        "size": len(data),
                        "url": f"{self._base_url()}/ntfy/file/{fid}",
                    },
                }
                with STATE.ntfy_cond:
                    STATE.ntfy_files[fid] = data
                    STATE.ntfy_msgs.setdefault(topic, []).append(ev)
                    STATE.ntfy_cond.notify_all()
            else:
                ev = {
                    "id": mid,
                    "time": int(time.time()),
                    "event": "message",
                    "topic": topic,
                    "message": data.decode("utf-8", errors="replace").strip(),
                }
                with STATE.ntfy_cond:
                    STATE.ntfy_msgs.setdefault(topic, []).append(ev)
                    STATE.ntfy_cond.notify_all()
            resp = (json.dumps(ev, separators=(",", ":")) + "\n").encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(resp)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(resp)
            self.wfile.flush()
            return

        # Piping Server blocking rendezvous POST /<ch>
        receiver = None
        send_slot = None
        with STATE.lock:
            rq = STATE.receivers.get(path)
            while rq:
                cand = rq.popleft()
                if not cand.cancelled:
                    cand.body = data
                    cand.paired = True
                    receiver = cand
                    break
            if receiver is None:
                send_slot = Slot(body=data)
                STATE.senders.setdefault(path, deque()).append(send_slot)

        if receiver is not None:
            receiver.event.set()
        else:
            sq = STATE.senders[path]
            if not wait_for_pair(self.connection, send_slot, sq):
                return

        try:
            resp = b"ok\n"
            self.send_response(200)
            self.send_header("Content-Length", str(len(resp)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(resp)
            self.wfile.flush()
        except OSError:
            pass


class ThreadingRelayServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def main():
    host = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 8765
    srv = ThreadingRelayServer((host, port), RelayHandler)
    print(f"ai0 local relay listening on http://{host}:{port}", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
