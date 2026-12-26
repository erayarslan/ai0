#!/usr/bin/env python3
"""Minimal zero-dependency Piping Server-compatible HTTPS/HTTP rendezvous relay for CI tests."""

import http.server
import select
import socket
import socketserver
import sys
import threading
import time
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
        self.senders = {}    # path -> deque[Slot]
        self.receivers = {}  # path -> deque[Slot]


STATE = RelayState()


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

    def do_GET(self):
        if self.path == "/healthz":
            body = b"ok\n"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
            return

        path = self.path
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
        path = self.path
        data = self._read_body()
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
