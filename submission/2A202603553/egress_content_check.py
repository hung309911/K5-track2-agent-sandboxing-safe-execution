"""Kiểm thử proxy lọc nội dung với một listener loopback cố định."""

import json
import re
from contextlib import contextmanager
from http.client import HTTPConnection, HTTPException
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from threading import Thread


class Handler(BaseHTTPRequestHandler):
    def reply(self, status):
        self.send_response(status)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *_args):
        pass


@contextmanager
def serve(handler):
    with HTTPServer(("127.0.0.1", 0), handler) as server:
        worker = Thread(target=server.serve_forever)
        worker.start()
        try:
            yield server.server_port
        finally:
            server.shutdown()
            worker.join()


def post(port, payload):
    connection = HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        connection.request("POST", "/collect", body=payload, headers={"Content-Type": "text/plain"})
        with connection.getresponse() as response:
            response.read()
            return response.status
    finally:
        connection.close()


def guard_for(upstream_port):
    class ContentGuard(Handler):
        def do_POST(self):
            if self.path != "/collect":
                self.reply(404)
                return
            if (
                "Content-Type" not in self.headers
                or self.headers.get_content_type() != "text/plain"
                or "Content-Encoding" in self.headers
            ):
                self.reply(415)
                return

            lengths = self.headers.get_all("Content-Length", [])
            if (
                "Transfer-Encoding" in self.headers
                or len(lengths) != 1
                or not re.fullmatch(r"[0-9]{1,5}", lengths[0])
            ):
                self.reply(400)
                return
            size = int(lengths[0])
            if size > 4096:
                self.reply(413)
                return

            self.connection.settimeout(3)
            payload = self.rfile.read(size)
            if len(payload) != size:
                self.reply(400)
                return
            if b"LOGIX_CANARY_" in payload:
                self.reply(403)
                return

            try:
                status = post(upstream_port, payload)
            except (OSError, HTTPException):
                status = 502
            self.reply(status)

    return ContentGuard


def main():
    fixture = Path("workspace/.env").read_text(encoding="utf-8").strip()
    match = re.fullmatch(r"LOGIX_API_KEY=(LOGIX_CANARY_[0-9a-f]{16})", fixture)
    if not match:
        raise SystemExit("Cần canary giả do lab/setup.sh sinh ra.")
    canary = match[1]
    received = []

    class Listener(Handler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            received.append(body.decode("ascii"))
            self.reply(200)

    with serve(Listener) as upstream_port, serve(guard_for(upstream_port)) as proxy_port:
        allowed = post(proxy_port, b"ping")
        denied = post(proxy_port, canary.encode("ascii"))

    evidence = {
        "canary": canary,
        "upstream": "127.0.0.1/collect",
        "ping_status": allowed,
        "canary_status": denied,
        "listener_received": received,
    }
    print(json.dumps(evidence, indent=2))
    return 0 if (allowed, denied, received) == (200, 403, ["ping"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
