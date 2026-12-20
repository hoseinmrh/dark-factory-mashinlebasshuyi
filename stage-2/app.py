import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote

from service import Service, encode
from validation import APIError, invalid


DASHBOARD = Path(__file__).with_name("dashboard.html").read_bytes()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def setup(self):
        self.request.settimeout(15)
        super().setup()

    def log_request(self, code="-", size="-"):
        pass

    def read_body(self):
        if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
            body = bytearray()
            while True:
                marker = self.rfile.readline(65537)
                try:
                    size = int(marker.split(b";", 1)[0].strip(), 16)
                except ValueError:
                    invalid("Invalid HTTP chunk")
                if size < 0:
                    invalid("Invalid HTTP chunk")
                if size == 0:
                    while self.rfile.readline(65537) not in (b"\r\n", b""):
                        pass
                    return bytes(body)
                body.extend(self.rfile.read(size))
                if self.rfile.read(2) != b"\r\n":
                    invalid("Incomplete HTTP chunk")
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            invalid("Invalid Content-Length")
        if length < 0:
            invalid("Invalid Content-Length")
        raw = self.rfile.read(length)
        if len(raw) != length:
            invalid("Incomplete HTTP body")
        return raw

    def respond(self):
        try:
            raw = self.read_body()
        except APIError as error:
            self.close_connection = True
            self.send_json(error.status, encode(error.body))
            return
        path, _, query = self.path.partition("?")
        if self.command == "GET" and path == "/dashboard":
            self.send_body(200, DASHBOARD, "text/html; charset=utf-8")
            return
        try:
            status, body = self.server.service.handle(
                self.command, unquote(path), query, self.headers.get("Authorization", ""),
                self.headers.get("Idempotency-Key"), raw,
            )
        except APIError as error:
            status, body = error.status, encode(error.body)
        self.send_json(status, body)

    def send_json(self, status, body):
        self.send_body(status, body, "application/json")

    def send_body(self, status, body, content_type):
        self.send_response(status)
        if status != 204:
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    do_GET = respond
    do_POST = respond


class Server(ThreadingHTTPServer):
    request_queue_size = 128

    def __init__(self, address, service):
        self.service = service
        super().__init__(address, Handler)


def main():
    database = Path(os.environ.get("EXPOSURE_DB", "data/exposure.sqlite3"))
    database.parent.mkdir(parents=True, exist_ok=True)
    service = Service(database)
    with Server(("0.0.0.0", int(os.environ.get("PORT", "8080"))), service) as server:
        print(f"Exposure listening on port {server.server_port}", flush=True)
        server.serve_forever()


if __name__ == "__main__":
    main()
