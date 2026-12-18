
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

FIRMWARE = Path(__file__).parent / "downloads" / "firmware.bin"

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/firmware.bin":
            self.send_error(404)
            return

        if not FIRMWARE.is_file():
            self.send_error(404)
            return

        data = FIRMWARE.read_bytes()

        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(data)

        print(f"Served {self.path}: {len(data)} bytes")

server = HTTPServer(("0.0.0.0", 8000), Handler)
print("Firmware server listening on port 8000")
server.serve_forever()

from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

FIRMWARE = Path(__file__).parent / "downloads" / "firmware.bin"

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/":
            data = b"Secure IoT server is reachable!"
            content_type = "text/plain"
        elif self.path == "/firmware.bin":
            if not FIRMWARE.exists():
                self.send_error(404)
                return
            data = FIRMWARE.read_bytes()
            content_type = "application/octet-stream"
        else:
            self.send_error(404)
            return

        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
        print(f"Served {self.path}: {len(data)} bytes")

server = HTTPServer(("0.0.0.0", 8000), Handler)
print("Secure IoT server running on port 8000...")
server.serve_forever()
from http.server import BaseHTTPRequestHandler, HTTPServer

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        message = b"Secure IoT server is reachable!"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(message)))
        self.end_headers()
        self.wfile.write(message)
        print(f"Device requested: {self.path}")

server = HTTPServer(("0.0.0.0", 8000), Handler)
print("Server running on port 8000...")
server.serve_forever()
