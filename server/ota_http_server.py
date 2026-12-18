from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent / "signed"
FILES = {
    "/firmware.manifest": ("firmware.manifest", "text/plain"),
    "/firmware.bin": ("firmware.bin", "application/octet-stream"),
}

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path not in FILES:
            self.send_error(404)
            return

        filename, content_type = FILES[self.path]
        path = ROOT / filename

        if not path.is_file():
            self.send_error(404, "Release file not found")
            return

        data = path.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(data)
        print(f"Served {self.path}: {len(data)} bytes")

    def log_message(self, fmt, *args):
        print("%s - %s" % (self.address_string(), fmt % args))

server = ThreadingHTTPServer(("0.0.0.0", 8000), Handler)
print("Secure OTA server listening on port 8000")
print(f"Serving release files from: {ROOT}")
server.serve_forever()
