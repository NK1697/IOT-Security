import socket
from datetime import datetime

HOST = "0.0.0.0"
PORT = 9000
LOG_FILE = "ota-network.log"   # git-ignored

print(f"Listening for ESP32 logs on UDP port {PORT}...")

with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
    server.bind((HOST, PORT))

    with open(LOG_FILE, "a", buffering=1) as log:
        while True:
            data, address = server.recvfrom(2048)
            timestamp = datetime.now().astimezone().isoformat(
                timespec="milliseconds"
            )
            message = data.decode("utf-8", errors="replace").rstrip()
            line = f"{timestamp} [{address[0]}] {message}"

            print(line, flush=True)
            log.write(line + "\n")
