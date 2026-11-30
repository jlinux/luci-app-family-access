from contextlib import ExitStack
from http.client import HTTPConnection, HTTPException
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import json
import socket
import subprocess
import tempfile
import threading
import time


class Fixture(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"fixture reached")

    def log_message(self, *args):
        pass


source = "192.0.2.15"
other_source = "192.0.2.16"
video_hosts = ("www.bilibili.com", "api.bilibili.com", "upos-sz-mirrorcos.bilivideo.com")
other_host = "unrelated.example"

for address in (source, other_source):
    subprocess.run(["ip", "addr", "add", address + "/32", "dev", "lo"], check=True)

with ExitStack() as stack:
    backend = stack.enter_context(ThreadingHTTPServer(("127.0.0.1", 0), Fixture))
    threading.Thread(target=backend.serve_forever, daemon=True).start()
    stack.callback(backend.shutdown)
    with socket.socket() as reserve:
        reserve.bind(("127.0.0.1", 0))
        proxy_port = reserve.getsockname()[1]
    config_dir = Path(stack.enter_context(tempfile.TemporaryDirectory()))
    (config_dir / "GeoSite.dat").symlink_to("/geo.dat")
    config = config_dir / "config.yaml"
    config.write_text(
        f"mixed-port: {proxy_port}\nbind-address: 127.0.0.1\nallow-lan: true\n"
        "mode: rule\ngeodata-mode: true\nlog-level: info\nhosts:\n"
        + "".join(f"  {host}: 127.0.0.1\n" for host in (*video_hosts, other_host))
        + Path("/evidence/exported-rules.yaml").read_text()
        + "  - 'MATCH,DIRECT'\n"
    )
    with tempfile.TemporaryFile(mode="w+") as engine_log:
        process = subprocess.Popen(
            ["/mihomo", "-d", str(config_dir), "-f", str(config)],
            stdout=engine_log,
            stderr=subprocess.STDOUT,
        )
        results = []
        try:
            for _ in range(50):
                try:
                    with socket.create_connection(("127.0.0.1", proxy_port), timeout=0.1):
                        break
                except OSError:
                    if process.poll() is not None:
                        raise RuntimeError("Mihomo stopped during startup")
                    time.sleep(0.1)
            else:
                raise RuntimeError("Mihomo did not start")
            for client in (source, other_source):
                for host in (*video_hosts, other_host):
                    connection = HTTPConnection(
                        "127.0.0.1", proxy_port, timeout=2, source_address=(client, 0)
                    )
                    try:
                        connection.request("GET", f"http://{host}:{backend.server_port}/")
                        response = connection.getresponse()
                        reached = response.status == 200 and response.read() == b"fixture reached"
                    except (OSError, HTTPException):
                        reached = False
                    finally:
                        connection.close()
                    expected = client == other_source or host == other_host
                    results.append({
                        "source": client, "host": host, "fixture_reached": reached,
                        "expected_reached": expected, "passed": reached == expected,
                    })
        finally:
            process.terminate()
            process.wait(timeout=5)
            engine_log.seek(0)
            for line in engine_log:
                if "using REJECT" in line or "using DIRECT" in line:
                    print(line.strip())
        print(json.dumps(results, ensure_ascii=False, indent=2))
        assert all(row["passed"] for row in results), "unexpected Mihomo result"
