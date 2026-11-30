import http.client
import http.server
import json
from urllib.request import urlopen
from urllib.error import URLError
from pathlib import Path
import socket
import subprocess
import tempfile
import threading
import time

domain = "gecko5-hj.zijieapi.com"
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"reached")
    def log_message(self, *_):
        pass
server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
threading.Thread(target=server.serve_forever, daemon=True).start()
with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryFile() as log:
    home = Path(tmp)
    (home / "GeoSite.dat").symlink_to("/geosite")
    (home / "rules.yaml").write_bytes(Path("/fixture/payload.yaml").read_bytes())
    config = home / "config.yaml"
    config.write_text(f"""mixed-port: 18090
bind-address: 127.0.0.1
external-controller: 127.0.0.1:18091
allow-lan: true
mode: rule
geodata-mode: true
hosts:
  {domain}: 127.0.0.1
rule-providers:
  family-access-schedule:
    type: file
    behavior: classical
    format: yaml
    path: ./rules.yaml
rules:
  - RULE-SET,family-access-schedule,REJECT
  - MATCH,DIRECT
""")
    with subprocess.Popen(["/mihomo","-d",tmp,"-f",str(config)],stdout=log,stderr=log) as core:
        try:
            for _ in range(50):
                try:
                    with urlopen("http://127.0.0.1:18091/providers/rules",timeout=0.4) as response:
                        providers = json.load(response).get("providers") or {}
                        if providers.get("family-access-schedule", {}).get("ruleCount") == 1:
                            break
                    time.sleep(0.1)
                except OSError:
                    if core.poll() is not None:
                        raise RuntimeError("core stopped")
                    time.sleep(0.1)
            else:
                raise RuntimeError("core did not start")
            for source, expected in (("127.0.0.3", True), ("127.0.0.2", False)):
                connection = http.client.HTTPConnection("127.0.0.1",18090,timeout=2,source_address=(source,0))
                try:
                    connection.request("GET",f"http://{domain}:{server.server_port}/")
                    response = connection.getresponse()
                    reached = response.status == 200 and response.read() == b"reached"
                except (OSError,http.client.HTTPException):
                    reached = False
                finally:
                    connection.close()
                print(f"{source} upstream_reached={str(reached).lower()}",flush=True)
                assert reached == expected
        finally:
            core.terminate()
            core.wait(timeout=5)
            log.seek(0)
            for line in log.read().decode().splitlines():
                if domain in line and ("using REJECT" in line or "using DIRECT" in line):
                    print(line)
