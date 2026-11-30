import json
from pathlib import Path
import signal
import subprocess
import tempfile
import time
from urllib.error import URLError
from urllib.request import Request, urlopen

names = ("bilibili", "douyin", "douyu", "huya", "iqiyi", "netflix", "tiktok", "youku", "youtube", "category-games")
url = "http://127.0.0.1:18090"
provider = "/providers/rules/family-access-schedule"

def load(path, method="GET"):
    with urlopen(Request(url + path, method=method), timeout=3) as response:
        return response.read()

def test(label, data, catalog_groups, expected):
    with tempfile.TemporaryDirectory() as path, tempfile.TemporaryFile() as log:
        work = Path(path)
        (work / "GeoSite.dat").symlink_to(data)
        policy = work / "policy.yaml"
        policy.write_text("payload: []\n")
        process = subprocess.Popen(
            ["/mihomo", "-d", path, "-f", "/fixture/fixture.yaml"],
            stdout=log, stderr=subprocess.STDOUT,
        )
        try:
            until = time.monotonic() + 12
            while time.monotonic() < until:
                try:
                    registered = json.loads(load("/providers/rules")).get("providers") or {}
                    if "family-access-schedule" not in registered:
                        time.sleep(0.1)
                        continue
                except URLError:
                    time.sleep(0.1)
                    continue
                break
            else:
                raise RuntimeError("Mihomo controller did not start")
            operands = ",".join(f"(GEOSITE,{group})" for group in catalog_groups)
            rule = f"AND,((SRC-IP-CIDR,192.0.2.15/32),(OR,({operands})))"
            candidate = work / "candidate.yaml"
            candidate.write_text(f"payload:\n  - '{rule}'\n")
            candidate.replace(policy)
            load(provider, "PUT")
            actual = json.loads(load("/providers/rules"))["providers"]["family-access-schedule"]["ruleCount"]
            print(f"{label}: rule_count={actual} expected={expected}", flush=True)
            assert actual == expected
        finally:
            process.send_signal(signal.SIGTERM)
            process.wait(timeout=5)
            log.seek(0)
            for line in log.read().decode().splitlines():
                if "not found" in line:
                    print(line)

test("router_geosite_original_rule", "/geosite-router.dat", names, 0)
test("router_geosite_without_missing_group", "/geosite-router.dat", tuple(name for name in names if name != "douyin"), 1)
test("full_public_geosite_original_rule", "/geosite-full.dat", names, 1)
