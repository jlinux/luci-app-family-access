import json
import re
import socket
import subprocess
from pathlib import Path

def nft(*args, batch=None):
    return subprocess.run(
        ["/host/lib/ld-linux-x86-64.so.2", "--library-path", "/host/lib", "/host/nft", *args],
        input=batch, check=True, capture_output=True, text=True,
    ).stdout

for address in ("192.0.2.15", "192.0.2.16", "198.18.0.8", "198.18.0.9"):
    subprocess.run(["ip", "addr", "add", address+"/32", "dev", "lo"], check=True)
nft("-f", "-", batch="""table inet fw4 {
    set china_ip_route { type ipv4_addr; elements = { 198.18.0.8, 198.18.0.9 }; }
    set china_ip_route_pass { type ipv4_addr; elements = { 198.18.0.9 }; }
    chain output { type filter hook output priority mangle; policy accept; udp dport 23456 jump openclash_mangle; }
    chain openclash_mangle {
        ip daddr @china_ip_route ip daddr != @china_ip_route_pass counter return
        meta mark set 0x162 counter
    }
}
""")
chain = nft("-a", "-s", "list", "chain", "inet", "fw4", "openclash_mangle")
handle = re.search(r"counter return # handle (\d+)", chain).group(1)
rules = Path("/fixture/routing.nft").read_text().replace("position 8 ", f"position {handle} ")
nft("-c", "-f", "-", batch=rules)
nft("-f", "-", batch=rules)
def counters():
    result = json.loads(nft("-j", "list", "chain", "inet", "fw4", "openclash_mangle"))
    rules = [x["rule"] for x in result["nftables"] if "rule" in x]
    assert rules[0]["comment"]=="family-access-category"
    return [next(item["counter"]["packets"] for item in rule["expr"] if "counter" in item) for rule in rules]
def send(src, dst):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind((src,0))
        sock.sendto(b"fixture",(dst,23456))
send("192.0.2.15","198.18.0.8")
send("192.0.2.16","198.18.0.8")
send("192.0.2.15","198.18.0.9")
assert counters()==[1,1,1],counters()
nft("flush","set","inet","fw4","family_access_category4")
send("192.0.2.15","198.18.0.8")
assert counters()==[1,2,1],counters()
print("kernel nft check passed, managed source matched, unmanaged source and pass destination preserved, clearing the set restored direct routing")
