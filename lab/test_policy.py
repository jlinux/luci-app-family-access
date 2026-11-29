"""Live nftables checks in five disposable network namespaces."""

import contextlib
import json
import subprocess
import sys
import time

HOST = ["/host/lib/ld-linux-x86-64.so.2", "--library-path", "/host/lib"]
TABLE = ["inet", "family_lab"]
CLIENT = """
import socket
import sys

sock = socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=0.8)
sock.settimeout(0.6)
print("connected", flush=True)
for line in sys.stdin.buffer:
    sock.sendall(line)
    try:
        with sock.makefile("rb") as reply:
            print(reply.readline().decode().strip(), flush=True)
    except TimeoutError:
        print("blocked", flush=True)
        break
"""
SERVER = """
import socket
import socketserver
import threading

class Echo(socketserver.StreamRequestHandler):
    def handle(self):
        try:
            for line in self.rfile:
                self.wfile.write(line)
        except (ConnectionResetError, BrokenPipeError):
            pass

class IPv4(socketserver.ThreadingTCPServer):
    address_family = socket.AF_INET
    daemon_threads = True

class IPv6(IPv4):
    address_family = socket.AF_INET6

for server, address in ((IPv4, "0.0.0.0"), (IPv6, "::")):
    for port in (8080, 8081):
        listener = server((address, port), Echo, bind_and_activate=False)
        if server is IPv6:
            listener.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        listener.server_bind()
        listener.server_activate()
        threading.Thread(target=listener.serve_forever, daemon=True).start()
print("ready", flush=True)
threading.Event().wait()
"""


def host(tool, *args):
    return [*HOST, f"/host/{tool}", *args]


def in_netns(namespace, command):
    return host("nsenter", "-t", str(namespace), "-n", "--", *command)


def ip(namespace, *args):
    subprocess.run(in_netns(namespace, host("ip", *args)), check=True)


def nft(namespace, *args, batch=None):
    result = subprocess.run(
        in_netns(namespace, host("nft", *args)),
        input=batch,
        capture_output=True,
        text=True,
    )
    if result.returncode:
        raise RuntimeError(f"nft {' '.join(args)}: {result.stderr.strip()}")
    return result.stdout


@contextlib.contextmanager
def process(command):
    proc = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    try:
        yield proc
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        proc.stdin.close()
        proc.stdout.close()


def namespace(stack, router=False):
    options = ["-n"]
    setup = ""
    if router:
        options += ["-m", "--propagation", "private"]
        setup = (
            "mount -t proc proc /proc && "
            "echo 1 > /proc/sys/net/ipv4/ip_forward && "
            "echo 1 > /proc/sys/net/ipv6/conf/all/forwarding && "
        )
    proc = stack.enter_context(
        process(host("unshare", *options, "--", "sh", "-c", setup + "echo ready; exec sleep 180"))
    )
    assert proc.stdout.readline().strip() == "ready"
    ip(proc.pid, "link", "set", "lo", "up")
    return proc.pid


def connect(router, peer, label, mac, router4, peer4, router6, peer6):
    dev = f"lab_{label}"
    ip(router, "link", "add", dev, "type", "veth", "peer", "name", "peer0")
    ip(router, "link", "set", "peer0", "netns", str(peer))
    ip(router, "addr", "add", router4, "dev", dev)
    ip(router, "-6", "addr", "add", router6 + "/64", "dev", dev, "nodad")
    ip(router, "link", "set", dev, "up")
    ip(peer, "link", "set", "peer0", "address", mac, "up")
    ip(peer, "addr", "add", peer4, "dev", "peer0")
    ip(peer, "-6", "addr", "add", peer6 + "/64", "dev", "peer0", "nodad")
    ip(peer, "route", "add", "default", "via", router4.partition("/")[0])
    ip(peer, "-6", "route", "add", "default", "via", router6)


def server(stack, namespace):
    proc = stack.enter_context(process(in_netns(namespace, [sys.executable, "-u", "-c", SERVER])))
    assert proc.stdout.readline().strip() == "ready"


def client_command(namespace, address, port):
    return in_netns(namespace, [sys.executable, "-u", "-c", CLIENT, address, str(port)])


def can_connect(namespace, address, port):
    result = subprocess.run(
        client_command(namespace, address, port),
        input="family\n",
        capture_output=True,
        text=True,
        timeout=4,
    )
    return result.returncode == 0 and result.stdout.splitlines() == ["connected", "family"]


def exchange(proc, label):
    proc.stdin.write(label + "\n")
    proc.stdin.flush()
    return proc.stdout.readline().strip()


def packets(router, name):
    body = json.loads(nft(router, "-j", "list", "counter", *TABLE, name))
    return next(row["counter"]["packets"] for row in body["nftables"] if "counter" in row)


def passed(name, **data):
    print(json.dumps({"test": name, "status": "pass", **data}, ensure_ascii=False))


def run(stack):
    router = namespace(stack, router=True)
    by_mac, by_ip, normal, wan = (namespace(stack) for _ in range(4))
    connect(router, by_mac, "mac", "02:00:00:00:00:11", "192.0.2.1/30", "192.0.2.2/30", "2001:db8:1::1", "2001:db8:1::2")
    connect(router, by_ip, "ip", "02:00:00:00:00:12", "192.0.2.5/30", "192.0.2.6/30", "2001:db8:2::1", "2001:db8:2::2")
    connect(router, normal, "normal", "02:00:00:00:00:13", "192.0.2.9/30", "192.0.2.10/30", "2001:db8:3::1", "2001:db8:3::2")
    connect(router, wan, "wan", "02:00:00:00:00:14", "198.18.0.1/30", "198.18.0.2/30", "2001:db8:10::1", "2001:db8:10::2")
    server(stack, wan)
    server(stack, router)
    nft(router, "-c", "-f", "/lab/policy.nft")
    nft(router, "-f", "/lab/policy.nft")
    passed("nft_check_and_load")

    destinations = ["198.18.0.2", "2001:db8:10::2"]
    for address in destinations:
        assert can_connect(normal, address, 8080), address
        assert can_connect(normal, address, 8081), address
        assert not can_connect(by_mac, address, 8080), address
        assert not can_connect(by_ip, address, 8080), address
    passed("mac_ipv4_ipv6_and_ip_ipv4_ipv6_default_closed_normal_open")

    assert can_connect(by_mac, "192.0.2.1", 8081)
    assert can_connect(by_ip, "2001:db8:2::1", 8081)
    passed("router_local_services_unaffected")

    nft(router, "-f", "-", batch="add element inet family_lab open_devices { 0x01000000 timeout 30s, 0x02000000 timeout 30s }\n")
    for device in (by_mac, by_ip):
        for address in destinations:
            assert can_connect(device, address, 8080), address
            assert not can_connect(device, address, 8081), address
    passed("allowlist_ipv4_and_ipv6")

    before = packets(router, "proxy_redirected")
    assert can_connect(normal, destinations[0], 8082)
    assert not can_connect(by_mac, destinations[0], 8082)
    assert not can_connect(by_ip, destinations[0], 8082)
    redirects = packets(router, "proxy_redirected") - before
    assert redirects == 1, redirects
    passed("simulated_redirect_skips_managed_only", redirects=redirects)

    with process(client_command(by_mac, destinations[0], 8080)) as managed:
        with process(client_command(normal, destinations[0], 8080)) as ordinary:
            assert managed.stdout.readline().strip() == "connected"
            assert ordinary.stdout.readline().strip() == "connected"
            assert exchange(ordinary, "warmup") == "warmup"
            assert exchange(managed, "warmup") == "warmup"
            before_normal = packets(router, "normal_slow_path")
            before_managed = packets(router, "permitted")
            exchanges = 32
            for seq in range(exchanges):
                message = f"echo-{seq}"
                assert exchange(ordinary, message) == message
                assert exchange(managed, message) == message
            normal_delta = packets(router, "normal_slow_path") - before_normal
            managed_delta = packets(router, "permitted") - before_managed
            assert normal_delta < exchanges, normal_delta
            assert managed_delta >= exchanges, managed_delta
            passed("selective_software_offload", echo_exchanges=exchanges,
                   normal_slow_path_packets=normal_delta, managed_policy_packets=managed_delta)

            nft(router, "-f", "-", batch="delete element inet family_lab open_devices { 0x01000000 }\n")
            assert exchange(managed, "cutoff") == "blocked"
            assert exchange(ordinary, "still-open") == "still-open"
    passed("close_established_tcp_and_keep_normal_connection")

    before = packets(router, "blocked")
    start = time.monotonic()
    nft(router, "-f", "-", batch="add element inet family_lab open_devices { 0x01000000 timeout 2s }\n")
    assert can_connect(by_mac, destinations[1], 8080)
    time.sleep(max(0, start + 2.4 - time.monotonic()))
    assert not can_connect(by_mac, destinations[1], 8080)
    assert can_connect(by_ip, destinations[1], 8080)
    assert packets(router, "blocked") > before
    passed("kernel_timeout_and_per_device_independence", timeout_seconds=2)
    print(json.dumps({"counters": {name: packets(router, name) for name in
                                 ("permitted", "blocked", "normal_slow_path", "proxy_redirected")}}))


if __name__ == "__main__":
    with contextlib.ExitStack() as stack:
        run(stack)
