"""Verify the daemon's packet socket against dnsmasq on an isolated LAN."""

import contextlib
import ipaddress
import socket
import struct
import subprocess
import sys
import time

from test_policy import in_netns, ip, namespace, process


def connect(router, client, port, mac, address4, address6):
    ip(router, "link", "add", port, "type", "veth", "peer", "name", "peer0")
    ip(router, "link", "set", "peer0", "netns", str(client))
    ip(router, "link", "set", port, "master", "br-lan")
    ip(router, "link", "set", port, "up")
    ip(client, "link", "set", "peer0", "address", mac, "up")
    ip(client, "addr", "add", address4 + "/24", "dev", "peer0")
    ip(client, "-6", "addr", "add", address6 + "/64", "dev", "peer0", "nodad")


def query(server, name, address):
    result = ipaddress.ip_address(address)
    qtype = 28 if result.version == 6 else 1
    encoded = b"".join(bytes([len(label)]) + label.encode("ascii") for label in name.split("."))
    request = struct.pack("!6H", 1234, 0x0100, 1, 0, 0, 0) + encoded + b"\0" + struct.pack("!2H", qtype, 1)
    transport = socket.AF_INET6 if ":" in server else socket.AF_INET
    with socket.socket(transport, socket.SOCK_DGRAM) as client:
        client.settimeout(3)
        client.connect((server, 53))
        client.send(request)
        response = client.recv(8192)
    assert response[:2] == request[:2] and response[2] & 0x80 and result.packed in response


def run():
    with contextlib.ExitStack() as stack:
        router, managed, ordinary = (namespace(stack) for _ in range(3))
        ip(router, "link", "add", "br-lan", "type", "bridge")
        ip(router, "link", "set", "br-lan", "up")
        ip(router, "addr", "add", "192.0.2.1/24", "dev", "br-lan")
        ip(router, "-6", "addr", "add", "2001:db8:1::1/64", "dev", "br-lan", "nodad")
        connect(router, managed, "managed", "02:00:00:00:00:11", "192.0.2.2", "2001:db8:1::2")
        connect(router, ordinary, "ordinary", "02:00:00:00:00:12", "192.0.2.3", "2001:db8:1::3")
        router_dns = [
            "--host-record=video.example,alpha.example,198.51.100.80,2001:db8:100::1,60",
            "--host-record=ordinary.example,198.51.100.81,60",
        ]
        other_dns = ["--host-record=other.example,198.51.100.82,60"]
        for node, options in ((router, router_dns), (ordinary, other_dns)):
            dnsmasq = ["chroot", "/openwrt", "/usr/sbin/dnsmasq", "--keep-in-foreground",
                       "--conf-file=/dev/null", "--no-resolv", "--user=root", "--pid-file=", *options]
            stack.enter_context(process(in_netns(node, dnsmasq)))
        test = stack.enter_context(process(in_netns(router, [
            "env", "FAMILY_ACCESS_DNS_LAB=1", "/capture.test", "-test.v", "-test.run", "^TestDNSCaptureOnBridge$", "-test.timeout", "15s",
        ])))
        assert test.stdout.readline().strip() == "=== RUN   TestDNSCaptureOnBridge"
        assert test.stdout.readline().strip() == "DNS_CAPTURE_READY"
        for client, resolver, name, expected in (
            (managed, "192.0.2.1", "video.example", "198.51.100.80"),
            (managed, "192.0.2.1", "alpha.example", "198.51.100.80"),
            (managed, "2001:db8:1::1", "video.example", "2001:db8:100::1"),
            (ordinary, "192.0.2.1", "ordinary.example", "198.51.100.81"),
            (managed, "192.0.2.3", "other.example", "198.51.100.82"),
        ):
            subprocess.run(in_netns(client, [sys.executable, "/lab/test_dns_capture.py", resolver, name, expected]),
                           check=True, timeout=5)
        time.sleep(0.1)
        stdout, _ = test.communicate("\n", timeout=8)
        print(stdout, end="")
        assert test.returncode == 0
        print("Bridge DNS capture passed with IPv4, IPv6, shared IP ambiguity and unmanaged traffic")


if __name__ == "__main__":
    if len(sys.argv) > 1:
        query(*sys.argv[1:])
    else:
        run()
