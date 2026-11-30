"""Apply the production daemon's generated rules in isolated namespaces."""

import contextlib
import json
import subprocess
import time

from test_policy import can_connect, client_command, connect, exchange, host, in_netns, ip, namespace, nft, process, server


def run():
    with contextlib.ExitStack() as stack:
        router = namespace(stack, router=True)
        managed, ordinary, wan = (namespace(stack) for _ in range(3))
        connect(router, managed, "mac", "02:00:00:00:00:11", "192.0.2.1/30", "192.0.2.2/30",
                "2001:db8:1::1", "2001:db8:1::2")
        connect(router, ordinary, "normal", "02:00:00:00:00:13", "192.0.2.5/30", "192.0.2.6/30",
                "2001:db8:2::1", "2001:db8:2::2")
        connect(router, wan, "wan", "02:00:00:00:00:14", "198.18.0.1/30", "198.18.0.2/30",
                "2001:db8:10::1", "2001:db8:10::2")
        ip(router, "link", "set", "lab_mac", "address", "02:00:00:00:ff:01")
        ip(router, "link", "set", "lab_normal", "address", "02:00:00:00:ff:01")
        server(stack, wan)
        server(stack, router)
        server(stack, managed)
        nft(router, "add", "table", "inet", "existing_policy")
        # Use deterministic neighbors so link-local detection does not affect the test.
        for peer, router_dev, network, mac in (
            (managed, "lab_mac", "1", "02:00:00:00:00:11"),
            (ordinary, "lab_normal", "2", "02:00:00:00:00:13"),
            (wan, "lab_wan", "10", "02:00:00:00:00:14"),
        ):
            info = subprocess.check_output(in_netns(router, host("ip", "-j", "link", "show", router_dev)))
            router_mac = json.loads(info)[0]["address"]
            ip(router, "-6", "neigh", "replace", f"2001:db8:{network}::2", "lladdr", mac, "nud", "permanent", "dev", router_dev)
            ip(peer, "-6", "neigh", "replace", f"2001:db8:{network}::1", "lladdr", router_mac, "nud", "permanent", "dev", "peer0")

        for addr in ("198.18.0.2", "2001:db8:10::2"):
            assert can_connect(managed, addr, 8080), addr

        with process(client_command(managed, "198.18.0.2", 8080)) as connection:
            assert connection.stdout.readline().strip() == "connected"
            assert exchange(connection, "before") == "before"
            nft(router, "-c", "-f", "/generated/production.nft")
            nft(router, "-f", "/generated/production.nft")
            assert exchange(connection, "after") == "blocked"
        for addr in ("198.18.0.2", "2001:db8:10::2"):
            assert not can_connect(managed, addr, 8080), addr
            assert can_connect(ordinary, addr, 8080), addr

        assert can_connect(managed, "192.0.2.1", 8081)
        assert can_connect(managed, "2001:db8:1::1", 8081)
        nft(router, "list", "table", "inet", "existing_policy")
        nft(router, "-f", "-", batch="destroy table inet family_access\n")
        assert can_connect(managed, "198.18.0.2", 8080)
        nft(router, "-f", "/generated/production.nft")
        assert not can_connect(managed, "198.18.0.2", 8080)
        time.sleep(15)
        assert can_connect(managed, "198.18.0.2", 8080)
        nft(router, "list", "table", "inet", "existing_policy")
        verify_accelerated(stack, router, managed, ordinary, wan)
        if subprocess.run(["test", "-f", "/generated/window-guard.nft"]).returncode == 0:
            nft(router, "-c", "-f", "/generated/window-guard.nft")
            nft(router, "-f", "/generated/window-guard.nft")
            for addr in ("198.18.0.2", "2001:db8:10::2"):
                assert not can_connect(managed, addr, 8080), addr
                assert can_connect(ordinary, addr, 8080), addr
            assert can_connect(managed, "192.0.2.1", 8081)
            assert can_connect(managed, "198.18.0.2", 8082)
            assert not can_connect(wan, "192.0.2.2", 8081)
            nft(router, "delete", "table", "inet", "verified_acceleration")
            ip(router, "link", "set", "lab_wan", "name", "utun")
            try:
                for addr in ("198.18.0.2", "2001:db8:10::2"):
                    assert can_connect(managed, addr, 8080), addr
            finally:
                ip(router, "link", "set", "utun", "name", "lab_wan")
            print("List guard blocks new direct IPv4 and IPv6 with software offload active, and permits LAN, redirected and tunnel traffic")
        print(json.dumps({"status": "pass", "cases": [
            "actual_rules_nft_check", "managed_ipv4_ipv6", "ongoing_tcp", "ordinary_untouched",
            "router_services", "scoped_rollback", "kernel_expiry_after_process_loss",
            "active_software_offload", "fast_path_block", "unmanaged_connection", "proxy_redirect", "downlink_block",
        ]}))

def verify_accelerated(stack, router, managed, ordinary, wan):
    nft(router, "-f", "-", batch="""table inet verified_acceleration {
     counter slow {}
     flowtable fast { hook ingress priority 0; devices = { lab_mac, lab_normal, lab_wan }; }
     chain forward { type filter hook forward priority filter; policy accept;
      iifname "lab_mac" counter name slow
      meta l4proto { tcp, udp } flow offload @fast
     }
     chain proxy { type nat hook prerouting priority dstnat; policy accept;
      ip daddr 198.18.0.2 tcp dport 8082 redirect to :8081
     }
    }
    """)
    def slow():
        output = json.loads(nft(router, "-j", "list", "counter", "inet", "verified_acceleration", "slow"))
        return next(item["counter"]["packets"] for item in output["nftables"] if "counter" in item)

    direct = stack.enter_context(process(client_command(managed, "198.18.0.2", 8080)))
    normal = stack.enter_context(process(client_command(ordinary, "198.18.0.2", 8080)))
    proxy = stack.enter_context(process(client_command(managed, "198.18.0.2", 8082)))
    for connection in (direct, normal, proxy):
        assert connection.stdout.readline().strip() == "connected"
        assert exchange(connection, "warmup") == "warmup"
    before = slow()
    for seq in range(8):
        assert exchange(direct, str(seq)) == str(seq)
    assert slow() == before, "managed connection did not enter the software fast path"
    nft(router, "-c", "-f", "/generated/production.nft.netdev")
    nft(router, "-f", "/generated/production.nft.netdev")
    assert exchange(direct, "blocked-fast") == "blocked"
    assert exchange(proxy, "blocked-proxy") == "blocked"
    assert exchange(normal, "allowed") == "allowed"
    assert not can_connect(managed, "2001:db8:10::2", 8080)
    assert can_connect(managed, "192.0.2.1", 8081)
    assert can_connect(managed, "2001:db8:1::1", 8081)
    assert not can_connect(wan, "192.0.2.2", 8081), "unsolicited downlink should be cut"
    nft(router, "-f", "-", batch="destroy table netdev family_access\n")
    assert can_connect(wan, "192.0.2.2", 8081)
    assert can_connect(managed, "198.18.0.2", 8082)
    nft(router, "list", "table", "inet", "verified_acceleration")


if __name__ == "__main__":
    run()
