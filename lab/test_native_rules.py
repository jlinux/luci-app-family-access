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
        server(stack, wan)
        server(stack, router)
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
        print(json.dumps({"status": "pass", "cases": [
            "actual_rules_nft_check", "managed_ipv4_ipv6", "ongoing_tcp", "ordinary_untouched",
            "router_services", "scoped_rollback", "kernel_expiry_after_process_loss",
        ]}))


if __name__ == "__main__":
    run()
