package main

import (
	"net/netip"
	"strings"
	"testing"
)

func TestListGuardChecksFW4BeforeReleasingDevice(t *testing.T) {
	const fw4 = `{"nftables":[{"chain":{"name":"forward","hook":"forward","prio":0}},{"rule":{"chain":"forward","expr":[{"flow":{"op":"add","flowtable":"@ft"}}]}}]}`
	software := lanFlowtable{Family: "inet", Table: "fw4", Name: "ft", Devices: []string{"lan", "wan"}}
	if err := validateWindowOffload([]lanFlowtable{software}, []byte(fw4)); err != nil {
		t.Fatal(err)
	}
	early := strings.Replace(fw4, `"prio":0`, `"prio":-10`, 1)
	alternate := strings.Replace(fw4, `"chain":"forward"`, `"chain":"alternate"`, 1)
	for _, input := range []string{early, alternate} {
		if err := validateWindowOffload([]lanFlowtable{software}, []byte(input)); err == nil {
			t.Fatalf("accepted unverified flow add path: %s", input)
		}
	}
	for _, unsupported := range []lanFlowtable{
		{Family: "inet", Table: "fw4", Name: "ft", Flags: []string{"offload"}},
		{Family: "inet", Table: "fw4", Name: "ft", Devices: []string{"lan", "utun"}},
	} {
		if err := validateWindowOffload([]lanFlowtable{unsupported}, []byte(fw4)); err == nil {
			t.Fatalf("accepted unverified flowtable: %+v", unsupported)
		}
	}
}

func TestExistingOffloadHoldsOnlyItsDevice(t *testing.T) {
	const sample = `ipv4 2 tcp 6 src=192.0.2.10 dst=198.51.100.5 src=198.51.100.5 dst=198.51.100.1 [OFFLOAD]
ipv4 2 tcp 6 src=198.51.100.5 dst=198.51.100.1 src=192.0.2.10 dst=198.51.100.5 [OFFLOAD]
ipv4 2 tcp 6 src=192.0.2.20 dst=198.51.100.5 src=198.51.100.5 dst=192.0.2.20 [ASSURED]
ipv4 2 tcp 6 src=192.0.2.20 dst=192.0.2.15 src=192.0.2.15 dst=192.0.2.20 [OFFLOAD]
ipv6 10 udp 17 src=2001:db8:1::10 dst=2001:db8:2::5 src=2001:db8:2::5 dst=2001:db8:1::10 [OFFLOAD]`
	owners := map[string]string{"192.0.2.10": "one", "2001:db8:1::10": "one", "192.0.2.20": "two"}
	prefixes := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8:1::/64")}
	pending, err := offloadedWindowDevices(strings.NewReader(sample), owners, prefixes)
	if err != nil || len(pending) != 1 || !pending["one"] {
		t.Fatalf("wrong devices held: %v, %v", pending, err)
	}
	pending, err = offloadedWindowDevices(strings.NewReader(""), owners, prefixes)
	if err != nil || len(pending) != 0 {
		t.Fatalf("devices still held after drain: %v, %v", pending, err)
	}
}
