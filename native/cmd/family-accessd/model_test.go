package main

import (
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"
)

func TestOvernightAndRecordMode(t *testing.T) {
	rule := policy{ID: "02:00:00:00:00:11", Name: "test", Mode: "enforce",
		Windows: []window{{Days: []int{1}, Start: "22:00", End: "01:00"}}}
	if err := rule.validate(); err != nil {
		t.Fatal(err)
	}
	for _, item := range []struct {
		time   string
		denied bool
	}{{"2026-11-30T21:59:00Z", true}, {"2026-11-30T22:00:00Z", false}, {"2026-12-01T00:59:00Z", false}, {"2026-12-01T01:00:00Z", true}} {
		now, _ := time.Parse(time.RFC3339, item.time)
		if got := rule.denied(now); got != item.denied {
			t.Errorf("%s: got %v", item.time, got)
		}
	}
	rule.Mode, rule.Paused = "record", true
	if rule.denied(time.Now()) {
		t.Fatal("record mode applied pause")
	}
}

func TestBidirectionalDeltas(t *testing.T) {
	input := "ipv4 2 tcp 6 120 ESTABLISHED src=192.0.2.2 dst=198.18.0.2 sport=1101 dport=443 packets=5 bytes=500 src=198.18.0.2 dst=192.0.2.2 sport=443 dport=1101 packets=9 bytes=1900 [ASSURED] mark=0 use=1\n" +
		"ipv6 10 udp 17 80 src=2001:db8:10::2 dst=2001:db8:1::2 sport=46001 dport=5000 packets=1 bytes=300 src=2001:db8:1::2 dst=2001:db8:10::2 sport=5000 dport=46001 packets=1 bytes=70 mark=0 use=1\n"
	owners := map[string]string{"192.0.2.2": "child", "2001:db8:1::2": "child"}
	prefixes := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/30"), netip.MustParsePrefix("2001:db8:1::/64")}
	baseline, increment, err := collect(strings.NewReader(input), owners, prefixes, nil, nil, 50, domainEvidence{})
	if err != nil || len(baseline) != 2 || len(increment) != 0 {
		t.Fatalf("baseline: %v %v %v", baseline, increment, err)
	}
	later := strings.NewReplacer("bytes=500", "bytes=650", "bytes=1900", "bytes=2100", "bytes=300", "bytes=390", "bytes=70", "bytes=100").Replace(input)
	_, increment, err = collect(strings.NewReader(later), owners, prefixes, baseline, owners, 50, domainEvidence{})
	if err != nil || len(increment) != 2 ||
		increment[0] != (observedTraffic{"child", "198.18.0.2", "198.18.0.2", usage{150, 200}}) ||
		increment[1] != (observedTraffic{"child", "2001:db8:10::2", "2001:db8:10::2", usage{30, 90}}) {
		t.Fatalf("increments: %v %v", increment, err)
	}
}

func TestGeneratedRules(t *testing.T) {
	prefixes := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/28"), netip.MustParsePrefix("2001:db8:1::/64")}
	cfg := config{Devices: []policy{
		{ID: "02:00:00:00:00:11", Name: "managed", Mode: "enforce", Paused: true},
		{ID: "192.0.2.6", Name: "record", Mode: "record", Paused: true},
		{ID: "198.51.100.19", Name: "outside", Mode: "enforce", Paused: true},
	}}
	owners := map[string]string{"192.0.2.2": cfg.Devices[0].ID, "2001:db8:1::2": cfg.Devices[0].ID, "192.0.2.6": cfg.Devices[1].ID}
	rules, active := renderRules("lab_mac", prefixes, owners, cfg, time.Now())
	if len(active) != 1 || strings.Contains(rules, "192.0.2.6") || !strings.Contains(rules, "timeout 15s") {
		t.Fatal(rules)
	}
	if path := os.Getenv("FAMILY_ACCESS_TEST_RULES"); path != "" {
		if err := os.WriteFile(path, []byte(rules), 0600); err != nil {
			t.Fatal(err)
		}
		accelerated, _ := renderRules("br-lan", prefixes, owners, cfg, time.Now(),
			lanHooks{ports: []string{"lab_mac", "lab_normal"}, mac: "02:00:00:00:ff:01"})
		if err := os.WriteFile(path+".netdev", []byte(accelerated), 0600); err != nil {
			t.Fatal(err)
		}
	}
}
