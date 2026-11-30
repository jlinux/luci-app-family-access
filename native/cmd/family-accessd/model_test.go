package main

import (
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestDeviceWindowsAndListAvailability(t *testing.T) {
	first := policy{ID: "192.0.2.2", Name: "first", Mode: "enforce", Windows: []window{
		{Days: []int{1}, Start: "20:00", End: "22:00", Action: "allow", Allow: []string{"education"}},
		{Days: []int{1}, Start: "22:00", End: "01:00", Action: "block"},
		{Days: []int{2}, Start: "01:00", End: "02:00", Action: "deny", Deny: []string{"games"}},
	}}
	second := policy{ID: "192.0.2.6", Name: "second", Mode: "enforce", Windows: []window{
		{Days: []int{1}, Start: "19:00", End: "23:00", Action: "deny", Deny: []string{"games"}},
	}}
	for _, rule := range []*policy{&first, &second} {
		if err := rule.validate(); err != nil {
			t.Fatal(err)
		}
	}
	overlap := first
	overlap.Windows = append(slices.Clone(first.Windows), window{Days: []int{2}, Start: "00:30", End: "01:30", Action: "open"})
	if err := overlap.validate(); err == nil {
		t.Fatal("overlapping overnight window accepted")
	}
	at := time.Date(2026, 11, 30, 21, 0, 0, 0, time.UTC)
	if next := first.scheduleAt(at); next.Action != "allow" || next.Switch != "2026-11-30T22:00:00Z" {
		t.Fatalf("incorrect active window: %+v", next)
	}
	if !first.denied(at.Add(2*time.Hour)) || first.denied(at.Add(4*time.Hour)) || !first.denied(at.Add(5*time.Hour)) {
		t.Fatal("incorrect overnight block, deny window or default denial")
	}
	cfg := config{Devices: []policy{first, second}, SharedCategoryDeny: []string{"video"}}
	owners := map[string]string{first.ID: first.ID, second.ID: second.ID, "2001:db8:1::2": first.ID}
	scheduled := categorySchedule(cfg, owners, at, func() map[string][]string {
		return map[string][]string{"category-games": {"DOMAIN,games.example"}}
	})
	if len(scheduled.active) != 1 || scheduled.active[0] != second.ID || scheduled.issues[first.ID] == "" ||
		strings.Contains(strings.Join(scheduled.rules, "\n"), "bilibili") {
		t.Fatalf("failed window affected another device or inherited global settings: %+v", scheduled)
	}
	status := health{CategoryActive: scheduled.active, ScheduleStatus: map[string]activeSchedule{}}
	confirmed, restricted := confirmWindowPolicies(cfg, scheduled, &status)
	if !restricted || !confirmed.Devices[0].Paused || confirmed.Devices[1].Paused || cfg.Devices[0].Paused {
		t.Fatalf("incorrect device isolation: %+v", confirmed.Devices)
	}
	status = health{CategoryActive: []string{first.ID, second.ID}, ScheduleStatus: map[string]activeSchedule{}}
	if restored, restricted := confirmWindowPolicies(cfg, categorySchedule(cfg, owners, at, nil), &status); restricted || restored.Devices[0].Paused {
		t.Fatal("device remained paused after its lists loaded")
	}
	cfg.categoryGuard = map[string]bool{first.ID: true}
	prefixes := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/30"), netip.MustParsePrefix("2001:db8:1::/64")}
	rules, _ := renderRules("lab_mac", prefixes, owners, cfg, at)
	if path := os.Getenv("FAMILY_ACCESS_TEST_WINDOW_GUARD"); path != "" {
		if err := os.WriteFile(path, []byte(rules), 0600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestLegacyScheduleMigrationPreview(t *testing.T) {
	p := testPaths(t)
	cfg := configState{config: config{Devices: []policy{
		{ID: "192.0.2.2", Name: "legacy", Mode: "record", Windows: []window{{Days: []int{1}, Start: "17:00", End: "23:00"}},
			Categories: &categoryPolicy{Allow: []string{"education"}, Deny: []string{"games"}, Addresses: []string{"192.0.2.2"}}},
	}, SharedCategoryDeny: []string{"video"}}}
	if err := p.writeConfig(cfg); err != nil {
		t.Fatal(err)
	}
	data, err := p.applyCall("status", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	preview := data.(map[string]any)["schedule_migration"].(map[string][]window)["192.0.2.2"]
	current, err := p.configData()
	if err != nil || len(preview) != 1 || preview[0].Action != "allow" ||
		!slices.Equal(preview[0].Allow, []string{"education"}) || !slices.Equal(preview[0].Deny, []string{"games", "video"}) ||
		current.Devices[0].hasWindowActions() || current.Devices[0].Categories == nil {
		t.Fatalf("unexpected migration or a changed legacy setting: %+v, %+v, %v", preview, current, err)
	}
}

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
		increment[0].target != "198.18.0.2" || increment[0].bytes != (usage{150, 200}) ||
		increment[1].target != "2001:db8:10::2" || increment[1].bytes != (usage{30, 90}) {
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
