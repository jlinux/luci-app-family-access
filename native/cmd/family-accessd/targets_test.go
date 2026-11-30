package main

import (
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAttributedTargetRequiresExactConnection(t *testing.T) {
	snapshot := `{"connections":[{"metadata":{"network":"tcp","sourceIP":"192.0.2.2","destinationIP":"198.18.0.2","sourcePort":1101,"destinationPort":"443","host":"Video.Example."}},{"metadata":{"network":"tcp","sourceIP":"192.0.2.5","destinationIP":"198.18.0.2","sourcePort":"1101","destinationPort":"443","host":"different.example"}}]}`
	owners := map[string]string{"192.0.2.2": "fixture"}
	values, err := readConnectionDomains(strings.NewReader(snapshot), owners)
	if err != nil || len(values) != 1 {
		t.Fatalf("snapshot %v: %v", values, err)
	}
	line := "ipv4 2 tcp 6 120 ESTABLISHED src=192.0.2.2 dst=198.18.0.2 sport=%s dport=443 bytes=500 src=198.18.0.2 dst=192.0.2.2 sport=443 dport=%s bytes=1900\n"
	input := fmt.Sprintf(line, "1101", "1101") + fmt.Sprintf(line, "1102", "1102")
	prefixes := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	_, totals, err := collect(strings.NewReader(input), owners, prefixes, nil, owners, 50, domainEvidence{clash: values})
	if err != nil || len(totals) != 2 || totals[0].target != "video.example|198.18.0.2" || totals[1].target != "198.18.0.2" {
		t.Fatalf("attribution %v: %v", totals, err)
	}
}

func TestTargetRecordingAndPaginationBeyondLegacyLimit(t *testing.T) {
	p := testPaths(t)
	now := time.Date(2026, 11, 29, 16, 30, 0, 0, time.UTC)
	owners := map[string]string{"192.0.2.2": "fixture"}
	var input strings.Builder
	for i := 1; i <= 122; i++ {
		fmt.Fprintf(&input, "ipv4 2 tcp 6 120 ESTABLISHED src=192.0.2.2 dst=198.18.0.%d sport=1101 dport=443 bytes=500 src=198.18.0.%d dst=192.0.2.2 sport=443 dport=1101 bytes=1900\n", i, i)
	}
	saveFixture(t, p.conntrack, input.String())
	s := sampler{previousOwners: owners, controllerChecked: now}
	if err := s.sample(p, owners, nil, now, config{}, health{}); err != nil {
		t.Fatal(err)
	}
	details := s.days[0].Targets["fixture"]
	if len(details) != 122 || details["other"] != (usage{}) {
		t.Fatalf("detail rows %d, other %+v", len(details), details["other"])
	}
	details["login.video.example|198.18.0.1"] = usage{100, 200}
	details["api.video.example|198.18.0.2"] = usage{300, 400}
	details["other"] = usage{10, 30}
	if err := p.groupDomain(strings.NewReader(`{"domain":"login.video.example","group":"视频"}`)); err != nil {
		t.Fatal(err)
	}
	if err := p.groupDomain(strings.NewReader(`{"domain":"api.video.example","group":"视频"}`)); err != nil {
		t.Fatal(err)
	}
	var groups map[string]string
	if err := readJSON(filepath.Join(filepath.Dir(p.config), "groups.json"), &groups); err != nil {
		t.Fatal(err)
	}
	full := paginateTargets(details, nil, groups, 2, "", subscriptionIndex{}, nil)
	if full.Total != 125 || len(full.Rows) != 25 || len(full.Apps) != 1 || full.Apps[0].usage != (usage{400, 600}) {
		t.Fatalf("pagination result %+v", full)
	}
	filtered := paginateTargets(details, nil, groups, 0, "视频", subscriptionIndex{}, nil)
	if filtered.Total != 2 || filtered.Rows[0].Group != "视频" {
		t.Fatalf("search result %+v", filtered)
	}
}

func TestControllerConfigLimitsToLocalListener(t *testing.T) {
	config := controllerConfig(strings.NewReader("external-controller: '0.0.0.0:9090'\nsecret: fixture\n"))
	if config.port != "9090" || config.secret != "fixture" {
		t.Fatal("local listener was not parsed")
	}
	config = controllerConfig(strings.NewReader("external-controller: '192.0.2.4:9090'\n"))
	if config.port != "" {
		t.Fatal("unexpected external listener")
	}
}

func TestMissingProxyIPIsOnlyAUniqueTCPCandidate(t *testing.T) {
	const hint = `{"metadata":{"network":"tcp","sourceIP":"192.0.2.2","destinationIP":"","sourcePort":"1101","destinationPort":"443","host":"generic.example","sniffHost":"observed.example"}}`
	const conflicting = `{"metadata":{"network":"tcp","sourceIP":"192.0.2.2","destinationIP":"198.18.0.3","sourcePort":"1101","destinationPort":"443"}}`
	const template = "ipv4 2 %s 6 120 ESTABLISHED src=192.0.2.2 dst=%s sport=1101 dport=443 bytes=500 src=%s dst=192.0.2.2 sport=443 dport=1101 bytes=1900\n"
	flow := func(protocol, address string) string { return fmt.Sprintf(template, protocol, address, address) }
	owners := map[string]string{"192.0.2.2": "fixture"}
	for _, tc := range []struct {
		name, snapshot, flows, expected string
	}{
		{"unique", hint, flow("tcp", "198.18.0.2"), "?observed.example|198.18.0.2"},
		{"kernel collision", hint, flow("tcp", "198.18.0.2") + flow("tcp", "198.18.0.3"), "198.18.0.2"},
		{"proxy collision", hint + "," + conflicting, flow("tcp", "198.18.0.2"), "198.18.0.2"},
		{"UDP", strings.Replace(hint, "tcp", "udp", 1), flow("udp", "198.18.0.2"), "198.18.0.2"},
		{"different known destination", strings.Replace(hint, `"destinationIP":""`, `"destinationIP":"198.18.0.3"`, 1), flow("tcp", "198.18.0.2"), "198.18.0.2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			labels, err := readConnectionDomains(strings.NewReader(`{"connections":[`+tc.snapshot+`]}`), owners)
			if err != nil {
				t.Fatal(err)
			}
			_, totals, err := collect(strings.NewReader(tc.flows), owners, nil, nil, owners, 50, domainEvidence{clash: labels})
			if err != nil || len(totals) == 0 || totals[0].target != tc.expected {
				t.Fatalf("attribution %v: %v", totals, err)
			}
		})
	}

	page := paginateTargets(map[string]usage{"?observed.example|198.18.0.2": {Upload: 5, Download: 10}}, nil, map[string]string{"observed.example": "Video"}, 0, "observed", subscriptionIndex{}, nil)
	if page.Total != 1 || !page.Rows[0].Inferred || page.Rows[0].Group != "" || len(page.Apps) != 0 {
		t.Fatalf("candidate was treated as confirmed: %+v", page)
	}
}

func TestHistoricalDomainsEnrichOnlyBareTargets(t *testing.T) {
	p := testPaths(t)
	const id = "02:00:00:00:00:11"
	const peer = "203.0.113.23"
	const date = "2026-11-30"
	days := []day{
		{Date: date, Targets: map[string]map[string]usage{
			id:                  {peer: {Upload: 40}, "direct.example|" + peer: {Upload: 20}, "203.0.113.24": {Download: 10}},
			"02:00:00:00:00:22": {"~recent.example,archived.example|" + peer: {Upload: 1}},
		}},
	}
	if err := writeJSON(filepath.Join(p.runtime, "usage.json"), days, false); err != nil {
		t.Fatal(err)
	}
	if err := writeJSON(p.mappingPath(), domainMappings{
		"archived.example|" + peer:   {LastSeen: "2026-09-01", Sources: mappingConnection},
		"other.example|203.0.113.25": {LastSeen: date, Sources: mappingDNS},
	}, true); err != nil {
		t.Fatal(err)
	}
	result, err := p.targetDetails(strings.NewReader(fmt.Sprintf(
		`{"id":%q,"day":%q,"page":0,"query":"archived.example"}`, id, date)))
	if err != nil || len(result.Rows) != 1 {
		t.Fatalf("historical name search returned %+v, %v", result, err)
	}
	row := result.Rows[0]
	if row.Address != peer || row.Domain != "" || row.HistoryTotal != 3 || row.Group != "" || row.Upload != 40 ||
		row.History[0].Domain != "archived.example" || row.History[0].LastSeen != date ||
		row.History[0].Sources != mappingConnection|mappingDNS || len(result.Apps) != 0 ||
		result.Coverage.Unknown != (usage{Upload: 40, Download: 10}) {
		t.Fatalf("historical evidence changed confirmed records or coverage: %+v", result)
	}
	all, err := p.targetDetails(strings.NewReader(fmt.Sprintf(`{"id":%q,"day":%q}`, id, date)))
	if err != nil || len(all.Rows) != 3 || all.Rows[1].Domain != "direct.example" || len(all.Rows[1].History) != 0 ||
		all.Rows[2].Address != "203.0.113.24" || len(all.Rows[2].History) != 0 {
		t.Fatalf("unexpected enrichment: %+v, %v", all, err)
	}
}

func TestLastAccessFollowsIPTrafficAcrossSamples(t *testing.T) {
	p := testPaths(t)
	start := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	const device = "192.0.2.2"
	const oldIP = "198.51.100.10"
	const recentIP = "198.51.100.20"
	const legacyIP = "198.51.100.30"
	owners := map[string]string{device: device}
	var s sampler
	s.controllerChecked = start

	conntrack := func(oldBytes, recentBytes int) string {
		const line = "ipv4 2 tcp 6 120 ESTABLISHED src=%s dst=%s sport=1101 dport=443 bytes=%d src=%s dst=%s sport=443 dport=1101 bytes=1900\n"
		return fmt.Sprintf(line, device, oldIP, oldBytes, oldIP, device) +
			fmt.Sprintf(line, device, recentIP, recentBytes, recentIP, device)
	}
	sample := func(at time.Time, oldBytes, recentBytes int) {
		t.Helper()
		saveFixture(t, p.conntrack, conntrack(oldBytes, recentBytes))
		if err := s.sample(p, owners, nil, at, config{}, health{}); err != nil {
			t.Fatal(err)
		}
	}
	sample(start, 500, 50) // Startup baseline.
	first, latest := start.Add(metricsInterval), start.Add(2*metricsInterval)
	sample(first, 9500, 50)
	sample(latest, 9500, 55)
	sample(latest.Add(metricsInterval), 9500, 55) // Idle connections should not advance the timestamp.

	details := s.days[0].Targets[device]
	details["cdn.example|"+recentIP] = usage{Download: 20}
	details[legacyIP] = usage{Download: 25000}
	if err := s.checkpoint(p, latest); err != nil {
		t.Fatal(err)
	}
	var restarted sampler
	restarted.loadHistory(p, "")
	if err := p.publish("usage", restarted.days); err != nil {
		t.Fatal(err)
	}
	reply, err := p.targetDetails(strings.NewReader(fmt.Sprintf("{\"id\":%q,\"day\":%q}", device, start.Format(time.DateOnly))))
	if err != nil {
		t.Fatal(err)
	}
	if len(reply.Rows) != 4 {
		t.Fatalf("expected four rows: %+v", reply.Rows)
	}
	for _, row := range reply.Rows[:2] {
		if row.Address != recentIP || row.LastAccess != latest.Unix() {
			t.Errorf("expected the latest IP and timestamp on both rows: %+v", row)
		}
	}
	if row := reply.Rows[2]; row.Address != oldIP || row.LastAccess != first.Unix() {
		t.Errorf("expected older active IP after newest rows: %+v", row)
	}
	if row := reply.Rows[3]; row.Address != legacyIP || row.LastAccess != 0 {
		t.Errorf("expected legacy row with no timestamp: %+v", row)
	}
}
