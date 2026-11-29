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
	_, totals, err := collect(strings.NewReader(input), owners, prefixes, nil, owners, 50, values)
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
	if err := s.sample(p, owners, nil, now); err != nil {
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
	full := paginateTargets(details, groups, 2, "")
	if full.Total != 125 || len(full.Rows) != 25 || len(full.Apps) != 1 || full.Apps[0].usage != (usage{400, 600}) {
		t.Fatalf("pagination result %+v", full)
	}
	filtered := paginateTargets(details, groups, 0, "视频")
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
