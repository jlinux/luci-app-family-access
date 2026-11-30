package main

import (
	"bufio"
	"container/list"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"
)

func TestDNSAnswers(t *testing.T) {
	// app.example. 30 IN CNAME edge.example.; edge.example. 60 IN A 192.0.2.100.
	// Another answer in the same datagram is unrelated to the query.
	packet, err := hex.DecodeString("00018180000100030000000003617070076578616d706c650000010001" +
		"c00c000500010000001e00070465646765c010" +
		"c029000100010000003c0004c0000264" +
		"036f6666c010000100010000003c0004c0000265")
	if err != nil {
		t.Fatal(err)
	}
	host, answers := dnsAnswers(packet)
	if host != "app.example" || len(answers) != 1 ||
		answers[0] != (dnsAnswer{netip.MustParseAddr("192.0.2.100"), 30 * time.Second}) {
		t.Fatalf("query %q, answers %v", host, answers)
	}
	for i := 0; i < len(packet); i++ {
		if _, answers := dnsAnswers(packet[:i]); len(answers) != 0 {
			t.Fatalf("accepted truncated packet at byte %d", i)
		}
	}
	packet[2] |= 2
	if _, answers := dnsAnswers(packet); len(answers) != 0 {
		t.Fatal("accepted the truncated DNS flag")
	}
}

func TestDNSTTLAndAmbiguity(t *testing.T) {
	now := time.Now()
	var entries dnsCandidates
	entries.add("video.example", now, now.Add(time.Minute))
	entries.add("images.example", now, now.Add(time.Second))
	if got := entries.label(now); got != "images.example,video.example" {
		t.Fatalf("shared IP candidates %q", got)
	}
	if got := entries.label(now.Add(time.Second)); got != "video.example" {
		t.Fatalf("remaining candidate %q", got)
	}
	if got := entries.label(now.Add(time.Minute)); got != "" {
		t.Fatalf("expired candidate %q", got)
	}
}

func TestDNSGraceAndCacheEviction(t *testing.T) {
	now := time.Now()
	var entries dnsCandidates
	entries.add("fresh.example", now, now.Add(time.Minute))
	entries.add("zero.example", now, now)
	if got := entries.labelWithin(now.Add(time.Second), dnsGrace); got != "fresh.example,zero.example" {
		t.Fatalf("zero TTL and valid evidence: %q", got)
	}
	if got := entries.labelWithin(now.Add(dnsGrace), dnsGrace); got != "fresh.example" {
		t.Fatalf("expired grace window: %q", got)
	}
	listener := dnsListener{cache: make(map[dnsKey]*list.Element)}
	for i := range maxDNSAddresses + 1 {
		ip := netip.AddrFrom4([4]byte{198, 18, byte(i >> 8), byte(i)})
		listener.remember(dnsKey{"device", ip}, "fixture.example", now, time.Second)
	}
	if len(listener.cache) != maxDNSAddresses || listener.evictions != 1 ||
		listener.candidate("device", netip.MustParseAddr("198.18.0.0"), now) != "" ||
		listener.candidate("device", netip.MustParseAddr("198.18.32.0"), now) != "fixture.example" {
		t.Fatal("full cache did not evict the oldest observation")
	}
	listener.update(nil, nil, config{Devices: []policy{{ID: "device"}}}, now.Add(time.Second+dnsGrace))
	if len(listener.cache) != 0 || listener.recent.Len() != 0 {
		t.Fatal("expired DNS entries were retained")
	}
}

func TestDNSAttributionFromNewFlows(t *testing.T) {
	const line = "ipv4 2 tcp 6 10 ESTABLISHED src=192.0.2.2 dst=198.51.100.80 sport=21000 dport=443 packets=1 bytes=100 src=198.51.100.80 dst=192.0.2.2 sport=443 dport=21000 packets=1 bytes=200"
	owners := map[string]string{"192.0.2.2": "child"}
	evidence := domainEvidence{dns: func(string, netip.Addr, time.Time) string {
		return "alpha.example,video.example"
	}}
	_, rows, err := collect(strings.NewReader(line), owners, nil, nil, owners, 5, evidence)
	if err != nil || len(rows) != 1 || rows[0].target != "~alpha.example,video.example|198.51.100.80" {
		t.Fatalf("new flow: %+v, %v", rows, err)
	}
	baseline, _, err := collect(strings.NewReader(line), owners, nil, nil, nil, 5, evidence)
	if err != nil {
		t.Fatal(err)
	}
	next := strings.Replace(line, "bytes=100", "bytes=150", 1)
	_, rows, err = collect(strings.NewReader(next), owners, nil, baseline, owners, 5, evidence)
	if err != nil || len(rows) != 1 || rows[0].target != "198.51.100.80" {
		t.Fatalf("preexisting flow: %+v, %v", rows, err)
	}
	page := paginateTargets(map[string]usage{
		"~alpha.example,video.example|198.51.100.80": {Upload: 100, Download: 200},
		"203.0.113.80": {Upload: 30, Download: 20},
	}, nil, map[string]string{"video.example": "Video"}, 0, "video", subscriptionIndex{}, nil)
	if len(page.Rows) != 1 || len(page.Rows[0].DNS) != 2 || len(page.Apps) != 0 ||
		page.Coverage.Candidate != (usage{100, 200}) || page.Coverage.Unknown != (usage{30, 20}) {
		t.Fatalf("page %+v", page)
	}
}

func TestDNSCaptureOnBridge(t *testing.T) {
	if os.Getenv("FAMILY_ACCESS_DNS_LAB") != "1" {
		t.Skip("requires isolated bridge and dnsmasq")
	}
	const managed = "02:00:00:00:00:11"
	iface, err := net.InterfaceByName("br-lan")
	if err != nil {
		t.Fatal(err)
	}
	s := sampler{}
	defer s.stopDNS()
	state := s.updateDNS(iface.Index, map[netip.Addr]bool{
		netip.MustParseAddr("192.0.2.1"):     true,
		netip.MustParseAddr("2001:db8:1::1"): true,
	}, map[string]string{"192.0.2.2": managed, "2001:db8:1::2": managed},
		config{Devices: []policy{{ID: managed}}}, time.Now())
	if state != "listening" {
		t.Fatal("failed to open the LAN packet socket")
	}
	fmt.Println("DNS_CAPTURE_READY")
	if _, err := bufio.NewReader(os.Stdin).ReadString('\n'); err != nil {
		t.Fatal(err)
	}
	want := map[netip.Addr]string{
		netip.MustParseAddr("198.51.100.80"):   "alpha.example,video.example",
		netip.MustParseAddr("2001:db8:100::1"): "video.example",
	}
	for ip, host := range want {
		if got := s.dns.candidate(managed, ip, time.Now()); got != host {
			t.Errorf("%s candidate %q, expected %q", ip, got, host)
		}
	}
	for _, ip := range []string{"198.51.100.81", "198.51.100.82"} {
		if got := s.dns.candidate(managed, netip.MustParseAddr(ip), time.Now()); got != "" {
			t.Errorf("unexpected candidate %q from an unmanaged device or another DNS server", got)
		}
	}
	now := time.Now()
	s.collectDNSMappings()
	p := testPaths(t)
	if err := s.mappings.checkpoint(p, now); err != nil {
		t.Fatal(err)
	}
	page, err := p.mappingDetails(strings.NewReader(`{}`))
	if err != nil || page.Total != 3 || page.Rows[0].Domain != "alpha.example" || page.Rows[0].Sources != mappingDNS {
		t.Fatalf("expected only managed DNS pairs in persistent history, got %+v, %v", page, err)
	}
}
