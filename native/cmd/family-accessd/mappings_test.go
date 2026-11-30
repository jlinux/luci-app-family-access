package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMappingsOutliveTrafficHistory(t *testing.T) {
	p := testPaths(t)
	const device = "02:00:00:00:00:11"
	const other = "02:00:00:00:00:12"
	const address = "198.51.100.80"
	const old = "2026-10-01"
	const later = "2026-11-30"
	at := time.Date(2026, 11, 30, 19, 0, 0, 0, time.UTC)
	var archive mappingArchive
	archive.importHistory([]day{
		{Date: old, Targets: map[string]map[string]usage{
			device: {"video.example|" + address: {Upload: 15}, "?player.example|" + address: {Download: 70}},
			other:  {"~video.example|" + address: {Upload: 1}},
		}},
	})
	archive.observe("video.example", address, later, mappingDNS)
	archive.observe("edge.example", address, old, mappingDNS)
	// The old per-device files can outlive all traffic records.
	first := filepath.Join(filepath.Dir(p.config), "domains", device+".json")
	second := filepath.Join(filepath.Dir(p.config), "domains", other+".json")
	const edge = "edge.example|" + address
	if err := writeJSON(first, domainMappings{edge: {old, mappingConnection}}, true); err != nil {
		t.Fatal(err)
	}
	if err := writeJSON(second, domainMappings{edge: {old, mappingPortCandidate}}, true); err != nil {
		t.Fatal(err)
	}
	if err := archive.importDeviceMappings(p); err != nil {
		t.Fatal(err)
	}
	if err := archive.checkpoint(p, at); err != nil {
		t.Fatal(err)
	}

	// A new daemon only has today's traffic. Reimport and checkpoint must not truncate mappings.
	archive = mappingArchive{}
	archive.importHistory([]day{{Date: later, Targets: map[string]map[string]usage{device: {address: {Upload: 20}}}}})
	if err := archive.checkpoint(p, at.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	result, err := p.applyCall("mappings", strings.NewReader("{\"id\":\""+device+"\",\"query\":\""+address+"\"}"))
	if err != nil {
		t.Fatal(err)
	}
	page := result.(mappingPage)
	if page.Total != 3 || len(page.Rows) != 3 ||
		page.Rows[0] != (mappingRow{"video.example", address, domainMapping{later, mappingConnection | mappingDNS}}) ||
		page.Rows[1] != (mappingRow{"edge.example", address, domainMapping{old, mappingConnection | mappingDNS | mappingPortCandidate}}) ||
		page.Rows[2].Sources != mappingPortCandidate {
		t.Fatalf("archived mappings %+v", page)
	}
	encoded, err := json.Marshal(page.Rows[0])
	if err != nil || !strings.Contains(string(encoded), "\"last_seen\":\""+later+"\"") {
		t.Fatalf("mapping RPC payload %s, %v", encoded, err)
	}

	// Failed durable writes preserve pending mappings as well as the original file.
	path := p.mappingPath()
	saveFixture(t, path, "[broken")
	archive.observe("new.example", address, later, mappingDNS)
	if err := archive.checkpoint(p, at.Add(time.Hour)); err == nil || len(archive.pending) != 1 {
		t.Fatalf("lost a pending mapping on write failure, %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "[broken" {
		t.Fatalf("unreadable archive was overwritten with %s, %v", data, err)
	}
	if _, err := quarantine(path); err != nil {
		t.Fatal(err)
	}
	if err := archive.checkpoint(p, at.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if len(archive.pending) != 0 {
		t.Fatal("durably written mappings remained pending")
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal("expected persisted mapping file after retry")
	}
}
