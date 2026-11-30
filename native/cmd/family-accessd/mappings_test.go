package main

import (
	"encoding/json"
	"fmt"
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
	archive.legacyHistory = []day{
		{Date: old, Targets: map[string]map[string]usage{
			device: {"video.example|" + address: {Upload: 15}, "?player.example|" + address: {Download: 70}},
			other:  {"~video.example|" + address: {Upload: 1}},
		}},
	}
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

	// Failed durable writes preserve both the pending mappings and the indexed history.
	locked, err := p.openMappingDB(true)
	if err != nil {
		t.Fatal(err)
	}
	archive.observe("new.example", address, later, mappingDNS)
	writeErr := archive.checkpoint(p, at.Add(2*time.Hour))
	locked.Close()
	if writeErr == nil || len(archive.pending) != 1 {
		t.Fatalf("lost a pending mapping on write failure, %v", writeErr)
	}
	page, err = p.mappingDetails(strings.NewReader(`{}`))
	if err != nil || page.Total != 3 {
		t.Fatalf("archive changed after failed write: %+v, %v", page, err)
	}
	if err := archive.checkpoint(p, at.Add(3*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if len(archive.pending) != 0 {
		t.Fatal("durably written mappings remained pending")
	}
	page, err = p.mappingDetails(strings.NewReader(`{"query":"new.example"}`))
	if err != nil || page.Total != 1 {
		t.Fatalf("mapping missing after retry: %+v, %v", page, err)
	}
}

func TestMappingExportAndClear(t *testing.T) {
	p := testPaths(t)
	const date = "2026-11-30"
	const address = "198.51.100.80"
	if err := writeJSON(p.mappingPath(), domainMappings{"legacy.example|" + address: {date, mappingDNS}}, true); err != nil {
		t.Fatal(err)
	}
	var archive mappingArchive
	now := time.Now()
	for i := range 100 {
		archive.observe(fmt.Sprintf("host-%03d.example", i), address, date, mappingConnection)
	}
	if err := archive.checkpoint(p, now); err != nil {
		t.Fatal(err)
	}
	raw, err := p.exportMappings(strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	first := raw.(map[string]any)
	if len(first["rows"].([]mappingRow)) != 100 || first["next"] == "" {
		t.Fatalf("export did not paginate")
	}
	request, _ := json.Marshal(map[string]any{"after": first["next"]})
	raw, err = p.exportMappings(strings.NewReader(string(request)))
	if err != nil {
		t.Fatal(err)
	}
	second := raw.(map[string]any)
	if rows := second["rows"].([]mappingRow); len(rows) != 1 || rows[0].Domain != "legacy.example" || second["next"] != "" {
		t.Fatalf("export missed the migrated mapping: %+v", second)
	}
	archive.observe("same.example", address, date, mappingDNS)
	if _, err := p.clearMappings(); err != nil {
		t.Fatal(err)
	}
	archive.observe("same.example", address, date, mappingConnection)
	if err := archive.checkpoint(p, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	restarted := mappingArchive{legacyHistory: []day{{Date: date, Targets: map[string]map[string]usage{
		"device": {"legacy.example|" + address: {Upload: 50}},
	}}}}
	if err := restarted.checkpoint(p, now.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	page, err := p.mappingDetails(strings.NewReader(`{}`))
	if err != nil || page.Total != 1 || page.Rows[0].Sources != mappingConnection {
		t.Fatalf("cleared observations resurfaced: %+v, %v", page, err)
	}
}
