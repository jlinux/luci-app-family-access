package main

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testPaths(t *testing.T) paths {
	dir := t.TempDir()
	return paths{
		config:    filepath.Join(dir, "settings.json"),
		usage:     filepath.Join(dir, "usage.json"),
		runtime:   filepath.Join(dir, "run"),
		conntrack: filepath.Join(dir, "conntrack"),
	}
}

func saveFixture(t *testing.T, path, value string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(value), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestRouterTimezoneAndLocalDate(t *testing.T) {
	at := time.Date(2026, 11, 29, 16, 30, 0, 0, time.UTC)
	rule := policy{Mode: "enforce", Windows: []window{{Days: []int{1}, Start: "00:00", End: "01:00"}}}
	location := routerLocation("", "CST-8")
	if location == nil || rule.denied(at.In(location)) || at.In(location).Format(time.DateOnly) != "2026-11-30" {
		t.Fatal("fixed offset must be shared by schedules and local dates")
	}
	denver := routerLocation("America/Denver", "MST7MDT,M3.2.0,M11.1.0")
	for _, tc := range []struct {
		month  time.Month
		offset int
	}{{time.January, -7}, {time.July, -6}} {
		_, offset := time.Date(2026, tc.month, 8, 12, 0, 0, 0, time.UTC).In(denver).Zone()
		if offset != tc.offset*3600 {
			t.Fatalf("wrong daylight saving offset: %d", offset)
		}
	}
	if routerLocation("", "MST7MDT,M3.2.0,M11.1.0") != nil || routerLocation("", "CST-8:99") != nil {
		t.Fatal("unknown rules must not silently authorize enforcement")
	}
}

func TestSaveKeepsExistingEnforceAndAllowsConfigRepair(t *testing.T) {
	p := testPaths(t)
	const first = "02:00:00:00:00:11"
	const second = "02:00:00:00:00:22"
	saveFixture(t, p.config, `{"devices":[{"id":"`+first+`","name":"before","mode":"enforce","paused":true},"bad",{"id":"`+second+`","name":"other","mode":"record"}]}`)
	change := func(rule policy) error {
		data, _ := json.Marshal(rule)
		request, _ := json.Marshal(map[string]any{"rule": string(data)})
		_, err := p.applyCall("change", strings.NewReader(string(request)))
		return err
	}
	if err := change(policy{ID: first, Name: strings.Repeat("设", 120), Mode: "enforce", Paused: true}); err != nil {
		t.Fatal(err)
	}
	if err := change(policy{ID: second, Name: "other", Mode: "enforce", Paused: true}); err == nil {
		t.Fatal("an unavailable service accepted new enforcement")
	}
	cfg, err := p.configData()
	if err != nil || cfg.Devices[0].Mode != "enforce" || len(cfg.Invalid) != 1 {
		t.Fatalf("bad preserved config: %+v %v", cfg, err)
	}
	if err := p.repairConfig(cfg, "stale", 0); err == nil {
		t.Fatal("stale repair unexpectedly accepted")
	}
	if err := p.repairConfig(cfg, cfg.Revision, 0); err != nil {
		t.Fatal(err)
	}
	saveFixture(t, p.config, `{"devices":[`)
	status, err := p.applyCall("status", strings.NewReader(""))
	if err != nil || status.(map[string]any)["config_issue"] == "" {
		t.Fatalf("broken config prevents status: %v %v", status, err)
	}
	cfg, _ = p.configData()
	if err := p.repairConfig(cfg, cfg.Revision, -1); err != nil {
		t.Fatal(err)
	}
	backups, _ := filepath.Glob(p.config + ".corrupt-*")
	if len(backups) != 1 {
		t.Fatal("missing backup")
	}
	cfg, err = p.configData()
	if err != nil || len(cfg.Devices) != 0 {
		t.Fatalf("reset failed: %+v %v", cfg, err)
	}
}

func TestDeviceNoteRoundTripAndLegacyUpdates(t *testing.T) {
	p := testPaths(t)
	rule := map[string]any{"id": "02:00:00:00:00:99", "name": "fixture", "mode": "record"}
	save := func() error {
		data, _ := json.Marshal(rule)
		request, _ := json.Marshal(map[string]any{"rule": string(data)})
		_, err := p.applyCall("change", strings.NewReader(string(request)))
		return err
	}
	expect := func(note string) {
		t.Helper()
		reply, err := p.applyCall("status", strings.NewReader(""))
		if err != nil {
			t.Fatal(err)
		}
		policies := reply.(map[string]any)["policies"].([]policy)
		if len(policies) != 1 || policies[0].Note != note || policies[0].Mode != "record" {
			t.Fatalf("unexpected saved policy: %+v", policies)
		}
	}
	rule["note"] = "  测试设备 <笔记本>  "
	if err := save(); err != nil {
		t.Fatal(err)
	}
	expect("测试设备 <笔记本>")
	delete(rule, "note")
	rule["name"] = "renamed"
	if err := save(); err != nil {
		t.Fatal(err)
	}
	expect("测试设备 <笔记本>")
	rule["note"] = strings.Repeat("注", 241)
	if err := save(); err == nil {
		t.Fatal("accepted an overlong note")
	}
	expect("测试设备 <笔记本>")
	rule["note"] = ""
	if err := save(); err != nil {
		t.Fatal(err)
	}
	expect("")
}

func TestCorruptHistoryAndLegacyMigration(t *testing.T) {
	p := testPaths(t)
	s := sampler{}
	saveFixture(t, p.usage, `[broken`)
	s.loadHistory(p, "")
	backups, _ := filepath.Glob(p.usage + ".corrupt-*")
	if len(backups) != 1 || s.historyIssue == "" || s.storageBlocked {
		t.Fatalf("history recovery failed: %+v", s)
	}
	old := filepath.Join(filepath.Dir(p.usage), "legacy.json")
	saveFixture(t, old, `[{"date":"2026-11-29","devices":{"device":{"upload":50,"download":60}}}]`)
	s = sampler{}
	s.loadHistory(p, old)
	if err := s.checkpoint(p, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(old + ".migrated"); err != nil {
		t.Fatal(err)
	}
	var migrated []day
	if err := readJSON(p.historySummaryPath(), &migrated); err != nil || len(migrated) != 1 || migrated[0].Devices["device"].Download != 60 {
		t.Fatalf("migration: %+v %v", migrated, err)
	}
}

func TestOwnershipChangeEstablishesNewBaseline(t *testing.T) {
	const start = "ipv4 2 tcp 6 120 ESTABLISHED src=192.0.2.2 dst=198.18.0.2 sport=1101 dport=443 bytes=500 src=198.18.0.2 dst=192.0.2.2 sport=443 dport=1101 bytes=1900"
	prefixes := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	original := map[string]string{"192.0.2.2": "first"}
	current := map[string]string{"192.0.2.2": "second"}
	baseline, _, err := collect(strings.NewReader(start), original, prefixes, nil, nil, 50, domainEvidence{})
	if err != nil {
		t.Fatal(err)
	}
	for _, prior := range []map[string]string{original, {"192.0.2.5": "second"}} {
		_, changes, err := collect(strings.NewReader(start), current, prefixes, baseline, prior, 50, domainEvidence{})
		if err != nil || len(changes) > 0 {
			t.Fatalf("wrongly counted old flow: %+v %v", changes, err)
		}
	}
	freshFlow := strings.ReplaceAll(start, "1101", "1102")
	_, changes, err := collect(strings.NewReader(freshFlow), original, prefixes, baseline, original, 50, domainEvidence{})
	if err != nil || len(changes) != 1 || changes[0].bytes != (usage{500, 1900}) {
		t.Fatalf("new flow for established owner: %+v %v", changes, err)
	}
}

func TestCommandOutputKeepsJSONSeparate(t *testing.T) {
	data, err := commandOutput("sh", "-c", `printf 'warning\n' >&2; printf '{"ok":true}\n'`)
	if err != nil || !json.Valid(data) {
		t.Fatalf("mixed command streams: %s %v", data, err)
	}
}

func TestSplitHistoryMigrationAndSelectedDay(t *testing.T) {
	p := testPaths(t)
	const id = "02:00:00:00:00:99"
	const first = "2026-11-29"
	const second = "2026-11-30"
	saveFixture(t, p.usage, `[{"date":"`+first+`","devices":{"`+id+`":{"upload":13,"download":34}},
		"targets":{"`+id+`":{"192.0.2.10":{"upload":8,"download":20},"192.0.2.20":{"upload":5,"download":14}}},
		"last_access":{"`+id+`":{"192.0.2.10":100,"192.0.2.20":200}}},
		{"date":"`+second+`","devices":{"`+id+`":{"upload":3,"download":5}}}]`)
	var s sampler
	s.loadHistory(p, "")
	if err := s.checkpoint(p, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := s.publishHistory(p); err != nil {
		t.Fatal(err)
	}
	saveFixture(t, dayPath(p.runtime, second), `{broken`)
	request := `{"id":"` + id + `","day":"` + first + `"}`
	page, err := p.targetDetails(strings.NewReader(request))
	if err != nil || len(page.Rows) != 2 ||
		page.Rows[0].Address != "192.0.2.20" || page.Rows[0].Download != 14 {
		t.Fatalf("selected day or last-access ordering failed: %+v, %v", page, err)
	}
	var summary []day
	if err := readJSON(p.historySummaryPath(), &summary); err != nil ||
		len(summary) != 2 || summary[0].Targets != nil || summary[0].Devices[id] != (usage{13, 34}) {
		t.Fatalf("invalid compact summary: %+v, %v", summary, err)
	}
	var legacy []day
	if err := readJSON(p.usage, &legacy); err != nil || len(legacy[0].Targets[id]) != 2 {
		t.Fatal("upgrade discarded the original daily records")
	}
	saveFixture(t, dayPath(filepath.Dir(p.usage), "2026-12-01"), `{"date":"2026-12-01","devices":{}}`)
	var restored sampler
	restored.loadHistory(p, "")
	if len(restored.days) != 3 || restored.days[2].Date != "2026-12-01" || len(restored.days[0].Targets[id]) != 2 {
		t.Fatalf("daily checkpoint restart recovery failed: %+v", restored.days)
	}
}
