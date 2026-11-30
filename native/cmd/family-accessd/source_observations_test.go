package main

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func TestObservedSourcesGroupAndKeepConfidence(t *testing.T) {
	id := "192.0.2.15"
	observer := sampler{sourceFlows: map[string]string{}}
	record := policy{ID: id, Mode: "record", ObserveSources: true}
	entry := day{Date: "2026-11-30"}
	classifier := sourceClassifier{
		groups: map[string]string{"one.media.example": "示例服务", "two.media.example": "示例服务", "cdn.foo.github.io": "示例服务", "cdn.bar.github.io": "示例服务"},
		cache:  map[string]sourceClassification{},
	}
	now := time.Date(2026, 11, 30, 19, 0, 0, 0, time.UTC)
	for i, event := range []observedTraffic{
		{id, "one.media.example|198.51.100.1", "198.51.100.1", usage{Download: 10}, "a", true},
		{id, "one.media.example|198.51.100.1", "198.51.100.1", usage{Download: 20}, "a", true},
		{id, "two.media.example|198.51.100.2", "198.51.100.2", usage{Download: 30}, "b", true},
		{id, "~two.media.example|198.51.100.2", "198.51.100.2", usage{Download: 40}, "c", false},
		{id, "~cdn.foo.github.io,cdn.bar.github.io|198.51.100.3", "198.51.100.3", usage{Download: 50}, "d", false},
		{id, "cdn.foo.github.io|198.51.100.3", "198.51.100.3", usage{Download: 60}, "e", true},
		{id, "cdn.bar.github.io|198.51.100.3", "198.51.100.3", usage{Download: 70}, "f", true},
	} {
		observer.addSourceDownload(&entry, record, health{}, classifier, event, now.Add(time.Duration(i)*time.Second))
	}
	rows := entry.Sources[id]
	group := rows["site:media.example"]
	if group == nil || group.Connections != 3 || group.Download != 100 || len(group.Domains) != 2 || len(group.IPs) != 2 ||
		group.ProxyDownload != 60 || !slices.Equal(group.Candidates, []string{"two.media.example"}) || !slices.Equal(group.Services, []string{"示例服务"}) {
		t.Fatalf("unexpected group: %+v", group)
	}
	dns := rows["ip:198.51.100.3"]
	if dns == nil || len(dns.Domains) != 0 || len(dns.Candidates) != 2 || dns.Connections != 1 {
		t.Fatalf("candidate promoted or counted incorrectly: %+v", dns)
	}
	if len(rows) != 4 || rows["site:foo.github.io"] == nil || rows["site:bar.github.io"] == nil {
		t.Fatalf("different sites collapsed: %+v", rows)
	}
}

func TestLegacySourceRowsGroupWithoutDuplicatingTraffic(t *testing.T) {
	stored := map[string]*sourceObservation{
		"app:Single": {Name: "Single", Domains: []string{"cdn.media.example"}, First: 2, Last: 7, Connections: 2,
			Download: 20, AllowListed: 10, Uncovered: 10, ProxyDownload: 20, Video: true},
		"app:Multiple": {Name: "Multiple", Domains: []string{"cdn.media.example", "other.example"}, Download: 40},
		"domain:old.media.example": {Name: "old.media.example", Domains: []string{"old.media.example"}, First: 1, Last: 4, Connections: 1,
			Download: 15, Uncovered: 5, DenyListed: 10, ProxyDownload: 15},
		"ip:198.51.100.1": {Name: "198.51.100.1", Candidates: []string{"maybe.media.example"}, First: 3, Last: 10, Connections: 1,
			Download: 10, Uncertain: 10},
		"site:media.example": {Name: "media.example", Domains: []string{"cdn.media.example"}, First: 4, Last: 9, Connections: 2,
			Download: 50, AllowListed: 50, ProxyDownload: 50},
	}
	rows := groupSourceRows(stored)
	site := rows["site:media.example"]
	if len(rows) != 2 || rows["app:Multiple"] == nil || rows["app:Multiple"].Download != 40 ||
		site == nil || site.First != 1 || site.Last != 10 || site.Connections != 6 || site.Download != 95 ||
		site.AllowListed != 60 || site.Uncovered != 15 || site.DenyListed != 10 || site.Uncertain != 10 || site.ProxyDownload != 85 ||
		!site.Video || len(site.Domains) != 2 || !slices.Equal(site.Candidates, []string{"maybe.media.example"}) ||
		!slices.Equal(site.Services, []string{"Single"}) || stored["site:media.example"].Download != 50 {
		t.Fatalf("incorrect source totals or evidence: %+v", site)
	}
}

func TestLocalCategoryPreviewAndExecution(t *testing.T) {
	p := testPaths(t)
	date := "2026-11-30"
	source := "192.0.2.15"
	other := "192.0.2.16"
	cfg := configState{config: config{Devices: []policy{
		{ID: source, Name: "One", Mode: "record", ObserveSources: true},
		{ID: other, Name: "Two", Mode: "record", Categories: &categoryPolicy{Deny: []string{"video"}}},
	}}}
	if err := p.writeConfig(cfg); err != nil {
		t.Fatal(err)
	}
	entry := day{Date: date, Sources: map[string]map[string]*sourceObservation{
		source: {"domain:media.example": {Domains: []string{"media.example"}, Candidates: []string{"candidate.example"}}},
	}}
	if err := writeJSON(dayPath(p.runtime, date), entry, false); err != nil {
		t.Fatal(err)
	}
	request := `{"device":"192.0.2.15","day":"2026-11-30","category":"video","domain":"media.example","action":"allow"}`
	data, err := p.applyCall("category_preview", strings.NewReader(request))
	if err != nil {
		t.Fatal(err)
	}
	preview := data.(map[string]any)
	affected := preview["affected"].([]categoryImpact)
	if len(affected) != 2 || !affected[0].FirstAllowed || affected[1].List != "deny" {
		t.Fatalf("unexpected impact: %+v", affected)
	}
	full := request[:len(request)-1] + `,"revision":"` + preview["revision"].(string) + `"}`
	if _, err := p.applyCall("category_edit", strings.NewReader(full)); err != nil {
		t.Fatal(err)
	}
	if _, err := p.applyCall("category_edit", strings.NewReader(full)); err == nil {
		t.Fatal("stale revision accepted")
	}
	if _, err := p.applyCall("category_preview", strings.NewReader(strings.ReplaceAll(request, "media.example", "candidate.example"))); err == nil {
		t.Fatal("unconfirmed domain accepted")
	}
	got, err := p.configData()
	if err != nil || !got.Devices[0].ObserveSources || len(got.Invalid) != 0 {
		t.Fatalf("configuration did not round-trip: %+v %v", got, err)
	}
	for i := range got.Devices {
		rule := &got.Devices[i]
		rule.Mode = "enforce"
		rule.Windows = []window{{Days: []int{1}, Start: "18:00", End: "22:00"}}
	}
	now := time.Date(2026, 11, 30, 19, 0, 0, 0, time.UTC)
	scheduled := categorySchedule(got.config, map[string]string{source: source, other: other}, now, nil)
	if len(scheduled.rules) != 2 || !strings.Contains(scheduled.rules[0], "NOT,") ||
		!strings.Contains(scheduled.rules[0], "DOMAIN,media.example") || !strings.Contains(scheduled.rules[1], "DOMAIN,media.example") {
		t.Fatalf("domain missing from effective policy: %+v", scheduled)
	}
	create := `{"device":"192.0.2.15","day":"2026-11-30","name":"Custom media","domain":"media.example","action":"deny"}`
	newPreview, err := p.applyCall("category_preview", strings.NewReader(create))
	if err != nil {
		t.Fatal(err)
	}
	create = create[:len(create)-1] + `,"revision":"` + newPreview.(map[string]any)["revision"].(string) + `"}`
	if _, err := p.applyCall("category_edit", strings.NewReader(create)); err != nil {
		t.Fatal(err)
	}
	got, err = p.configData()
	if err != nil || len(got.Devices[0].Categories.Deny) != 1 || !categoryExists(got.Devices[0].Categories.Deny[0], got.LocalCategories) {
		t.Fatalf("custom category missing: %+v %v", got, err)
	}
}

func TestObservedDomainSiteScope(t *testing.T) {
	p := testPaths(t)
	id, date, host := "192.0.2.15", "2026-11-30", "4b19a02d-9.sjxydc.com"
	initial := configState{config: config{Devices: []policy{{ID: id, Name: "Fixture", Mode: "record"}}}}
	if err := p.writeConfig(initial); err != nil {
		t.Fatal(err)
	}
	entry := day{Date: date, Sources: map[string]map[string]*sourceObservation{
		id: {"domain:" + host: {Domains: []string{host}, Uncovered: 1}},
	}}
	if err := writeJSON(dayPath(p.runtime, date), entry, false); err != nil {
		t.Fatal(err)
	}
	data, err := p.applyCall("observed_sources", strings.NewReader(`{"id":"192.0.2.15","day":"2026-11-30"}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := data.(map[string]any)["rows"].([]*sourceObservation)[0].SiteDomains[host]; got != "sjxydc.com" {
		t.Fatalf("site domain = %q", got)
	}
	req := `{"device":"192.0.2.15","day":"2026-11-30","category":"video","domain":"4b19a02d-9.sjxydc.com","suffix":true}`
	data, err = p.applyCall("category_preview", strings.NewReader(req))
	if err != nil {
		t.Fatal(err)
	}
	preview := data.(map[string]any)
	if preview["domain"] != "sjxydc.com" {
		t.Fatalf("incorrect preview: %+v", preview)
	}
	save := req[:len(req)-1] + `,"revision":"` + preview["revision"].(string) + `"}`
	if _, err := p.applyCall("category_edit", strings.NewReader(save)); err != nil {
		t.Fatal(err)
	}
	if _, err := p.applyCall("category_preview", strings.NewReader(strings.ReplaceAll(req, host, "unseen.sjxydc.com"))); err == nil {
		t.Fatal("unconfirmed domain accepted")
	}
	current, err := p.configData()
	if err != nil {
		t.Fatal(err)
	}
	category := current.LocalCategories["video"]
	if !slices.Equal(category.DomainSuffixes, []string{"sjxydc.com"}) ||
		!category.matches("sjxydc.com") || !category.matches("new.sjxydc.com") || category.matches("notsjxydc.com") {
		t.Fatalf("incorrect match range: %+v", category)
	}
	if got := siteDomain("upload.foo.github.io"); got != "foo.github.io" || siteDomain("co.uk") != "" {
		t.Fatalf("incorrect public suffix boundary %q", got)
	}
	remove := `{"category":"video","domain":"sjxydc.com","remove":true,"suffix":true,"revision":"` + current.Revision + `"}`
	if _, err := p.applyCall("category_edit", strings.NewReader(remove)); err != nil {
		t.Fatal(err)
	}
}

func TestManualCategoryDomainMoveAndDelete(t *testing.T) {
	p := testPaths(t)
	initial := configState{config: config{Devices: []policy{{ID: "192.0.2.15", Name: "Fixture", Mode: "record"}}}}
	if err := p.writeConfig(initial); err != nil {
		t.Fatal(err)
	}
	change := func(body string) {
		t.Helper()
		preview, err := p.applyCall("category_preview", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		request := body[:len(body)-1] + `,"revision":"` + preview.(map[string]any)["revision"].(string) + `"}`
		if _, err := p.applyCall("category_edit", strings.NewReader(request)); err != nil {
			t.Fatal(err)
		}
	}
	change(`{"category":"video","domain":"media.example","manual":true}`)
	change(`{"category":"education","domain":"cdn.example","manual":true,"suffix":true,"from_category":"video","from_domain":"media.example"}`)
	cfg, err := p.configData()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.LocalCategories["video"].matches("media.example") || !cfg.LocalCategories["education"].matches("new.cdn.example") {
		t.Fatalf("move did not take effect: %+v", cfg)
	}
	change(`{"category":"education","domain":"cdn.example","manual":true,"suffix":true,"remove":true}`)
	cfg, err = p.configData()
	if err != nil || len(cfg.LocalCategories) != 0 {
		t.Fatalf("deletion failed: %+v %v", cfg, err)
	}
}

func TestSourceSearchIncludesCandidateAndTargetEvidence(t *testing.T) {
	p := testPaths(t)
	id := "192.0.2.15"
	host := "v13-reading-video.fqnovelvod.com"
	if err := p.writeConfig(configState{config: config{Devices: []policy{{ID: id, Name: "Fixture", Mode: "record"}}}}); err != nil {
		t.Fatal(err)
	}
	entry := day{Date: "2026-11-30",
		Sources: map[string]map[string]*sourceObservation{id: {
			"ip:198.51.100.1": {Name: "198.51.100.1", Candidates: []string{host}, Uncertain: 100, Download: 100},
			"site:notfqnovelvod.com": {Name: "notfqnovelvod.com", Domains: []string{"video.notfqnovelvod.com"},
				Uncovered: 100, Download: 100},
		}},
		Targets: map[string]map[string]usage{id: {"~" + host + "|198.51.100.1": {Download: 100}}},
	}
	if err := writeJSON(dayPath(p.runtime, entry.Date), entry, false); err != nil {
		t.Fatal(err)
	}
	for _, query := range []string{host, "fqnovelvod.com", "*.FQNOVELVOD.COM."} {
		response, err := p.applyCall("observed_sources", strings.NewReader(`{"id":"192.0.2.15","day":"2026-11-30","filter":"pending","query":"`+query+`"}`))
		if err != nil {
			t.Fatal(err)
		}
		result := response.(map[string]any)
		rows := result["rows"].([]*sourceObservation)
		clues := result["history_matches"].([]sourceHistoryMatch)
		if len(rows) != 1 || rows[0].Name != "fqnovelvod.com" || !rows[0].VideoCandidate || len(rows[0].Domains) != 0 ||
			len(clues) != 1 || clues[0].Evidence != "dns" || clues[0].MatchedDomain != host {
			t.Fatalf("candidate and target evidence not preserved for %q: %+v", query, result)
		}
	}
	if err := p.confirmObservedDomain(id, entry.Date, host); err == nil {
		t.Fatal("aggregated candidate accepted as a confirmed host")
	}
}
