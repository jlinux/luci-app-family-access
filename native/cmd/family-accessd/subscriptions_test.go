package main

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
)

type rulesTransport func(*http.Request) (*http.Response, error)

func (f rulesTransport) RoundTrip(request *http.Request) (*http.Response, error) { return f(request) }

func bytesField(data []byte, number protowire.Number, value []byte) []byte {
	return protowire.AppendBytes(protowire.AppendTag(data, number, protowire.BytesType), value)
}

func numField(data []byte, number protowire.Number, value uint64) []byte {
	return protowire.AppendVarint(protowire.AppendTag(data, number, protowire.VarintType), value)
}

func groupField(data []byte, id string, entries ...[]byte) []byte {
	group := bytesField(nil, 1, []byte(id))
	for _, entry := range entries {
		group = bytesField(group, 2, entry)
	}
	return bytesField(data, 1, group)
}

func TestCatalogSyncAndMatching(t *testing.T) {
	p := testPaths(t)
	if err := writeJSON(p.subscriptionsPath(), subscriptionSettings{"telegram": true}, true); err != nil {
		t.Fatal(err)
	}
	suffix := bytesField(numField(nil, 1, 2), 2, []byte("social.example"))
	sites := groupField(nil, "new-service", suffix)
	sites = groupField(sites, "category-social", suffix)
	ip := numField(bytesField(nil, 1, netip.MustParseAddr("203.0.113.0").AsSlice()), 2, 24)
	ips := groupField(nil, "new-service", ip)
	calls := 0
	breakPrimary, broken := true, false
	client := &http.Client{Transport: rulesTransport(func(req *http.Request) (*http.Response, error) {
		calls++
		code := http.StatusOK
		file := filepath.Base(req.URL.Path)
		data := sites
		if strings.HasPrefix(file, "geoip") {
			data = ips
		}
		if strings.HasSuffix(file, ".sha256sum") {
			data = fmt.Appendf(nil, "%x  %s\n", sha256.Sum256(data), strings.TrimSuffix(file, ".sha256sum"))
		} else if broken {
			data = []byte("broken")
		}
		if req.URL.String() == releaseCommitURL || breakPrimary && req.URL.Host == "cdn.jsdelivr.net" {
			code = http.StatusServiceUnavailable
		}
		return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(string(data)))}, nil
	})}
	now := time.Now().UTC()
	update := func(at time.Time) {
		t.Helper()
		if err := p.syncSubscriptions(context.Background(), client, at); err != nil {
			t.Fatal(err)
		}
	}
	update(now)
	result, err := p.subscriptions(strings.NewReader(`{"query":"api.social.example"}`))
	if err != nil || result.Group != "new-service" || !result.Enabled ||
		result.Version.Groups != 2 || result.Sync.Source != "GitHub Raw" {
		t.Fatalf("catalog fallback and match: %+v %v", result, err)
	}
	update(now.Add(time.Hour))
	if calls != 6 {
		t.Fatalf("unexpected update rate: %d requests", calls)
	}
	breakPrimary, broken = false, true
	firstHash := result.Version.SiteHash
	sites = groupField(sites, "third", suffix)
	if _, err := p.changeSubscription(strings.NewReader(`{"id":"catalog","action":"sync"}`)); err != nil {
		t.Fatal(err)
	}
	update(now.Add(2 * time.Hour))
	result, err = p.subscriptions(strings.NewReader(`{"query":"203.0.113.3"}`))
	if err != nil || result.Version.SiteHash != firstHash || result.Sync.Error == "" || result.Hint != "new-service" {
		t.Fatalf("corrupt update replaced old rules: %+v %v", result, err)
	}
	rules, closeRules := p.activeRules()
	defer closeRules()
	page := paginateTargets(map[string]usage{"api.social.example|203.0.113.81": {Upload: 9},
		"203.0.113.99": {Upload: 8}}, nil, nil, 0, "", rules, nil)
	if len(page.Rows) != 2 || page.Rows[0].Group != "new-service" ||
		page.Rows[1].Group != "" || page.Rows[1].AppHint != "new-service" {
		t.Fatalf("unexpected device classifications: %+v", page.Rows)
	}
}

func TestCatalogFallsBackToPinnedCommit(t *testing.T) {
	p := testPaths(t)
	const commit = "a2d2ba3b94194416725aec849e9b5d74c4209f82"
	domain := bytesField(numField(nil, 1, 2), 2, []byte("service.example"))
	sites := groupField(nil, "sample", domain)
	ips := groupField(nil, "sample", numField(bytesField(nil, 1, []byte{192, 0, 2, 0}), 2, 24))
	pinned := 0
	client := &http.Client{Transport: rulesTransport(func(req *http.Request) (*http.Response, error) {
		file := filepath.Base(req.URL.Path)
		data := sites
		if strings.HasPrefix(file, "geoip") {
			data = ips
		}
		if strings.HasSuffix(file, ".sha256sum") {
			data = fmt.Appendf(nil, "%x  %s\n", sha256.Sum256(data), strings.TrimSuffix(file, ".sha256sum"))
		}
		switch req.URL.Host {
		case "cdn.jsdelivr.net":
			if file == "geosite.dat" {
				data = []byte("stale CDN data")
			}
		case "api.github.com":
			if req.URL.String() != releaseCommitURL {
				t.Fatalf("unexpected release URL %s", req.URL)
			}
			data = []byte(`{"sha":"` + commit + `"}`)
		case "fastly.jsdelivr.net":
			if !strings.Contains(req.URL.Path, "@"+commit+"/") {
				t.Fatalf("request did not pin the release: %s", req.URL)
			}
			pinned++
		default:
			t.Fatalf("unexpected source: %s", req.URL)
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(string(data)))}, nil
	})}
	result := p.refreshCatalog(context.Background(), client, time.Now(), geoCatalog{})
	version, err := p.currentCatalog()
	if err != nil || pinned != 4 || result.Error != "" || result.Source != "jsDelivr 固定版本" ||
		version.Format != catalogFormat || version.Groups != 1 || version.Domains != 1 || version.IPs != 1 {
		t.Fatalf("pinned updates=%d, sync=%+v, version=%+v, err=%v", pinned, result, version, err)
	}
}

func TestCatalogGroupCategories(t *testing.T) {
	p := testPaths(t)
	domain := bytesField(numField(nil, 1, 2), 2, []byte("service.example"))
	var sites []byte
	for _, id := range []string{"youtube", "category-games", "khanacademy", "google-play", "telegram"} {
		sites = groupField(sites, id, domain)
	}
	ip := groupField(nil, "cn",
		numField(bytesField(nil, 1, []byte{192, 0, 2, 0}), 2, 24),
		numField(bytesField(nil, 1, netip.MustParseAddr("2001:db8:1::").AsSlice()), 2, 48))
	if _, err := buildGeoCatalog(context.Background(), p.catalogPath(), sites, ip, geoCatalog{}); err != nil {
		t.Fatal(err)
	}

	if err := writeJSON(p.subscriptionsPath(), subscriptionSettings{catalogID: true}, true); err != nil {
		t.Fatal(err)
	}
	matcher, close := p.activeRules()
	defer close()
	for _, addr := range []string{"192.0.2.123", "2001:db8:1::5"} {
		hint, _ := matcher.matchIP(addr)
		if hint != "GeoIP CN" {
			t.Fatalf("%s region = %q", addr, hint)
		}
	}
	out, err := p.subscriptions(strings.NewReader("{\"query\":\"\"}"))
	if err != nil || out.Total != 6 {
		t.Fatalf("loading catalog: total %d, %v", out.Total, err)
	}
	want := map[string]string{
		"youtube": "视频", "category-games": "游戏及平台", "khanacademy": "教育",
		"google-play": "应用商店", "telegram": "", "cn": "",
	}
	for _, row := range out.Rows {
		if got := strings.Join(row.Categories, "、"); got != want[row.ID] {
			t.Errorf("%s categories = %q, want %q", row.ID, got, want[row.ID])
		}
	}

	out, err = p.subscriptions(strings.NewReader("{\"query\":\"教育\"}"))
	if err != nil || out.Total != 1 || len(out.Rows) != 1 || out.Rows[0].ID != "khanacademy" {
		t.Fatalf("category search: %+v, %v", out, err)
	}
}

func TestPublicRuleSources(t *testing.T) {
	if os.Getenv("FAMILY_ACCESS_TEST_PUBLIC_RULES") != "1" {
		t.Skip("requires access to the public upstream")
	}
	p := testPaths(t)
	ctx, stop := context.WithTimeout(context.Background(), 4*time.Minute)
	defer stop()
	result := p.refreshCatalog(ctx, catalogClient(), time.Now(), geoCatalog{})
	if result.Error != "" {
		t.Fatal(result.Error)
	}
	version, err := p.currentCatalog()
	if err != nil || version.Groups < 100 || version.Domains < 1000 || version.IPs < 1000 {
		t.Fatalf("incomplete catalog: %+v %v", version, err)
	}
	for _, domain := range []string{"www.bilibili.com", "www.douyin.com", "www.youtube.com", "store.steampowered.com"} {
		result, err := p.subscriptions(strings.NewReader(fmt.Sprintf("{\"query\":%q}", domain)))
		if err != nil || result.Group == "" && result.Hint == "" {
			t.Fatalf("%s: %+v %v", domain, result, err)
		}
		t.Logf("%s: %s %s", domain, result.Group, result.Hint)
	}
	if err := writeJSON(p.subscriptionsPath(), subscriptionSettings{catalogID: true}, true); err != nil {
		t.Fatal(err)
	}
	matcher, close := p.activeRules()
	defer close()
	page := paginateTargets(map[string]usage{"192.0.2.10": {Download: 10}}, nil, nil, 0, "", matcher,
		map[string][]mappingRow{"192.0.2.10": {{Domain: "example.xn--ngstr-lra8j.com"}}})
	if len(page.Rows) != 1 || !strings.Contains(page.Rows[0].AppHint, "google-play") ||
		strings.Join(page.Rows[0].Categories, ",") != "应用商店" {
		t.Fatalf("Google Play historical domain categories missing: %+v", page.Rows)
	}
	t.Log("A Google Play host suffix resolves to the app-store category for a historical candidate")

	info, err := os.Stat(p.catalogPath())
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("source %s; %d groups, %d domains, %d IP prefixes; %d bytes on disk",
		result.Source, version.Groups, version.Domains, version.IPs, info.Size())
}
