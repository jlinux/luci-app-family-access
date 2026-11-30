package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCategoryMatchAndExport(t *testing.T) {
	p := testPaths(t)
	rule := policy{ID: "192.0.2.15", Name: "Fixture", Mode: "record", Categories: &categoryPolicy{
		Allow: []string{"education"}, Deny: []string{"games"},
	}}
	if err := rule.validate(); err != nil {
		t.Fatal(err)
	}
	if err := writeJSON(p.config, config{Devices: []policy{rule}}, true); err != nil {
		t.Fatal(err)
	}
	reply, err := p.applyCall("category_rules", strings.NewReader("{\"id\":\"192.0.2.15\"}"))
	if err != nil {
		t.Fatal(err)
	}
	yaml := reply.(map[string]any)["yaml"].(string)
	if !strings.Contains(yaml, "SRC-IP-CIDR,192.0.2.15/32") ||
		!strings.Contains(yaml, "GEOSITE,category-games") || !strings.Contains(yaml, "NOT,") ||
		strings.Index(yaml, "category-games") > strings.Index(yaml, "NOT,") {
		t.Fatalf("invalid rule order or source: %s", yaml)
	}
	domain := func(kind uint64, host string) []byte { return bytesField(numField(nil, 1, kind), 2, []byte(host)) }
	site := groupField(nil, "youtube", domain(2, "video.example"))
	site = groupField(site, "category-games", domain(3, "games.video.example"))
	site = groupField(site, "google-play", domain(2, "store.example"))
	prefix := func(addr string) []byte {
		return numField(bytesField(nil, 1, netip.MustParseAddr(addr).AsSlice()), 2, 24)
	}
	ip := groupField(nil, "netflix", prefix("203.0.113.0"))
	ip = groupField(ip, "cn", prefix("192.0.2.0"))
	if _, err := buildGeoCatalog(context.Background(), p.catalogPath(), site, ip, geoCatalog{}); err != nil {
		t.Fatal(err)
	}
	if err := writeJSON(p.subscriptionsPath(), subscriptionSettings{catalogID: true}, true); err != nil {
		t.Fatal(err)
	}
	rules, close := p.activeRules()
	defer close()
	details := map[string]usage{
		"games.video.example|198.51.100.1":  {Download: 6},
		"?games.video.example|198.51.100.2": {Download: 5},
		"~learn.store.example|198.51.100.3": {Download: 4},
		"198.51.100.4":                      {Download: 3},
		"203.0.113.1":                       {Download: 2},
		"192.0.2.10":                        {Download: 1},
	}
	history := map[string][]mappingRow{"198.51.100.4": {{Domain: "games.video.example"}, {Domain: "learn.store.example"}}}
	page := paginateTargets(details, nil, nil, 0, "", rules, history)
	want := []string{"视频,游戏及平台", "视频,游戏及平台", "应用商店", "视频,游戏及平台,应用商店", "视频", ""}
	if len(page.Rows) != len(want) {
		t.Fatalf("unexpected rows: %+v", page.Rows)
	}
	for i, categories := range want {
		if got := strings.Join(page.Rows[i].Categories, ","); got != categories {
			t.Errorf("%s categories = %q, want %q", page.Rows[i].Address, got, categories)
		}
		if i != 0 && (page.Rows[i].Group != "" || page.Rows[i].Subscribed) {
			t.Errorf("candidate became a confirmed application: %+v", page.Rows[i])
		}
	}
	if page.Coverage.Unknown.Download != 6 || len(page.Apps) != 1 || page.Apps[0].Download != 6 ||
		page.Rows[5].AppHint != "GeoIP CN" {
		t.Fatalf("candidate changed coverage, totals or region: %+v", page)
	}
	filtered := paginateTargets(details, nil, nil, 0, "应用商店", rules, history)
	if filtered.Total != 2 {
		t.Fatalf("category candidate search = %+v", filtered.Rows)
	}

}

func TestMihomoCategoryRules(t *testing.T) {
	binary := os.Getenv("FAMILY_ACCESS_MIHOMO")
	if binary == "" {
		t.Skip("requires a Mihomo binary")
	}
	dir := t.TempDir()
	dataPath := filepath.Join(dir, "GeoSite.dat")
	if data := os.Getenv("FAMILY_ACCESS_MIHOMO_GEOSITE"); data != "" {
		content, err := os.ReadFile(data)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dataPath, content, 0600); err != nil {
			t.Fatal(err)
		}
		settings := categoryPolicy{Allow: []string{"video", "education", "app-store"}, Deny: []string{"games"},
			Addresses: []string{"192.0.2.15", "2001:db8::15"}}
		config := "mode: rule\ngeodata-mode: true\nrules:\n  - '" +
			strings.Join(renderCategoryRules(settings), "'\n  - '") + "'\n  - 'MATCH,DIRECT'\n"
		path := filepath.Join(dir, "upstream.yaml")
		if err := os.WriteFile(path, []byte(config), 0600); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if output, err := exec.CommandContext(ctx, binary, "-d", dir, "-t", "-f", path).CombinedOutput(); err != nil {
			t.Fatalf("Mihomo rejected public category rules: %v\n%s", err, output)
		}
		t.Log("Mihomo parsed all selected groups in the full public GeoSite data")
	}
	settings := categoryPolicy{Allow: []string{"education"}, Deny: []string{"games"},
		Addresses: []string{"127.0.0.2"}}
	domains := []string{"learn.example", "both.example", "games.example", "other.example"}
	full := func(host string) []byte { return bytesField(numField(nil, 1, 3), 2, []byte(host)) }
	sites := groupField(nil, "cn", full("unused.example"))
	sites = groupField(sites, "category-games", full("games.example"), full("both.example"))
	for _, name := range trafficCategories[2].Services {
		sites = groupField(sites, name, full("learn.example"), full("both.example"))
	}
	if err := os.WriteFile(dataPath, sites, 0600); err != nil {
		t.Fatal(err)
	}
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, "fixture reached")
	}))
	defer backend.Close()
	u, _ := url.Parse(backend.URL)
	proxyListener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := proxyListener.Addr().(*net.TCPAddr).Port
	proxyListener.Close()
	settingsYAML := fmt.Sprintf("mixed-port: %d\nbind-address: 127.0.0.1\nmode: rule\ngeodata-mode: true\nallow-lan: true\nhosts:\n", port)
	for _, host := range domains {
		settingsYAML += "  " + host + ": 127.0.0.1\n"
	}
	settingsYAML += "rules:\n  - '" + strings.Join(renderCategoryRules(settings), "'\n  - '") + "'\n  - 'MATCH,DIRECT'\n"
	path := filepath.Join(dir, "fixture.yaml")
	if err := os.WriteFile(path, []byte(settingsYAML), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	log, err := os.Create(filepath.Join(dir, "mihomo.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	process := exec.CommandContext(ctx, binary, "-d", dir, "-f", path)
	process.Stdout, process.Stderr = log, log
	if err := process.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cancel()
		_ = process.Wait()
		if t.Failed() {
			content, _ := os.ReadFile(log.Name())
			t.Logf("Mihomo production engine output:\n%s", content)
		}
	}()
	proxy, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", port))
	for range 30 {
		conn, err := net.DialTimeout("tcp4", proxy.Host, 100*time.Millisecond)
		if err == nil {
			conn.Close()
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	for _, source := range []string{"127.0.0.2", "127.0.0.3"} {
		dialer := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(source)}}
		client := &http.Client{Timeout: 2 * time.Second,
			Transport: &http.Transport{Proxy: http.ProxyURL(proxy), DialContext: dialer.DialContext, DisableKeepAlives: true}}
		for _, host := range domains {
			res, err := client.Get("http://" + host + ":" + u.Port() + "/")
			got := false
			if err == nil {
				content, _ := io.ReadAll(res.Body)
				res.Body.Close()
				got = res.StatusCode == http.StatusOK && strings.Contains(string(content), "fixture reached")
			}
			want := source == "127.0.0.3" || host == "learn.example"
			if got != want {
				t.Errorf("%s accessing %s: reached=%v, want %v, error %v", source, host, got, want, err)
			}
		}
	}
	t.Log("Mihomo enforced source-scoped allowlist, deny precedence and unmanaged access")
}
