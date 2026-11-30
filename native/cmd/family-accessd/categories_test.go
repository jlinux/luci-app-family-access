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

const categoryFixtureConfig = `rule-providers:
  family-access-schedule:
    type: file
    behavior: classical
    format: yaml
    path: ./family-access-category-rules.yaml
rules:
  - RULE-SET,family-access-schedule,REJECT
  - MATCH,DIRECT
`

func TestSharedCategoryDenyFollowsOwnedAddresses(t *testing.T) {
	const category = "local-0000000000000001"
	windows := []window{{Days: []int{1}, Start: "19:00", End: "21:00"}}
	device := policy{ID: "02:00:00:00:00:15", Mode: "enforce", Windows: windows, Categories: &categoryPolicy{
		Deny: []string{category}, Addresses: []string{"192.0.2.15"},
	}}
	added := policy{ID: "02:00:00:00:00:16", Mode: "enforce", Windows: windows}
	record := policy{ID: "02:00:00:00:00:17", Mode: "record", Windows: windows}
	cfg := config{Devices: []policy{device, added, record}, SharedCategoryDeny: []string{category}, LocalCategories: map[string]localCategory{
		category: {Name: "Fixture", DomainSuffixes: []string{"media.example"}},
	}}
	owners := map[string]string{
		"192.0.2.15": record.ID, "192.0.2.20": device.ID, "192.0.2.21": added.ID, "2001:db8::15": device.ID,
	}
	now := time.Date(2026, 11, 30, 20, 0, 0, 0, time.UTC)
	scheduled := categorySchedule(cfg, owners, now, nil)
	if len(scheduled.active) != 2 || len(scheduled.bySource) != 3 || len(scheduled.addressIssue) != 1 ||
		scheduled.bySource["192.0.2.15"] != "" || scheduled.bySource["192.0.2.20"] == "" ||
		scheduled.bySource["192.0.2.21"] == "" || scheduled.bySource["2001:db8::15"] == "" {
		t.Fatalf("incorrect inherited sources: %+v", scheduled)
	}
	if scheduled := categorySchedule(cfg, owners, now.Add(time.Hour), nil); len(scheduled.rules) != 0 {
		t.Fatalf("shared rules active outside the window: %+v", scheduled)
	}
}

func TestCategoryMatchAndRender(t *testing.T) {
	p := testPaths(t)
	rule := policy{ID: "192.0.2.15", Name: "Fixture", Mode: "record", Categories: &categoryPolicy{
		Allow: []string{"education"}, Deny: []string{"games"},
	}}
	if err := rule.validate(); err != nil {
		t.Fatal(err)
	}
	rendered, _ := renderCategoryRules(*rule.Categories, nil)
	yaml := string(categoryPayload(rendered))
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
		config := "mode: rule\ngeodata-mode: true\n" + categoryFixtureConfig
		rendered, _ := renderCategoryRules(settings, nil)
		if err := os.WriteFile(filepath.Join(dir, categoryProviderFile), categoryPayload(rendered), 0600); err != nil {
			t.Fatal(err)
		}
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
	settings := categoryPolicy{Allow: []string{"education"}, Deny: []string{"games", "video"},
		Addresses: []string{"127.0.0.2"}}
	domains := []string{"learn.example", "both.example", "games.example", "other.example", "www.bilibili.com", "i2.bilistatic.cn", "sjxydc.com", "changed.sjxydc.com", "notsjxydc.com"}
	full := func(host string) []byte { return bytesField(numField(nil, 1, 3), 2, []byte(host)) }
	sites := groupField(nil, "cn", full("unused.example"))
	sites = groupField(sites, "category-games", full("games.example"), full("both.example"))
	for _, name := range trafficCategories[0].Services {
		host := name + ".example"
		if name == "bilibili" {
			host = "www.bilibili.com"
		}
		sites = groupField(sites, name, full(host))
	}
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
	controllerListener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	controllerAddress := controllerListener.Addr().(*net.TCPAddr)
	controllerListener.Close()
	controller := clashController{port: fmt.Sprint(controllerAddress.Port)}
	settingsYAML := fmt.Sprintf("mixed-port: %d\nexternal-controller: %s\nbind-address: 127.0.0.1\nmode: rule\ngeodata-mode: true\nallow-lan: true\nhosts:\n", port, controllerAddress)
	for _, host := range domains {
		settingsYAML += "  " + host + ": 127.0.0.1\n"
	}
	settingsYAML += categoryFixtureConfig
	if err := os.WriteFile(filepath.Join(dir, categoryProviderFile), categoryPayload(nil), 0600); err != nil {
		t.Fatal(err)
	}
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
	checkProxy := func(name string, allowed func(source, host string) bool) {
		t.Helper()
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
				want := allowed(source, host)
				if got != want {
					t.Errorf("%s: %s accessing %s: reached=%v, want %v, error %v", name, source, host, got, want, err)
				}
			}
		}
	}
	devicePolicy := policy{ID: "02:00:00:00:00:15", Mode: "enforce", Categories: &settings,
		Windows: []window{{Days: []int{1}, Start: "19:00", End: "21:00"}}}
	owners := map[string]string{"127.0.0.2": devicePolicy.ID}
	providerPaths := paths{runtime: dir}
	enforcer := categoryEnforcer{}
	for _, phase := range []struct {
		name, mode string
		hour       int
		paused     bool
		blocked    bool
	}{
		{"before window", "enforce", 18, false, false},
		{"inside window", "enforce", 19, false, true},
		{"end boundary", "enforce", 21, false, false},
		{"next allowed window", "enforce", 20, false, true},
		{"back to record", "record", 20, false, false},
		{"resumed schedule", "enforce", 20, false, true},
		{"paused", "enforce", 20, true, false},
	} {
		devicePolicy.Mode, devicePolicy.Paused = phase.mode, phase.paused
		now := time.Date(2026, time.November, 30, phase.hour, 0, 0, 0, time.UTC)
		scheduled := categorySchedule(config{Devices: []policy{devicePolicy}}, owners, now, nil)
		_, firewall := renderRules("br-lan", nil, owners, config{Devices: []policy{devicePolicy}}, now)
		wantFirewall := phase.mode == "enforce" && !phase.blocked
		if (len(firewall) > 0) != wantFirewall {
			t.Fatalf("%s: firewall blocked %v, want %v", phase.name, firewall, wantFirewall)
		}
		if err := enforcer.reconcile(providerPaths, controller, categoryPayload(scheduled.rules), len(scheduled.rules)); err != nil {
			t.Fatal(phase.name, err)
		}
		checkProxy(phase.name, func(source, host string) bool {
			return !phase.blocked || source == "127.0.0.3" || host == "learn.example"
		})
	}
	devicePolicy.Mode, devicePolicy.Paused = "enforce", false
	now := time.Date(2026, time.November, 30, 20, 0, 0, 0, time.UTC)
	settings.Allow = nil
	scheduledDenyOnly := categorySchedule(config{Devices: []policy{devicePolicy}}, owners, now, nil)
	if err := enforcer.reconcile(providerPaths, controller, categoryPayload(scheduledDenyOnly.rules), len(scheduledDenyOnly.rules)); err != nil {
		t.Fatal(err)
	}
	checkProxy("blacklist without whitelist", func(source, host string) bool {
		return source == "127.0.0.3" || (host != "both.example" && host != "games.example" && host != "www.bilibili.com" && host != "i2.bilistatic.cn")
	})
	t.Log("The blacklist alone rejects the Bilibili site and static asset host while allowing unrelated traffic")
	scheduled := categorySchedule(config{Devices: []policy{devicePolicy}}, nil, now, nil)
	if len(scheduled.rules) != 0 || len(scheduled.addressIssue) != 1 {
		t.Fatalf("unverified source produced rules: %+v", scheduled)
	}
	categoryID := "local-0000000000000001"
	devicePolicy.Categories = &categoryPolicy{Deny: []string{categoryID}, Addresses: []string{"127.0.0.2"}}
	second := devicePolicy
	second.ID = "02:00:00:00:00:16"
	second.Categories = &categoryPolicy{Allow: []string{categoryID}, Addresses: []string{"127.0.0.3"}}
	owners["127.0.0.3"] = second.ID
	withCustom := config{Devices: []policy{devicePolicy, second}, LocalCategories: map[string]localCategory{
		categoryID: {Name: "Fixture", Domains: []string{"other.example"}, DomainSuffixes: []string{"sjxydc.com"}},
	}}
	scheduled = categorySchedule(withCustom, owners, now, nil)
	if err := enforcer.reconcile(providerPaths, controller, categoryPayload(scheduled.rules), len(scheduled.rules)); err != nil {
		t.Fatal(err)
	}
	checkProxy("same custom category in opposite lists", func(source, host string) bool {
		matches := host == "other.example" || host == "sjxydc.com" || host == "changed.sjxydc.com"
		if source == "127.0.0.2" {
			return !matches
		}
		return matches
	})
	t.Log("Exact and site suffix rules blocked one device and allowed another")
	t.Log("Mihomo updated source-scoped rules at schedule boundaries, on pause and on returning to record mode")

	// The first device inherits without a per-device list, while the second
	// explicitly allows the same category. Shared denial must win for both.
	withCustom.SharedCategoryDeny = []string{categoryID}
	withCustom.Devices[0].Categories = nil
	scheduled = categorySchedule(withCustom, owners, now, nil)
	if err := enforcer.reconcile(providerPaths, controller, categoryPayload(scheduled.rules), len(scheduled.rules)); err != nil {
		t.Fatal(err)
	}
	checkProxy("shared blacklist", func(source, host string) bool {
		matches := host == "other.example" || host == "sjxydc.com" || host == "changed.sjxydc.com"
		return source == "127.0.0.2" && !matches
	})
	withCustom.Devices[1].Mode = "record"
	scheduled = categorySchedule(withCustom, owners, now, nil)
	if err := enforcer.reconcile(providerPaths, controller, categoryPayload(scheduled.rules), len(scheduled.rules)); err != nil {
		t.Fatal(err)
	}
	checkProxy("shared blacklist in record mode", func(source, host string) bool {
		return source == "127.0.0.3" || (host != "other.example" && host != "sjxydc.com" && host != "changed.sjxydc.com")
	})
	t.Log("Shared denial inherited automatically, took priority over a device whitelist, and left record mode unrestricted")
	devicePolicy.Categories = nil
	devicePolicy.Windows = []window{
		{Days: []int{1}, Start: "19:00", End: "20:00", Action: "allow", Allow: []string{"education"}, Deny: []string{categoryID}},
		{Days: []int{1}, Start: "20:00", End: "21:00", Action: "deny", Deny: []string{categoryID}},
	}
	for _, hour := range []int{19, 20} {
		scheduled = categorySchedule(config{Devices: []policy{devicePolicy}, LocalCategories: withCustom.LocalCategories}, owners,
			time.Date(2026, 11, 30, hour, 0, 0, 0, time.UTC), nil)
		if err := enforcer.reconcile(providerPaths, controller, categoryPayload(scheduled.rules), len(scheduled.rules)); err != nil {
			t.Fatal(err)
		}
		checkProxy("per-device window switch", func(source, host string) bool {
			denied := host == "other.example" || host == "sjxydc.com" || host == "changed.sjxydc.com"
			return source == "127.0.0.3" || !denied && (hour == 20 || host == "learn.example" || host == "both.example")
		})
	}
	t.Log("Mihomo applied separate allow and deny windows to one device")
}
