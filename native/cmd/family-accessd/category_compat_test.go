package main

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCategoryGeoSiteMissingGroupUsesCatalog(t *testing.T) {
	paths := testPaths(t)
	domain := func(kind uint64, name string) []byte { return bytesField(numField(nil, 1, kind), 2, []byte(name)) }
	active := groupField(nil, "bilibili", domain(2, "bilibili.example"))
	save := filepath.Join(t.TempDir(), "GeoSite.dat")
	if err := os.WriteFile(save, active, 0600); err != nil {
		t.Fatal(err)
	}
	ip := groupField(nil, "bilibili", numField(bytesField(nil, 1, netip.MustParseAddr("203.0.113.0").AsSlice()), 2, 24))
	catalog := groupField(active, "douyin", domain(2, "douyin.example"), domain(3, "api.douyin.example"))
	if _, err := buildGeoCatalog(context.Background(), paths.catalogPath(), catalog, ip, geoCatalog{}); err != nil {
		t.Fatal(err)
	}
	var site categoryGeoSite
	got := site.rules(paths, save)
	if strings.Join(got["bilibili"], ",") != "GEOSITE,bilibili" ||
		strings.Join(got["douyin"], ";") != "DOMAIN,api.douyin.example;DOMAIN-SUFFIX,douyin.example" {
		t.Fatalf("unexpected groups: %v", got)
	}
}

func TestCategoryRouteSourcesAreScoped(t *testing.T) {
	got := categoryRoutingBatch("", false, "8", "0x162", []string{"192.0.2.15"})
	for _, part := range []string{"flags timeout", "192.0.2.15 timeout 15s", "position 8 ip saddr @family_access_category4", "ip daddr @china_ip_route ip daddr != @china_ip_route_pass", "meta mark set 0x162 counter return"} {
		if !strings.Contains(got, part) {
			t.Errorf("missing %q in %s", part, got)
		}
	}
	if output := os.Getenv("FAMILY_ACCESS_TEST_CATEGORY_NFT"); output != "" {
		if err := os.WriteFile(output, []byte(got), 0600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCategoryRulesWithRouterGeoSite(t *testing.T) {
	active, full := os.Getenv("FAMILY_ACCESS_ROUTER_GEOSITE"), os.Getenv("FAMILY_ACCESS_MIHOMO_GEOSITE")
	if active == "" || full == "" {
		t.Skip("requires the active and complete GeoSite data")
	}
	paths := testPaths(t)
	site, err := os.ReadFile(full)
	if err != nil {
		t.Fatal(err)
	}
	ip := groupField(nil, "fixture", numField(bytesField(nil, 1, netip.MustParseAddr("203.0.113.0").AsSlice()), 2, 24))
	if _, err := buildGeoCatalog(context.Background(), paths.catalogPath(), site, ip, geoCatalog{}); err != nil {
		t.Fatal(err)
	}
	var resolver categoryGeoSite
	settings := categoryPolicy{Addresses: []string{"192.0.2.15"}, Deny: []string{"video", "games"}}
	rules, missing := renderCategoryRules(settings, resolver.rules(paths, active))
	if len(missing) != 0 || len(rules) != 1 || !strings.Contains(rules[0], "DOMAIN-SUFFIX,douyin.com") || !strings.Contains(rules[0], "GEOSITE,bilibili") {
		t.Fatalf("unexpected compatibility result: missing=%v rules=%v", missing, rules)
	}
	if output := os.Getenv("FAMILY_ACCESS_TEST_CATEGORY_PAYLOAD"); output != "" {
		if err := os.WriteFile(output, categoryPayload(rules), 0600); err != nil {
			t.Fatal(err)
		}
	}
}
