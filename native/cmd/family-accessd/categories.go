package main

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

type trafficCategory struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Services []string `json:"services"`
}

var trafficCategories = []trafficCategory{
	{"video", "视频", []string{"bilibili", "douyin", "douyu", "huya", "iqiyi", "netflix", "tiktok", "youku", "youtube"}},
	{"games", "游戏及平台", []string{"category-games"}},
	{"education", "教育", []string{"coursera", "duolingo", "khanacademy", "udemy"}},
	{"app-store", "应用商店", []string{"google-play"}},
}

type categoryPolicy struct {
	Allow     []string `json:"allow,omitempty"`
	Deny      []string `json:"deny,omitempty"`
	Addresses []string `json:"addresses,omitempty"`
}

func (r *policy) validateCategories(local ...map[string]localCategory) error {
	if r.Categories == nil {
		return nil
	}
	settings := r.Categories
	if len(settings.Allow)+len(settings.Deny) == 0 {
		r.Categories = nil
		return nil
	}
	for _, list := range [][]string{settings.Allow, settings.Deny} {
		if len(list) > len(trafficCategories)+maxLocalCategories {
			return fmt.Errorf("分类数量无效")
		}
		slices.Sort(list)
		for _, id := range list {
			if !categoryExists(id, local...) {
				return fmt.Errorf("分类不存在")
			}
		}
	}
	settings.Allow = slices.Compact(settings.Allow)
	settings.Deny = slices.Compact(settings.Deny)
	for _, id := range settings.Allow {
		if slices.Contains(settings.Deny, id) {
			return fmt.Errorf("同一个分类只能加入一个名单")
		}
	}
	addresses, err := validateCategoryAddresses(r.ID, settings.Addresses)
	if err == nil {
		settings.Addresses = addresses
	}
	return err
}

func validateCategoryAddresses(id string, addresses []string) ([]string, error) {
	if addr, err := netip.ParseAddr(id); err == nil {
		return []string{addr.String()}, nil
	}
	if len(addresses) == 0 || len(addresses) > 8 {
		return nil, fmt.Errorf("请填写设备的固定 IPv4 或 IPv6 地址")
	}
	for i, value := range addresses {
		addr, err := netip.ParseAddr(strings.TrimSpace(value))
		if err != nil || addr.Zone() != "" || !addr.IsGlobalUnicast() || addr.IsLoopback() {
			return nil, fmt.Errorf("设备固定 IP 无效")
		}
		addresses[i] = addr.Unmap().String()
	}
	slices.Sort(addresses)
	return slices.Compact(addresses), nil
}

func categoryGeoRules(ids []string, available map[string][]string, local ...map[string]localCategory) ([]string, []string) {
	var rules []string
	var missing []string
	for _, category := range trafficCategories {
		if slices.Contains(ids, category.ID) {
			for _, service := range category.Services {
				if available == nil {
					rules = append(rules, "GEOSITE,"+service)
				} else if operands := available[service]; len(operands) > 0 {
					rules = append(rules, operands...)
				} else {
					missing = append(missing, service)
				}
				// The app also serves assets from a domain absent from the GeoSite group.
				if service == "bilibili" {
					rules = append(rules, "DOMAIN-SUFFIX,bilistatic.cn")
				}
			}
		}
	}
	if len(local) > 0 {
		for _, id := range ids {
			for _, domain := range local[0][id].Domains {
				rules = append(rules, "DOMAIN,"+domain)
			}
			for _, suffix := range local[0][id].DomainSuffixes {
				rules = append(rules, "DOMAIN-SUFFIX,"+suffix)
			}
		}
	}
	return rules, missing
}

func logicalRule(op string, operands []string) string {
	list := make([]string, 0, len(operands))
	for _, value := range operands {
		list = append(list, "("+value+")")
	}
	return op + ",(" + strings.Join(list, ",") + ")"
}

func anyRule(rules []string) string {
	if len(rules) == 1 {
		return rules[0]
	}
	return logicalRule("OR", rules)
}

func categorySourceMatch(addresses []string) string {
	sources := make([]string, 0, len(addresses))
	for _, value := range addresses {
		addr := netip.MustParseAddr(value)
		sources = append(sources, "SRC-IP-CIDR,"+netip.PrefixFrom(addr, addr.BitLen()).String())
	}
	return anyRule(sources)
}

func renderCategoryRules(settings categoryPolicy, available map[string][]string, local ...map[string]localCategory) ([]string, []string) {
	deny, missingDeny := categoryGeoRules(settings.Deny, available, local...)
	allow, missingAllow := categoryGeoRules(settings.Allow, available, local...)
	if missing := append(missingDeny, missingAllow...); len(missing) != 0 {
		return nil, missing
	}
	matchSource := categorySourceMatch(settings.Addresses)
	var rules []string
	if len(deny) > 0 {
		rules = append(rules, logicalRule("AND", []string{matchSource, anyRule(deny)}))
	}
	if len(settings.Allow) > 0 {
		if len(allow) == 0 {
			rules = append(rules, matchSource)
		} else {
			matchAllow := anyRule(allow)
			rules = append(rules, logicalRule("AND", []string{matchSource, logicalRule("NOT", []string{matchAllow})}))
		}
	}
	return rules, nil
}

func categoryNames(services []string) []string {
	var names []string
	for _, category := range trafficCategories {
		if slices.ContainsFunc(category.Services, func(service string) bool { return slices.Contains(services, service) }) {
			names = append(names, category.Name)
		}
	}
	return names
}

func (m geoMatcher) matchCategories(hosts []string) []string {
	bucket := m.tx.Bucket(catalogDomains)
	var seen []string
	for _, host := range hosts {
		seen = append(seen, geoNames(bucket, append([]byte{3}, host...))...)
		for name := host; name != ""; {
			seen = append(seen, geoNames(bucket, append([]byte{2}, name...))...)
			_, name, _ = strings.Cut(name, ".")
		}
	}
	return categoryNames(seen)
}
