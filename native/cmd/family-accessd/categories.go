package main

import (
	"fmt"
	"io"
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

func (r *policy) validateCategories() error {
	if r.Categories == nil {
		return nil
	}
	settings := r.Categories
	if len(settings.Allow)+len(settings.Deny) == 0 {
		r.Categories = nil
		return nil
	}
	for _, list := range [][]string{settings.Allow, settings.Deny} {
		if len(list) > len(trafficCategories) {
			return fmt.Errorf("分类数量无效")
		}
		slices.Sort(list)
		for _, id := range list {
			if !slices.ContainsFunc(trafficCategories, func(c trafficCategory) bool { return c.ID == id }) {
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
	if addr, err := netip.ParseAddr(r.ID); err == nil {
		settings.Addresses = []string{addr.String()}
		return nil
	}
	if len(settings.Addresses) == 0 || len(settings.Addresses) > 8 {
		return fmt.Errorf("请填写设备的固定 IPv4 或 IPv6 地址")
	}
	for i, value := range settings.Addresses {
		addr, err := netip.ParseAddr(strings.TrimSpace(value))
		if err != nil || addr.Zone() != "" || !addr.IsGlobalUnicast() || addr.IsLoopback() {
			return fmt.Errorf("设备固定 IP 无效")
		}
		settings.Addresses[i] = addr.Unmap().String()
	}
	slices.Sort(settings.Addresses)
	settings.Addresses = slices.Compact(settings.Addresses)
	return nil
}

func categoryGeoRules(ids []string) []string {
	var rules []string
	for _, category := range trafficCategories {
		if slices.Contains(ids, category.ID) {
			for _, service := range category.Services {
				rules = append(rules, "GEOSITE,"+service)
			}
		}
	}
	return rules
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

func renderCategoryRules(settings categoryPolicy) []string {
	sources := make([]string, 0, len(settings.Addresses))
	for _, value := range settings.Addresses {
		addr := netip.MustParseAddr(value)
		sources = append(sources, "SRC-IP-CIDR,"+netip.PrefixFrom(addr, addr.BitLen()).String())
	}
	matchSource := anyRule(sources)
	var rules []string
	if len(settings.Deny) > 0 {
		rules = append(rules, logicalRule("AND", []string{matchSource, anyRule(categoryGeoRules(settings.Deny))})+",REJECT")
	}
	if len(settings.Allow) > 0 {
		matchAllow := anyRule(categoryGeoRules(settings.Allow))
		rules = append(rules, logicalRule("AND", []string{matchSource, logicalRule("NOT", []string{matchAllow})})+",REJECT")
	}
	return rules
}

func (p paths) exportCategoryRules(input io.Reader) (any, error) {
	var request struct {
		ID string `json:"id"`
	}
	if err := decodeInput(input, &request); err != nil {
		return nil, err
	}
	id, err := deviceID(request.ID)
	if err != nil {
		return nil, err
	}
	cfg, err := p.configData()
	if err != nil {
		return nil, err
	}
	for _, rule := range cfg.Devices {
		if rule.ID != id || rule.Categories == nil {
			continue
		}
		rules := renderCategoryRules(*rule.Categories)
		for i, rule := range rules {
			rules[i] = "  - '" + rule + "'"
		}
		return map[string]any{
			"ok": true, "yaml": "rules:\n" + strings.Join(rules, "\n") + "\n", "whitelist": len(rule.Categories.Allow) > 0,
		}, nil
	}
	return nil, fmt.Errorf("请先保存设备的分类规则")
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
