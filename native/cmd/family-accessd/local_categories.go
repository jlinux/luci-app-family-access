package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/publicsuffix"
)

const maxLocalCategories = 32
const maxCategoryDomains = 64

var localCategoryID = regexp.MustCompile(`^local-[0-9a-f]{16}$`)

type localCategory struct {
	Name           string   `json:"name,omitempty"`
	Domains        []string `json:"domains,omitempty"`
	DomainSuffixes []string `json:"domain_suffixes,omitempty"`
}

func (c localCategory) domainCount() int {
	return len(c.Domains) + len(c.DomainSuffixes)
}

func (c localCategory) matches(host string) bool {
	return slices.Contains(c.Domains, host) || slices.ContainsFunc(c.DomainSuffixes, func(suffix string) bool {
		return host == suffix || strings.HasSuffix(host, "."+suffix)
	})
}

func siteDomain(host string) string {
	site, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		return ""
	}
	return site
}

func builtInCategory(id string) bool {
	return slices.ContainsFunc(trafficCategories, func(c trafficCategory) bool { return c.ID == id })
}

func categoryExists(id string, local ...map[string]localCategory) bool {
	if builtInCategory(id) {
		return true
	}
	if len(local) == 0 {
		return false
	}
	_, found := local[0][id]
	return found
}

func validateLocalCategories(local map[string]localCategory) error {
	if len(local) > maxLocalCategories+len(trafficCategories) {
		return fmt.Errorf("本地分类数量超出上限")
	}
	names := map[string]bool{}
	for _, c := range trafficCategories {
		names[strings.ToLower(c.Name)] = true
	}
	count := 0
	for id, category := range local {
		if !builtInCategory(id) {
			count++
			name := strings.ToLower(category.Name)
			if !localCategoryID.MatchString(id) || !validCategoryName(category.Name) || names[name] {
				return fmt.Errorf("本地分类名称或编号无效")
			}
			names[name] = true
		}
		if category.domainCount() > maxCategoryDomains {
			return fmt.Errorf("分类域名数量无效")
		}
		for _, domain := range category.Domains {
			if domainName(domain) != domain || domain == "" {
				return fmt.Errorf("分类域名无效")
			}
		}
		for _, suffix := range category.DomainSuffixes {
			if domainName(suffix) != suffix || suffix == "" || siteDomain(suffix) != suffix {
				return fmt.Errorf("分类域名后缀无效")
			}
		}
	}
	if count > maxLocalCategories {
		return fmt.Errorf("本地分类数量超出上限")
	}
	return nil
}

func validCategoryName(name string) bool {
	return name != "" && name == strings.TrimSpace(name) && utf8.RuneCountInString(name) <= 60 &&
		!strings.ContainsAny(name, "\r\n\t")
}

func categoryDefinitions(local map[string]localCategory) []trafficCategory {
	out := slices.Clone(trafficCategories)
	var custom []trafficCategory
	for id, category := range local {
		if !builtInCategory(id) {
			custom = append(custom, trafficCategory{ID: id, Name: category.Name})
		}
	}
	slices.SortFunc(custom, func(a, b trafficCategory) int { return strings.Compare(a.Name, b.Name) })
	return append(out, custom...)
}

func validateSharedCategoryDeny(ids []string, local map[string]localCategory) error {
	if len(ids) > len(trafficCategories)+maxLocalCategories {
		return fmt.Errorf("共享黑名单分类数量无效")
	}
	for _, id := range ids {
		if !categoryExists(id, local) {
			return fmt.Errorf("共享黑名单包含不存在的分类")
		}
	}
	slices.Sort(ids)
	return nil
}

func (p paths) setSharedCategoryDeny(input io.Reader) (any, error) {
	var req struct {
		Categories string `json:"categories"`
		Revision   string `json:"revision"`
	}
	if err := decodeInput(input, &req); err != nil {
		return nil, err
	}
	var ids []string
	if err := json.Unmarshal([]byte(req.Categories), &ids); err != nil || ids == nil {
		return nil, fmt.Errorf("请选择有效的共享黑名单分类")
	}
	release, err := p.lock()
	if err != nil {
		return nil, err
	}
	defer release()
	cfg, err := p.configData()
	if err != nil {
		return nil, err
	}
	if cfg.Revision != req.Revision {
		return nil, fmt.Errorf("配置已变更，请刷新后重试")
	}
	if err := validateSharedCategoryDeny(ids, cfg.LocalCategories); err != nil {
		return nil, err
	}
	cfg.SharedCategoryDeny = slices.Compact(ids)
	if err := p.writeConfig(cfg); err != nil {
		return nil, err
	}
	return map[string]bool{"ok": true}, nil
}

type categoryEdit struct {
	Device       string `json:"device"`
	Day          string `json:"day"`
	Category     string `json:"category"`
	Name         string `json:"name"`
	Domain       string `json:"domain"`
	Action       string `json:"action"`
	Address      string `json:"address"`
	Remove       bool   `json:"remove"`
	Suffix       bool   `json:"suffix"`
	Revision     string `json:"revision"`
	Manual       bool   `json:"manual"`
	FromCategory string `json:"from_category"`
	FromDomain   string `json:"from_domain"`
	FromSuffix   bool   `json:"from_suffix"`
}

type categoryImpact struct {
	Window         *window `json:"window,omitempty"`
	Name           string  `json:"name"`
	List           string  `json:"list"`
	Mode           string  `json:"mode"`
	FirstAllowed   bool    `json:"first_allowed,omitempty"`
	Change         string  `json:"change,omitempty"`
	EmptyWhitelist bool    `json:"empty_whitelist,omitempty"`
}

func (c *localCategory) entries(suffix bool) *[]string {
	if suffix {
		return &c.DomainSuffixes
	}
	return &c.Domains
}

func removeCategoryDomain(local map[string]localCategory, id, domain string, suffix bool) error {
	category := local[id]
	entries := category.entries(suffix)
	if !slices.Contains(*entries, domain) {
		return fmt.Errorf("该域名已不在此分类中")
	}
	*entries = slices.DeleteFunc(*entries, func(value string) bool { return value == domain })
	if builtInCategory(id) && category.domainCount() == 0 {
		delete(local, id)
	} else {
		local[id] = category
	}
	return nil
}

func (p paths) editLocalCategory(input io.Reader, save bool) (any, error) {
	var req categoryEdit
	if err := decodeInput(input, &req); err != nil {
		return nil, err
	}
	release, err := p.lock()
	if err != nil {
		return nil, err
	}
	defer release()
	cfg, err := p.configData()
	if err != nil {
		return nil, err
	}
	if save && req.Revision != cfg.Revision {
		return nil, fmt.Errorf("配置已变更，请重新预览")
	}
	if (!req.Manual && req.FromCategory != "") || (req.Manual && req.Action != "") || (req.Remove && req.FromCategory != "") {
		return nil, fmt.Errorf("归类操作无效")
	}
	domain := domainName(req.Domain)
	if domain == "" {
		return nil, fmt.Errorf("请输入有效的完整域名")
	}
	var deviceIndex = slices.IndexFunc(cfg.Devices, func(d policy) bool { return d.ID == req.Device })
	if !req.Remove && !req.Manual {
		if deviceIndex < 0 {
			return nil, fmt.Errorf("此设备未纳管")
		}
		if err := p.confirmObservedDomain(req.Device, req.Day, domain); err != nil {
			return nil, err
		}
	}
	observed := domain
	if req.Suffix {
		domain = siteDomain(domain)
		if domain == "" || (req.Remove && domain != observed) {
			return nil, fmt.Errorf("无法使用该域名及其子域名")
		}
	}
	id, name := req.Category, strings.TrimSpace(req.Name)
	if id == "" && !req.Remove {
		hash := sha256.Sum256([]byte(strings.ToLower(name)))
		id = fmt.Sprintf("local-%x", hash[:8])
		if !validCategoryName(name) || cfg.LocalCategories[id].Name != "" {
			return nil, fmt.Errorf("请输入一个未使用的分类名称")
		}
	} else if !categoryExists(id, cfg.LocalCategories) {
		return nil, fmt.Errorf("分类不存在")
	}
	for _, definition := range categoryDefinitions(cfg.LocalCategories) {
		if definition.ID == id {
			name = definition.Name
			break
		}
	}
	if cfg.LocalCategories == nil {
		cfg.LocalCategories = map[string]localCategory{}
	}
	if req.FromCategory != "" {
		if err := removeCategoryDomain(cfg.LocalCategories, req.FromCategory, domainName(req.FromDomain), req.FromSuffix); err != nil {
			return nil, err
		}
	}
	category := cfg.LocalCategories[id]
	if !builtInCategory(id) && category.Name == "" {
		category.Name = name
	}
	var affected []categoryImpact
	if req.Remove {
		if err := removeCategoryDomain(cfg.LocalCategories, id, domain, req.Suffix); err != nil {
			return nil, err
		}
	} else {
		entries := category.entries(req.Suffix)
		if !slices.Contains(*entries, domain) {
			*entries = append(*entries, domain)
			slices.Sort(*entries)
		}
		cfg.LocalCategories[id] = category
	}
	if err := validateLocalCategories(cfg.LocalCategories); err != nil {
		return nil, err
	}
	firstAllowed := false
	if req.Action != "" {
		if req.Remove || (req.Action != "allow" && req.Action != "deny") {
			return nil, fmt.Errorf("名单操作无效")
		}
		rule := &cfg.Devices[deviceIndex]
		if rule.Categories == nil {
			rule.Categories = &categoryPolicy{}
		}
		lists := rule.Categories
		firstAllowed = req.Action == "allow" && len(lists.Allow) == 0
		if req.Address != "" {
			lists.Addresses = strings.FieldsFunc(req.Address, func(r rune) bool { return r == ',' || r == '，' || r == ' ' })
		}
		lists.Allow = slices.DeleteFunc(lists.Allow, func(value string) bool { return value == id })
		lists.Deny = slices.DeleteFunc(lists.Deny, func(value string) bool { return value == id })
		if req.Action == "allow" {
			lists.Allow = append(lists.Allow, id)
		} else {
			lists.Deny = append(lists.Deny, id)
		}
		if err := rule.validate(cfg.LocalCategories); err != nil {
			return nil, err
		}
	}
	var domains categoryGeoSite
	domains.rules(p, openClashGeoSite)
	classifier := sourceClassifier{local: cfg.LocalCategories, domains: domains.domains, cache: map[string]sourceClassification{}}
	matching := classifier.classify(observed).categories
	for i, rule := range cfg.Devices {
		mode := rule.Mode
		if rule.Paused {
			mode = "pause"
		}
		previewWindow := func(w *window, allow, deny []string) {
			appendImpact := func(category, change string) {
				list := ""
				if slices.Contains(deny, category) {
					list = "deny"
				} else if slices.Contains(allow, category) {
					list = "allow"
				}
				if list == "" {
					return
				}
				emptyWhitelist := list == "allow" && len(allow) > 0 &&
					!slices.ContainsFunc(allow, func(id string) bool {
						return builtInCategory(id) || cfg.LocalCategories[id].domainCount() > 0
					})
				if change != "remove" && slices.ContainsFunc(matching, func(id string) bool { return slices.Contains(deny, id) }) {
					list = "deny"
				}
				affected = append(affected, categoryImpact{Window: w, Name: rule.Name, List: list, Mode: mode, FirstAllowed: i == deviceIndex && firstAllowed, Change: change, EmptyWhitelist: emptyWhitelist})
			}
			switch {
			case req.Remove:
				appendImpact(id, "remove")
			case req.FromCategory == id:
				appendImpact(id, "replace")
			default:
				if req.FromCategory != "" {
					appendImpact(req.FromCategory, "remove")
				}
				appendImpact(id, "add")
			}
		}
		if rule.hasWindowActions() {
			for j := range rule.Windows {
				w := &rule.Windows[j]
				previewWindow(w, w.Allow, w.Deny)
			}
			continue
		}
		var allow, deny []string
		if rule.Mode == "enforce" && len(rule.Windows) != 0 {
			deny = cfg.SharedCategoryDeny
		}
		if rule.Categories != nil {
			allow = rule.Categories.Allow
			deny = append(slices.Clone(deny), rule.Categories.Deny...)
		}
		previewWindow(nil, allow, deny)

	}
	if save {
		if err := p.writeConfig(cfg); err != nil {
			return nil, err
		}
	}
	return map[string]any{"ok": true, "revision": cfg.Revision, "affected": affected, "name": name, "domain": domain,
		"shared_blacklist":      slices.Contains(cfg.SharedCategoryDeny, id),
		"from_shared_blacklist": req.FromCategory != id && slices.Contains(cfg.SharedCategoryDeny, req.FromCategory)}, nil
}
