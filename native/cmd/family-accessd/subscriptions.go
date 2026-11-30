package main

import (
	"encoding/json"
	"fmt"
	bolt "go.etcd.io/bbolt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

type subscriptionSource struct {
	ID   string
	Name string
	IPs  bool
}

var subscriptionSources = []subscriptionSource{
	{ID: "bilibili", Name: "哔哩哔哩"},
	{ID: "douyin", Name: "抖音及关联服务"},
	{ID: "youtube", Name: "YouTube"},
	{ID: "telegram", Name: "Telegram", IPs: true},
}

type rulesList struct {
	Entries []string `json:"entries"`
	ETag    string   `json:"etag,omitempty"`
}

type ruleSnapshot struct {
	Domains rulesList `json:"domains"`
	IPs     rulesList `json:"ips"`
	Checked time.Time `json:"checked"`
	Updated time.Time `json:"updated"`
	Error   string    `json:"error,omitempty"`
}

type subscriptionSettings map[string]bool

func (cfg subscriptionSettings) enabled() bool {
	if enabled, exists := cfg[catalogID]; exists {
		return enabled
	}
	for _, source := range subscriptionSources {
		if cfg[source.ID] {
			return true
		}
	}
	return false
}

func (p paths) subscriptionsPath() string {
	return filepath.Join(filepath.Dir(p.config), "subscriptions.json")
}

func (p paths) rulesPath(id string) string {
	return filepath.Join(filepath.Dir(p.config), "rules", id+".json")
}

func (p paths) syncRequestPath(id string) string {
	return filepath.Join(p.runtime, "sync-"+id)
}

func (p paths) subscriptionSettings() (subscriptionSettings, error) {
	cfg := make(subscriptionSettings)
	err := readJSON(p.subscriptionsPath(), &cfg)
	if cfg == nil {
		cfg = make(subscriptionSettings)
	}
	if err != nil {
		return nil, fmt.Errorf("规则订阅设置无法读取")
	}
	return cfg, nil
}

type subscriptionIndex struct {
	exact, suffix map[string][]string
	prefixes      map[netip.Prefix][]string
}

func (p paths) legacyRules(cfg subscriptionSettings) subscriptionIndex {
	index := subscriptionIndex{map[string][]string{}, map[string][]string{}, map[netip.Prefix][]string{}}
	for _, source := range subscriptionSources {
		if !cfg[source.ID] {
			continue
		}
		var snapshot ruleSnapshot
		if err := readJSON(p.rulesPath(source.ID), &snapshot); err != nil {
			continue
		}
		for _, rule := range snapshot.Domains.Entries {
			if suffix, ok := strings.CutPrefix(rule, "+."); ok {
				index.suffix[suffix] = append(index.suffix[suffix], source.Name)
			} else {
				index.exact[rule] = append(index.exact[rule], source.Name)
			}
		}
		for _, rule := range snapshot.IPs.Entries {
			if prefix, err := netip.ParsePrefix(rule); err == nil {
				index.prefixes[prefix] = append(index.prefixes[prefix], source.Name)
			}
		}
	}
	return index
}

func (s subscriptionIndex) matchDomain(host string) (group, candidates string) {
	if len(s.exact) == 0 && len(s.suffix) == 0 {
		return "", ""
	}
	candidatesList := slices.Clone(s.exact[host])
	for name := host; name != ""; {
		candidatesList = append(candidatesList, s.suffix[name]...)
		_, name, _ = strings.Cut(name, ".")
	}
	slices.Sort(candidatesList)
	candidatesList = slices.Compact(candidatesList)
	if len(candidatesList) == 1 {
		return candidatesList[0], ""
	}
	return "", strings.Join(candidatesList, "、")
}

func (s subscriptionIndex) matchIP(host string) (string, []string) {
	if len(s.prefixes) == 0 {
		return "", nil
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return "", nil
	}
	var names []string
	for prefix, apps := range s.prefixes {
		if prefix.Contains(addr) {
			names = append(names, apps...)
		}
	}
	slices.Sort(names)
	return strings.Join(slices.Compact(names), "、"), nil
}

type ruleMatcher interface {
	matchDomain(string) (string, string)
	matchIP(string) (string, []string)
}

func (p paths) activeRules() (ruleMatcher, func()) {
	noop := func() {}
	cfg, err := p.subscriptionSettings()
	if err != nil || !cfg.enabled() {
		return subscriptionIndex{}, noop
	}
	db, err := p.openCatalog()
	if err != nil {
		return p.legacyRules(cfg), noop
	}
	tx, err := db.Begin(false)
	if err != nil {
		db.Close()
		return p.legacyRules(cfg), noop
	}
	if tx.Bucket(catalogDomains) == nil || tx.Bucket(catalogPrefixes) == nil || tx.Bucket(catalogPatterns) == nil {
		tx.Rollback()
		db.Close()
		return p.legacyRules(cfg), noop
	}
	return newGeoMatcher(tx), func() {
		tx.Rollback()
		db.Close()
	}
}

type catalogPage struct {
	OK      bool        `json:"ok"`
	Enabled bool        `json:"enabled"`
	Source  string      `json:"source"`
	Version geoCatalog  `json:"version"`
	Sync    catalogSync `json:"sync"`
	Rows    []geoGroup  `json:"rows"`
	Total   int         `json:"total"`
	Size    int         `json:"page_size"`
	Group   string      `json:"group,omitempty"`
	Hint    string      `json:"hint,omitempty"`
}

func (p paths) subscriptions(input io.Reader) (catalogPage, error) {
	var request struct {
		Page  int    `json:"page"`
		Query string `json:"query"`
	}
	if err := decodeInput(input, &request); err != nil {
		return catalogPage{}, err
	}
	cfg, err := p.subscriptionSettings()
	if err != nil {
		return catalogPage{}, err
	}
	out := catalogPage{OK: true, Enabled: cfg.enabled(), Source: rulesProject, Size: targetPageSize, Rows: []geoGroup{}}
	if err := readJSON(p.catalogStatusPath(), &out.Sync); err != nil {
		out.Sync.Error = "更新状态无法读取"
	}
	db, err := p.openCatalog()
	if os.IsNotExist(err) {
		return out, nil
	}
	if err != nil {
		return out, fmt.Errorf("规则索引无法读取")
	}
	defer db.Close()
	query := strings.ToLower(strings.TrimSpace(request.Query))
	err = db.View(func(tx *bolt.Tx) error {
		if tx.Bucket(catalogMetadata) == nil || tx.Bucket(catalogGroups) == nil {
			return fmt.Errorf("规则索引缺少数据")
		}
		if err := decodeCatalogVersion(tx, &out.Version); err != nil {
			return err
		}
		if addr, err := netip.ParseAddr(query); err == nil {
			out.Hint, _ = (geoMatcher{tx: tx}).matchIP(addr.Unmap().String())
		} else if host := domainName(query); host != "" {
			out.Group, out.Hint = newGeoMatcher(tx).matchDomain(host)
		}
		return tx.Bucket(catalogGroups).ForEach(func(key, raw []byte) error {
			id := string(key)
			name := geoDisplay(id)
			categories := categoryNames([]string{id})
			if !strings.Contains(id, query) && !strings.Contains(strings.ToLower(name), query) &&
				!slices.ContainsFunc(categories, func(category string) bool { return strings.Contains(category, query) }) {
				return nil
			}
			out.Total++
			if request.Page < 0 || (out.Total-1)/out.Size != request.Page {
				return nil
			}
			var group geoGroup
			if err := json.Unmarshal(raw, &group); err != nil {
				return err
			}
			group.Name = name
			group.Categories = categories
			out.Rows = append(out.Rows, group)
			return nil
		})
	})
	return out, err
}

func (p paths) changeSubscription(input io.Reader) (any, error) {
	var request struct {
		ID     string `json:"id"`
		Action string `json:"action"`
	}
	if err := decodeInput(input, &request); err != nil {
		return nil, err
	}
	if request.ID != catalogID {
		return nil, fmt.Errorf("未知的应用规则源")
	}
	if request.Action != "sync" && request.Action != "enable" && request.Action != "disable" {
		return nil, fmt.Errorf("订阅操作无效")
	}
	release, err := p.lockFile("subscriptions.lock")
	if err != nil {
		return nil, err
	}
	defer release()
	cfg, err := p.subscriptionSettings()
	if err != nil {
		return nil, err
	}
	if request.Action == "sync" && !cfg.enabled() {
		return nil, fmt.Errorf("请先启用订阅")
	}
	if request.Action != "sync" {
		cfg[catalogID] = request.Action == "enable"
		if err := writeJSON(p.subscriptionsPath(), cfg, true); err != nil {
			return nil, err
		}
	}
	if cfg.enabled() {
		if err := writeJSON(p.syncRequestPath(catalogID), true, false); err != nil {
			return nil, err
		}
	}
	return map[string]bool{"ok": true}, nil
}
