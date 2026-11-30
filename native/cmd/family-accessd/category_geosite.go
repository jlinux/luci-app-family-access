package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	bolt "go.etcd.io/bbolt"
)

const openClashGeoSite = "/etc/openclash/GeoSite.dat"

type categoryGeoSite struct {
	activeFile  os.FileInfo
	catalogFile os.FileInfo
	groups      map[string][]string
	domains     map[string][]categoryDomain
}

func sameRuleFile(a, b os.FileInfo) bool {
	return a == nil && b == nil ||
		a != nil && b != nil && os.SameFile(a, b) && a.Size() == b.Size() && a.ModTime() == b.ModTime()
}

func (g *categoryGeoSite) rules(p paths, sitePath string) map[string][]string {
	site, _ := os.Stat(sitePath)
	catalog, _ := os.Stat(p.catalogPath())
	if g.groups != nil && sameRuleFile(g.activeFile, site) && sameRuleFile(g.catalogFile, catalog) {
		return g.groups
	}
	groups := map[string][]string{}
	domains := map[string][]categoryDomain{}
	services := categoryServices()
	if site != nil {
		raw, err := os.ReadFile(filepath.Clean(sitePath))
		if err == nil {
			err = walkGeo(context.Background(), raw, func(id string, entries [][]byte, _ bool) error {
				groups[id] = []string{"GEOSITE," + id}
				if services[id] {
					for _, entry := range entries {
						record, err := readGeoRecord(entry, false)
						if err != nil {
							return err
						}
						domains[id] = append(domains[id], newCategoryDomain(byte(record.kind), string(record.value)))
					}
				}
				return nil
			})
		}
		if err != nil {
			groups = map[string][]string{}
			domains = map[string][]categoryDomain{}
		}
	}
	missing := map[string]bool{}
	for _, category := range trafficCategories {
		for _, service := range category.Services {
			if len(groups[service]) == 0 {
				missing[service] = true
			}
		}
	}
	if catalog != nil && len(missing) > 0 {
		if err := p.readCategoryDomains(missing, groups, domains); err != nil {
			// A transient error should be retried on the next policy update.
			g.domains = domains
			return groups
		}
	}
	g.activeFile, g.catalogFile, g.groups, g.domains = site, catalog, groups, domains
	return groups
}

func (p paths) readCategoryDomains(missing map[string]bool, groups map[string][]string, domains map[string][]categoryDomain) error {
	db, err := p.openCatalog()
	if err != nil {
		return err
	}
	defer db.Close()
	return db.View(func(tx *bolt.Tx) error {
		fallback := map[string][]string{}
		fallbackDomains := map[string][]categoryDomain{}
		invalid := map[string]bool{}
		for _, name := range [][]byte{catalogDomains, catalogPatterns} {
			bucket := tx.Bucket(name)
			if bucket == nil {
				return fmt.Errorf("规则索引缺少域名数据")
			}
			err := bucket.ForEach(func(key, _ []byte) error {
				if len(key) < 4 {
					return nil
				}
				value, id, ok := strings.Cut(string(key[1:]), "\x00")
				if !ok || !missing[id] {
					return nil
				}
				prefix, valid := categoryDomainRule(key[0], value)
				if !valid {
					invalid[id] = true
					return nil
				}
				fallback[id] = append(fallback[id], prefix+value)
				fallbackDomains[id] = append(fallbackDomains[id], newCategoryDomain(key[0], value))
				return nil
			})
			if err != nil {
				return err
			}
		}
		for id, rules := range fallback {
			if !invalid[id] {
				slices.Sort(rules)
				groups[id] = slices.Compact(rules)
				domains[id] = fallbackDomains[id]
			}
		}
		return nil
	})
}

func categoryDomainRule(kind byte, value string) (string, bool) {
	switch kind {
	case 0:
		return "DOMAIN-KEYWORD,", value != "" && !strings.ContainsAny(value, ",()\r\n")
	case 1:
		_, err := regexp.Compile(value)
		return "DOMAIN-REGEX,", err == nil && !strings.ContainsAny(value, ",\r\n")
	case 2:
		return "DOMAIN-SUFFIX,", domainName(value) != ""
	case 3:
		return "DOMAIN,", domainName(value) != ""
	default:
		return "", false
	}
}

type categoryDomain struct {
	kind  byte
	value string
	regex *regexp.Regexp
}

func newCategoryDomain(kind byte, value string) categoryDomain {
	rule := categoryDomain{kind: kind, value: value}
	if kind == 1 {
		rule.regex, _ = regexp.Compile(value)
	} else {
		rule.value = strings.ToLower(value)
	}
	return rule
}

func (d categoryDomain) matches(host string) bool {
	switch d.kind {
	case 0:
		return d.value != "" && strings.Contains(host, d.value)
	case 1:
		return d.regex != nil && d.regex.MatchString(host)
	case 2:
		return host == d.value || strings.HasSuffix(host, "."+d.value)
	case 3:
		return host == d.value
	default:
		return false
	}
}

func categoryServices() map[string]bool {
	services := map[string]bool{}
	for _, category := range trafficCategories {
		for _, service := range category.Services {
			services[service] = true
		}
	}
	return services
}
