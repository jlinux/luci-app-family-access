package main

import (
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

const targetPageSize = 50
const targetHistoryLimit = 8

type targetRow struct {
	LastAccess   int64        `json:"last_access,omitempty"`
	Address      string       `json:"address"`
	Domain       string       `json:"domain,omitempty"`
	DNS          []string     `json:"dns,omitempty"`
	Inferred     bool         `json:"inferred,omitempty"`
	Group        string       `json:"group,omitempty"`
	Subscribed   bool         `json:"subscribed,omitempty"`
	AppHint      string       `json:"app_hint,omitempty"`
	History      []mappingRow `json:"history,omitempty"`
	HistoryTotal int          `json:"history_total,omitempty"`
	Categories   []string     `json:"categories,omitempty"`
	usage
}

type domainCoverage struct {
	Matched   usage `json:"matched"`
	Candidate usage `json:"candidate"`
	Unknown   usage `json:"unknown"`
}

type targetPage struct {
	OK       bool           `json:"ok"`
	Rows     []targetRow    `json:"rows"`
	Total    int            `json:"total"`
	Size     int            `json:"page_size"`
	Apps     []targetRow    `json:"apps"`
	Coverage domainCoverage `json:"coverage"`
	Groups   []targetGroup  `json:"groups,omitempty"`
}

type targetGroup struct {
	Key          string         `json:"key"`
	Name         string         `json:"name"`
	AddressCount int            `json:"address_count"`
	LastAccess   int64          `json:"last_access,omitempty"`
	Coverage     domainCoverage `json:"coverage"`
	usage
}

type targetGroupTotals struct {
	targetGroup
	addresses map[string]struct{}
	matched   bool
}

func (row targetRow) sourceKey() (key, name string) {
	if row.Inferred && row.Domain != "" {
		return sourceKey("", []string{row.Domain}, row.Address)
	}
	return sourceKey(row.Domain, row.DNS, row.Address)
}

type targetView struct {
	grouped bool
	key     string
}

func paginateTargets(details map[string]usage, lastAccess map[string]int64, groups map[string]string, page int, query string, rules ruleMatcher, historical map[string][]mappingRow) targetPage {
	return buildTargetPage(details, lastAccess, groups, page, query, rules, historical, targetView{})
}

func buildTargetPage(details map[string]usage, lastAccess map[string]int64, groups map[string]string, page int, query string, rules ruleMatcher, historical map[string][]mappingRow, view targetView) targetPage {
	out := targetPage{OK: true, Rows: []targetRow{}, Apps: []targetRow{}, Size: targetPageSize}
	var rows []targetRow
	apps := map[string]usage{}
	totals := map[string]*targetGroupTotals{}
	query = strings.ToLower(strings.TrimSpace(query))
	if view.grouped {
		query = strings.TrimSuffix(strings.TrimPrefix(query, "*."), ".")
	}
	searchDomain := view.grouped && domainName(query) != ""
	matchesDomain := func(host string) bool { return host == query || siteDomain(host) == query }
	matcher, _ := rules.(interface{ matchCategories([]string) []string })
	for key, counts := range details {
		host, addr, ok := strings.Cut(key, "|")
		if !ok {
			addr, host = key, ""
		}
		host, inferred := strings.CutPrefix(host, "?")
		label, dns := strings.CutPrefix(host, "~")
		row := targetRow{Address: addr, Domain: host, Inferred: inferred, LastAccess: lastAccess[addr], usage: counts}
		if dns {
			row.Domain, row.Inferred = "", true
			row.DNS = strings.Split(label, ",")
		}
		var group *targetGroupTotals
		if view.grouped || view.key != "" {
			groupKey, name := row.sourceKey()
			if view.key != "" && view.key != groupKey {
				continue
			}
			if view.grouped {
				group = totals[groupKey]
				if group == nil {
					group = &targetGroupTotals{targetGroup: targetGroup{Key: groupKey, Name: name}, addresses: map[string]struct{}{}}
					totals[groupKey] = group
				}
				group.addresses[addr] = struct{}{}
				group.LastAccess = max(group.LastAccess, row.LastAccess)
				group.Upload += counts.Upload
				group.Download += counts.Download
				addTargetCoverage(&group.Coverage, row)
			}
		}
		addTargetCoverage(&out.Coverage, row)
		app := ""
		searchNames := label
		domainMatch := searchDomain && (matchesDomain(row.Domain) || slices.ContainsFunc(row.DNS, matchesDomain))
		if row.Inferred {
			names := row.DNS
			if row.Domain != "" {
				names = []string{row.Domain}
			}
			row.AppHint = applicationHints(names, rules)
			if matcher != nil {
				row.Categories = matcher.matchCategories(names)
			}
		} else if row.Domain != "" {
			app = groups[row.Domain]
			if matcher != nil {
				row.Categories = matcher.matchCategories([]string{row.Domain})
			}
			if app == "" && rules != nil {
				app, row.AppHint = rules.matchDomain(row.Domain)
				row.Subscribed = app != ""
			}
		} else {
			suggestions := historical[addressString(addr)]
			row.HistoryTotal = len(suggestions)
			row.History = suggestions[:min(len(suggestions), targetHistoryLimit)]
			allNames := make([]string, 0, len(suggestions))
			for _, suggestion := range suggestions {
				allNames = append(allNames, suggestion.Domain)
				domainMatch = domainMatch || (searchDomain && matchesDomain(suggestion.Domain))
			}
			searchNames = strings.Join(allNames, " ")
			if query != "" && len(suggestions) > targetHistoryLimit {
				for _, suggestion := range suggestions[targetHistoryLimit:] {
					if strings.Contains(suggestion.Domain, query) {
						row.History = append([]mappingRow{suggestion}, row.History[:targetHistoryLimit-1]...)
						break
					}
				}
			}
			names := make([]string, 0, len(row.History))
			for _, candidate := range row.History {
				names = append(names, candidate.Domain)
			}
			row.AppHint = applicationHints(names, rules)
			if matcher != nil {
				row.Categories = matcher.matchCategories(names)
			}
			if row.AppHint == "" && rules != nil {
				var categories []string
				row.AppHint, categories = rules.matchIP(addr)
				if len(row.Categories) == 0 {
					row.Categories = categories
				}
			}
		}
		matches := strings.Contains(strings.ToLower(addr+" "+searchNames+" "+app+" "+row.AppHint+" "+strings.Join(row.Categories, " ")), query)
		if searchDomain {
			matches = domainMatch || (group != nil && group.Name == query)
		}
		if group != nil {
			group.matched = group.matched || matches
		}
		if !matches {
			continue
		}
		row.Group = app
		if !view.grouped {
			rows = append(rows, row)
		}
		if app != "" {
			addUsage(apps, app, counts)
		}
	}
	if view.grouped {
		setTargetGroups(&out, totals, page)
	}
	sort.Slice(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		if a.LastAccess != b.LastAccess {
			return a.LastAccess > b.LastAccess
		}
		if a.Upload+a.Download != b.Upload+b.Download {
			return a.Upload+a.Download > b.Upload+b.Download
		}
		if a.Domain != b.Domain {
			return a.Domain < b.Domain
		}
		if a.Inferred != b.Inferred {
			return !a.Inferred
		}
		if a.Address != b.Address {
			return a.Address < b.Address
		}
		return slices.Compare(a.DNS, b.DNS) < 0
	})
	if !view.grouped {
		out.Total = len(rows)
	}
	if !view.grouped && page >= 0 && page <= len(rows)/targetPageSize {
		start := page * targetPageSize
		out.Rows = append(out.Rows, rows[start:min(start+targetPageSize, len(rows))]...)
	}
	for group, counts := range apps {
		out.Apps = append(out.Apps, targetRow{Group: group, usage: counts})
	}
	sort.Slice(out.Apps, func(i, j int) bool { return out.Apps[i].Group < out.Apps[j].Group })
	return out
}

func addTargetCoverage(coverage *domainCoverage, row targetRow) {
	bucket := &coverage.Unknown
	if row.Inferred {
		bucket = &coverage.Candidate
	} else if row.Domain != "" {
		bucket = &coverage.Matched
	}
	bucket.Upload += row.Upload
	bucket.Download += row.Download
}

func setTargetGroups(out *targetPage, totals map[string]*targetGroupTotals, page int) {
	var groups []targetGroup
	for _, group := range totals {
		if group.matched {
			group.AddressCount = len(group.addresses)
			groups = append(groups, group.targetGroup)
		}
	}
	sort.Slice(groups, func(i, j int) bool {
		a, b := groups[i], groups[j]
		if a.LastAccess != b.LastAccess {
			return a.LastAccess > b.LastAccess
		}
		if a.Upload+a.Download != b.Upload+b.Download {
			return a.Upload+a.Download > b.Upload+b.Download
		}
		return a.Key < b.Key
	})
	out.Total = len(groups)
	if page >= 0 && page <= len(groups)/targetPageSize {
		start := page * targetPageSize
		out.Groups = groups[start:min(start+targetPageSize, len(groups))]
	}
}

func applicationHints(names []string, rules ruleMatcher) string {
	if rules == nil {
		return ""
	}
	var hints []string
	for _, name := range names {
		group, candidates := rules.matchDomain(name)
		if group != "" {
			hints = append(hints, group)
		}
		if candidates != "" {
			hints = append(hints, strings.Split(candidates, "、")...)
		}
	}
	slices.Sort(hints)
	return strings.Join(slices.Compact(hints), "、")
}

func (p paths) groupsPath() string {
	return filepath.Join(filepath.Dir(p.config), "groups.json")
}

func (p paths) targetDetails(input io.Reader) (targetPage, error) {
	var request struct {
		ID          string `json:"id"`
		Day         string `json:"day"`
		Page        int    `json:"page"`
		Query       string `json:"query"`
		Grouped     bool   `json:"grouped"`
		TargetGroup string `json:"target_group"`
	}
	if err := decodeInput(input, &request); err != nil {
		return targetPage{}, err
	}
	id, err := deviceID(request.ID)
	if err != nil {
		return targetPage{}, err
	}
	if _, err := time.Parse(time.DateOnly, request.Day); err != nil {
		return targetPage{}, fmt.Errorf("日期格式无效")
	}

	entry, err := p.targetDay(request.Day)
	if err != nil {
		return targetPage{}, err
	}
	var groups map[string]string
	if err := readJSON(p.groupsPath(), &groups); err != nil {
		return targetPage{}, fmt.Errorf("应用分组无法读取")
	}
	rules, closeRules := p.activeRules()
	defer closeRules()
	details := entry.Targets[id]
	view := targetView{grouped: request.Grouped && request.TargetGroup == "", key: request.TargetGroup}
	return buildTargetPage(details, entry.LastAccess[id], groups, request.Page, request.Query, rules, p.historicalDomains(details, []day{entry}), view), nil
}

func (p paths) groupDomain(input io.Reader) error {
	var request struct {
		Domain string `json:"domain"`
		Group  string `json:"group"`
	}
	if err := decodeInput(input, &request); err != nil {
		return err
	}
	host := domainName(request.Domain)
	group := strings.TrimSpace(request.Group)
	if host == "" || utf8.RuneCountInString(group) > 60 {
		return fmt.Errorf("域名无效或分组名称超过 60 字")
	}
	release, err := p.lock()
	if err != nil {
		return err
	}
	defer release()
	groups := map[string]string{}
	if err := readJSON(p.groupsPath(), &groups); err != nil {
		return err
	}
	if groups == nil {
		groups = map[string]string{}
	}
	if group == "" {
		delete(groups, host)
	} else {
		groups[host] = group
	}
	return writeJSON(p.groupsPath(), groups, true)
}
