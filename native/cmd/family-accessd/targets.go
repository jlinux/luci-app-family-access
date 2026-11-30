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
}

func paginateTargets(details map[string]usage, lastAccess map[string]int64, groups map[string]string, page int, query string, rules ruleMatcher, historical map[string][]mappingRow) targetPage {
	out := targetPage{OK: true, Rows: []targetRow{}, Apps: []targetRow{}, Size: targetPageSize}
	var rows []targetRow
	apps := map[string]usage{}
	query = strings.ToLower(strings.TrimSpace(query))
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
		bucket := &out.Coverage.Unknown
		if row.Inferred {
			bucket = &out.Coverage.Candidate
		} else if row.Domain != "" {
			bucket = &out.Coverage.Matched
		}
		bucket.Upload += counts.Upload
		bucket.Download += counts.Download
		app := ""
		searchNames := label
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
		if !strings.Contains(strings.ToLower(addr+" "+searchNames+" "+app+" "+row.AppHint+" "+strings.Join(row.Categories, " ")), query) {
			continue
		}
		row.Group = app
		rows = append(rows, row)
		if app != "" {
			addUsage(apps, app, counts)
		}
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
	out.Total = len(rows)
	if page >= 0 && page <= len(rows)/targetPageSize {
		start := page * targetPageSize
		out.Rows = append(out.Rows, rows[start:min(start+targetPageSize, len(rows))]...)
	}
	for group, counts := range apps {
		out.Apps = append(out.Apps, targetRow{Group: group, usage: counts})
	}
	sort.Slice(out.Apps, func(i, j int) bool { return out.Apps[i].Group < out.Apps[j].Group })
	return out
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
		ID    string `json:"id"`
		Day   string `json:"day"`
		Page  int    `json:"page"`
		Query string `json:"query"`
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

	var days []day
	if err := readJSON(filepath.Join(p.runtime, "usage.json"), &days); err != nil {
		return targetPage{}, err
	}
	var groups map[string]string
	if err := readJSON(p.groupsPath(), &groups); err != nil {
		return targetPage{}, fmt.Errorf("应用分组无法读取")
	}
	index := slices.IndexFunc(days, func(d day) bool { return d.Date == request.Day })
	if index >= 0 {
		rules, closeRules := p.activeRules()
		defer closeRules()
		details := days[index].Targets[id]
		return paginateTargets(details, days[index].LastAccess[id], groups, request.Page, request.Query, rules, p.historicalDomains(details, days)), nil
	}
	return paginateTargets(nil, nil, groups, request.Page, request.Query, nil, nil), nil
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
