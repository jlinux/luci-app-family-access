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

type targetRow struct {
	Address string `json:"address"`
	Domain  string `json:"domain,omitempty"`
	Group   string `json:"group,omitempty"`
	usage
}

type targetPage struct {
	OK    bool        `json:"ok"`
	Rows  []targetRow `json:"rows"`
	Total int         `json:"total"`
	Size  int         `json:"page_size"`
	Apps  []targetRow `json:"apps"`
}

func paginateTargets(details map[string]usage, groups map[string]string, page int, query string) targetPage {
	out := targetPage{OK: true, Rows: []targetRow{}, Apps: []targetRow{}, Size: targetPageSize}
	var rows []targetRow
	apps := map[string]usage{}
	query = strings.ToLower(strings.TrimSpace(query))
	for key, counts := range details {
		host, addr, ok := strings.Cut(key, "|")
		if !ok {
			addr, host = key, ""
		}
		app := ""
		if host != "" {
			app = groups[host]
		}
		if !strings.Contains(strings.ToLower(addr+" "+host+" "+app), query) {
			continue
		}
		rows = append(rows, targetRow{Address: addr, Domain: host, Group: app, usage: counts})
		if app != "" {
			addUsage(apps, app, counts)
		}
	}
	sort.Slice(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		if a.Upload+a.Download != b.Upload+b.Download {
			return a.Upload+a.Download > b.Upload+b.Download
		}
		if a.Domain != b.Domain {
			return a.Domain < b.Domain
		}
		return a.Address < b.Address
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
		return paginateTargets(days[index].Targets[id], groups, request.Page, request.Query), nil
	}
	return paginateTargets(nil, groups, request.Page, request.Query), nil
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
