package main

import (
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
)

const maxObservedSources = 200
const maxSourceExamples = 3

type sourceObservation struct {
	Name              string            `json:"name"`
	Services          []string          `json:"services,omitempty"`
	Domains           []string          `json:"domains,omitempty"`
	Candidates        []string          `json:"candidates,omitempty"`
	IPs               []string          `json:"ips,omitempty"`
	First             int64             `json:"first"`
	Last              int64             `json:"last"`
	Connections       uint64            `json:"connections"`
	Download          uint64            `json:"download"`
	Uncovered         uint64            `json:"uncovered,omitempty"`
	AllowListed       uint64            `json:"allow_listed,omitempty"`
	DenyListed        uint64            `json:"deny_listed,omitempty"`
	Uncertain         uint64            `json:"uncertain,omitempty"`
	ProxyDownload     uint64            `json:"proxy_download,omitempty"`
	VideoCandidate    bool              `json:"video_candidate,omitempty"`
	Video             bool              `json:"video,omitempty"`
	SiteDomains       map[string]string `json:"site_domains,omitempty"`
	CurrentCategories []string          `json:"current_categories,omitempty"`
}

type sourceHistoryMatch struct {
	targetRow
	MatchedDomain string `json:"matched_domain"`
	Evidence      string `json:"evidence"`
}

func addSourceExample(values []string, value string) []string {
	if value != "" && len(values) < maxSourceExamples && !slices.Contains(values, value) {
		return append(values, value)
	}
	return values
}

func commonSourceSite(hosts []string) string {
	if len(hosts) == 0 {
		return ""
	}
	site := siteDomain(hosts[0])
	for _, host := range hosts[1:] {
		if siteDomain(host) != site {
			return ""
		}
	}
	return site
}

func sourceKey(host string, candidates []string, address string) (key, name string) {
	site := siteDomain(host)
	if host == "" {
		site = commonSourceSite(candidates)
	}
	switch {
	case site != "":
		return "site:" + site, site
	case host != "":
		return "domain:" + host, host
	default:
		return "ip:" + address, address
	}
}

type sourceClassifier struct {
	local   map[string]localCategory
	domains map[string][]categoryDomain
	cache   map[string]sourceClassification
	matcher ruleMatcher
	groups  map[string]string
}

type sourceClassification struct {
	app        string
	categories []string
}

func (c sourceClassifier) classify(host string) sourceClassification {
	if host == "" {
		return sourceClassification{}
	}
	if previous, found := c.cache[host]; found {
		return previous
	}
	var result sourceClassification
	for id, category := range c.local {
		if category.matches(host) {
			result.categories = append(result.categories, id)
		}
	}
	var services []string
	for _, category := range trafficCategories {
		matched := false
		for _, service := range category.Services {
			biliStatic := service == "bilibili" && (host == "bilistatic.cn" || strings.HasSuffix(host, ".bilistatic.cn"))
			if biliStatic || slices.ContainsFunc(c.domains[service], func(rule categoryDomain) bool { return rule.matches(host) }) {
				matched = true
				if !broadGeoGroup(service) {
					services = append(services, service)
				}
			}
		}
		if matched {
			result.categories = append(result.categories, category.ID)
		}
	}
	result.app = c.groups[host]
	if result.app == "" && len(services) == 1 {
		result.app = geoDisplay(services[0])
	}
	if result.app == "" && len(services) == 0 && c.matcher != nil {
		result.app, _ = c.matcher.matchDomain(host)
	}
	c.cache[host] = result
	return result
}

func (s *sampler) observeDownloads(p paths, entry *day, cfg config, status health, flows map[string]counterSample, increments []observedTraffic, now time.Time, baseline bool) {
	policies := map[string]policy{}
	for _, rule := range cfg.Devices {
		if rule.ObserveSources && !rule.denied(now) {
			if lists, ok := status.activeWindowLists[rule.ID]; ok {
				rule.Categories = &lists
			}
			if shared := status.sharedCategoryDeny[rule.ID]; len(shared) > 0 {
				var effective categoryPolicy
				if rule.Categories != nil {
					effective = *rule.Categories
				}
				effective.Deny = append(slices.Clone(shared), effective.Deny...)
				rule.Categories = &effective
			}
			policies[rule.ID] = rule
		}
	}
	if len(policies) == 0 {
		s.sourceFlows = nil
		return
	}
	tracked := map[string]string{}
	for key := range flows {
		if previous, found := s.sourceFlows[key]; found {
			tracked[key] = previous
		} else if baseline {
			tracked[key] = entry.Date
		}
	}
	s.sourceFlows = tracked
	if len(increments) == 0 {
		return
	}
	rules, closeRules := p.activeRules()
	defer closeRules()
	s.categoryGeo.rules(p, openClashGeoSite)
	classifier := sourceClassifier{local: cfg.LocalCategories, matcher: rules, domains: s.categoryGeo.domains, cache: map[string]sourceClassification{}}
	_ = readJSON(p.groupsPath(), &classifier.groups)
	for _, sample := range increments {
		if rule, ok := policies[sample.device]; ok && sample.bytes.Download > 0 {
			s.addSourceDownload(entry, rule, status, classifier, sample, now)
		}
	}
}

func (s *sampler) addSourceDownload(entry *day, rule policy, status health, classifier sourceClassifier, sample observedTraffic, now time.Time) {
	host, _, paired := strings.Cut(sample.target, "|")
	var candidates []string
	if !paired {
		host = ""
	} else if strings.HasPrefix(host, "~") || strings.HasPrefix(host, "?") {
		candidates = strings.Split(host[1:], ",")
		host = ""
	}
	classified := classifier.classify(host)
	key, label := sourceKey(host, candidates, sample.address)

	if entry.Sources == nil {
		entry.Sources = map[string]map[string]*sourceObservation{}
	}
	rows := entry.Sources[rule.ID]
	if rows == nil {
		rows = map[string]*sourceObservation{}
		entry.Sources[rule.ID] = rows
	}
	if rows[key] == nil && len(rows) >= maxObservedSources {
		key, label = "other", "其他来源"
	}
	row := rows[key]
	if row == nil {
		row = &sourceObservation{Name: label, First: now.Unix()}
		rows[key] = row
	}
	previous := s.sourceFlows[sample.key]
	if previous != entry.Date {
		row.Connections++
	}
	s.sourceFlows[sample.key] = entry.Date
	row.Last = now.Unix()
	row.Download += sample.bytes.Download
	if sample.proxied {
		row.ProxyDownload += sample.bytes.Download
	}
	if key != "other" {
		row.Video = row.Video || slices.Contains(classified.categories, "video")
		row.VideoCandidate = row.VideoCandidate || videoHostHint(host) || slices.ContainsFunc(candidates, videoHostHint)
		row.Services = addSourceExample(row.Services, classified.app)
		row.Domains = addSourceExample(row.Domains, host)
		row.IPs = addSourceExample(row.IPs, sample.address)
		for _, candidate := range candidates {
			row.Candidates = addSourceExample(row.Candidates, candidate)
		}
	}
	switch sourceCoverage(rule, status, host, classified.categories, sample.proxied) {
	case "allow":
		row.AllowListed += sample.bytes.Download
	case "deny":
		row.DenyListed += sample.bytes.Download
	case "unknown":
		row.Uncertain += sample.bytes.Download
	default:
		row.Uncovered += sample.bytes.Download
	}
}

func sourceCoverage(rule policy, status health, host string, ids []string, proxied bool) string {
	if rule.Mode == "record" || rule.Categories == nil {
		return "uncovered"
	}
	within := func(ids []string, selected []string) bool {
		return slices.ContainsFunc(ids, func(id string) bool { return slices.Contains(selected, id) })
	}
	if host == "" || !proxied || !slices.Contains(status.CategoryActive, rule.ID) {
		return "unknown"
	}
	if within(ids, rule.Categories.Deny) {
		return "deny"
	}
	if within(ids, rule.Categories.Allow) {
		return "allow"
	}
	if len(rule.Categories.Allow) > 0 {
		return "unknown"
	}
	return "uncovered"
}

func (p paths) confirmObservedDomain(id, date, domain string) error {
	if _, err := time.Parse(time.DateOnly, date); err != nil {
		return fmt.Errorf("日期格式无效")
	}
	entry, err := p.targetDay(date)
	if err != nil {
		return err
	}
	for _, row := range entry.Sources[id] {
		if row != nil && slices.Contains(row.Domains, domain) {
			return nil
		}
	}
	return fmt.Errorf("此设备在所选日期没有该域名的确认记录")
}

func videoHostHint(host string) bool {
	return (strings.HasSuffix(host, ".douyincdn.com") && strings.HasPrefix(host, "pull-rtmp-")) ||
		(strings.HasSuffix(host, ".fqnovelvod.com") && strings.Contains(host, "reading-video"))
}

func groupSourceRows(stored map[string]*sourceObservation) map[string]*sourceObservation {
	rows := make(map[string]*sourceObservation, len(stored))
	keys := make([]string, 0, len(stored))
	for key, row := range stored {
		if row != nil {
			keys = append(keys, key)
		}
	}
	// Prefer the new site records when filling the bounded example lists.
	slices.Sort(keys)
	for _, key := range slices.Backward(keys) {
		old := stored[key]
		name, service := old.Name, ""
		site := ""
		switch {
		case strings.HasPrefix(key, "app:"):
			// A full legacy sample list may have dropped hosts from another site.
			if len(old.Domains) < maxSourceExamples {
				site = commonSourceSite(old.Domains)
			}
			service = old.Name
		case strings.HasPrefix(key, "domain:"):
			site = siteDomain(strings.TrimPrefix(key, "domain:"))
		case strings.HasPrefix(key, "ip:") && len(old.Candidates) < maxSourceExamples:
			site = commonSourceSite(old.Candidates)
		}
		if site != "" {
			key, name = "site:"+site, site
		}
		row := rows[key]
		if row == nil {
			row = &sourceObservation{Name: name, First: old.First}
			rows[key] = row
		}
		row.First = min(row.First, old.First)
		row.Last = max(row.Last, old.Last)
		row.Connections += old.Connections
		row.Download += old.Download
		row.Uncovered += old.Uncovered
		row.AllowListed += old.AllowListed
		row.DenyListed += old.DenyListed
		row.Uncertain += old.Uncertain
		row.ProxyDownload += old.ProxyDownload
		row.Video = row.Video || old.Video
		row.VideoCandidate = row.VideoCandidate || old.VideoCandidate ||
			slices.ContainsFunc(old.Domains, videoHostHint) || slices.ContainsFunc(old.Candidates, videoHostHint)
		row.Services = addSourceExample(row.Services, service)
		for _, service := range old.Services {
			row.Services = addSourceExample(row.Services, service)
		}
		for _, host := range old.Domains {
			row.Domains = addSourceExample(row.Domains, host)
		}
		for _, host := range old.Candidates {
			row.Candidates = addSourceExample(row.Candidates, host)
		}
		for _, ip := range old.IPs {
			row.IPs = addSourceExample(row.IPs, ip)
		}
	}
	return rows
}

func (p paths) observedSources(input io.Reader) (any, error) {
	var req struct {
		ID     string `json:"id"`
		Day    string `json:"day"`
		Filter string `json:"filter"`
		Page   int    `json:"page"`
		Query  string `json:"query"`
	}
	if err := decodeInput(input, &req); err != nil {
		return nil, err
	}
	id, err := deviceID(req.ID)
	if err != nil {
		return nil, err
	}
	if _, err := time.Parse(time.DateOnly, req.Day); err != nil {
		return nil, fmt.Errorf("日期格式无效")
	}
	if req.Filter != "" && req.Filter != "uncovered" && req.Filter != "video" && req.Filter != "all" && req.Filter != "pending" {
		return nil, fmt.Errorf("筛选条件无效")
	}
	cfg, err := p.configData()
	if err != nil {
		return nil, err
	}
	if !slices.ContainsFunc(cfg.Devices, func(rule policy) bool { return rule.ID == id }) {
		return nil, fmt.Errorf("此设备未纳管")
	}
	entry, err := p.targetDay(req.Day)
	if err != nil {
		return nil, err
	}
	query := strings.ToLower(strings.TrimSpace(req.Query))
	query = strings.TrimSuffix(strings.TrimPrefix(query, "*."), ".")
	searchDomain := domainName(query) != ""
	matchesDomain := func(host string) bool { return host == query || siteDomain(host) == query }
	rows := []*sourceObservation{}
	for key, row := range groupSourceRows(entry.Sources[id]) {
		row.VideoCandidate = row.VideoCandidate || (row.Download >= 4<<20 && row.Last-row.First >= 12)
		searchNames := row.Name + " " + strings.Join(row.Domains, " ") + " " + strings.Join(row.Candidates, " ") +
			" " + strings.Join(row.IPs, " ") + " " + strings.Join(row.Services, " ")
		if searchDomain {
			if row.Name != query && !slices.ContainsFunc(row.Domains, matchesDomain) && !slices.ContainsFunc(row.Candidates, matchesDomain) {
				continue
			}
		} else if !strings.Contains(strings.ToLower(searchNames), query) {
			continue
		}
		switch req.Filter {
		case "pending":
			if row.Uncovered == 0 && row.Uncertain == 0 {
				continue
			}
		case "", "uncovered":
			if row.Uncovered == 0 {
				continue
			}
		case "video":
			if key == "other" || (!row.Video && !row.VideoCandidate) {
				continue
			}
		}
		rows = append(rows, row)
	}
	slices.SortFunc(rows, func(a, b *sourceObservation) int {
		if a.Download > b.Download {
			return -1
		}
		if a.Download < b.Download {
			return 1
		}
		return strings.Compare(a.Name, b.Name)
	})
	total := len(rows)
	if req.Page < 0 || req.Page > total/targetPageSize {
		rows = rows[:0]
	} else {
		start := req.Page * targetPageSize
		rows = rows[start:min(start+targetPageSize, total)]
	}
	definitions := categoryDefinitions(cfg.LocalCategories)
	for _, row := range rows {
		for _, host := range row.Domains {
			if site := siteDomain(host); site != "" {
				if row.SiteDomains == nil {
					row.SiteDomains = map[string]string{}
				}
				row.SiteDomains[host] = site
			}
		}
		for _, definition := range definitions {
			if slices.ContainsFunc(row.Domains, func(host string) bool {
				return cfg.LocalCategories[definition.ID].matches(host)
			}) {
				row.CurrentCategories = append(row.CurrentCategories, definition.Name)
			}
		}
	}
	response := map[string]any{"ok": true, "rows": rows, "total": total, "page_size": targetPageSize}
	if req.Page == 0 && query != "" {
		details := entry.Targets[id]
		targets := paginateTargets(details, entry.LastAccess[id], nil, 0, query, nil, p.historicalDomains(details, []day{entry}))
		var clues []sourceHistoryMatch
		for _, target := range targets.Rows {
			clue := sourceHistoryMatch{targetRow: target}
			switch {
			case matchesDomain(target.Domain):
				clue.MatchedDomain, clue.Evidence = target.Domain, "connection"
				if target.Inferred {
					clue.Evidence = "port"
				}
			case len(target.DNS) > 0:
				if i := slices.IndexFunc(target.DNS, matchesDomain); i >= 0 {
					clue.MatchedDomain, clue.Evidence = target.DNS[i], "dns"
				}
			default:
				if i := slices.IndexFunc(target.History, func(item mappingRow) bool { return matchesDomain(item.Domain) }); i >= 0 {
					clue.MatchedDomain, clue.Evidence = target.History[i].Domain, "history"
				}
			}
			if clue.MatchedDomain == "" {
				continue
			}
			clues = append(clues, clue)
			if len(clues) == 6 {
				break
			}
		}
		response["history_matches"] = clues
	}
	return response, nil
}

func (p paths) setSourceObservation(input io.Reader) (any, error) {
	var req struct {
		ID      string `json:"id"`
		Enabled *bool  `json:"enabled"`
	}
	if err := decodeInput(input, &req); err != nil {
		return nil, err
	}
	id, err := deviceID(req.ID)
	if err != nil || req.Enabled == nil {
		return nil, fmt.Errorf("设备或观察设置无效")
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
	i := slices.IndexFunc(cfg.Devices, func(rule policy) bool { return rule.ID == id })
	if i < 0 {
		return nil, fmt.Errorf("此设备未纳管")
	}
	cfg.Devices[i].ObserveSources = *req.Enabled
	if err := p.writeConfig(cfg); err != nil {
		return nil, err
	}
	return map[string]bool{"ok": true}, nil
}
