package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
)

const pollInterval = 4 * time.Second
const metricsInterval = 12 * time.Second

type sampler struct {
	categories        categoryEnforcer
	categoryGeo       categoryGeoSite
	blocked           []string
	controller        clashController
	controllerChecked time.Time
	domainSource      bool
	dns               *dnsListener
	dnsAttempt        time.Time
	dnsIndex          int
	mappings          mappingArchive
	mappingIssue      string
	previousOwners    map[string]string
	sourceFlows       map[string]string
	location          *time.Location
	zoneChecked       time.Time
	zoneKnown         bool
	historyIssue      string
	legacySource      string
	storageBlocked    bool
	previous          map[string]counterSample
	days              []day
	dirtyDays         map[string]bool
	publishDays       map[string]bool
	flush             time.Time
	sampled           time.Time
	dirty             bool
	published         bool
}

func (s *sampler) sample(p paths, owners map[string]string, prefixes []netip.Prefix, now time.Time, cfg config, status health) error {
	if len(owners) == 0 {
		s.previous, s.previousOwners = nil, nil
		s.domainSource = false
		return nil
	}
	file, err := os.Open(p.conntrack)
	if err != nil {
		s.previous, s.previousOwners = nil, nil
		return err
	}
	defer file.Close()
	if now.Sub(s.controllerChecked) >= time.Minute {
		s.controller = discoverOpenClash()
		s.controllerChecked = now
	}
	proxied := map[flowTuple]bool{}
	domains, available := s.controller.currentDomains(owners, proxied)
	s.domainSource = available
	evidence := domainEvidence{clash: domains, proxied: proxied, now: time.Now()}
	if s.dns != nil {
		evidence.dns = s.dns.candidate
	}
	current, increments, err := collect(file, owners, prefixes, s.previous, s.previousOwners, 24000, evidence)
	if err != nil {
		s.previous, s.previousOwners = nil, nil
		return err
	}
	baseline := s.previousOwners == nil
	s.previous, s.previousOwners = current, owners
	s.sampled = now
	today := now.Format(time.DateOnly)
	index := slices.IndexFunc(s.days, func(entry day) bool { return entry.Date == today })
	if index < 0 {
		s.days = append(s.days, day{Date: today, Devices: make(map[string]usage)})
		cutoff := now.AddDate(0, 0, -6).Format(time.DateOnly)
		s.days = slices.DeleteFunc(s.days, func(old day) bool { return old.Date < cutoff })
		s.markHistoryChanged(today)
		slices.SortFunc(s.days, func(a, b day) int { return strings.Compare(a.Date, b.Date) })
		index = slices.IndexFunc(s.days, func(entry day) bool { return entry.Date == today })
	}
	currentDay := &s.days[index]
	if baseline {
		// Consolidate today's legacy source keys before enforcing the daily limit.
		for id, rows := range currentDay.Sources {
			currentDay.Sources[id] = groupSourceRows(rows)
		}
	}
	if currentDay.Devices == nil {
		currentDay.Devices = make(map[string]usage)
	}
	if currentDay.Targets == nil {
		currentDay.Targets = make(map[string]map[string]usage)
	}
	for _, increment := range increments {
		if _, known := currentDay.Devices[increment.device]; !known && len(currentDay.Devices) >= maxDevices {
			continue
		}
		addUsage(currentDay.Devices, increment.device, increment.bytes)
		targets := currentDay.Targets[increment.device]
		if targets == nil {
			targets = make(map[string]usage)
			currentDay.Targets[increment.device] = targets
		}
		addUsage(targets, increment.target, increment.bytes)
		if currentDay.LastAccess == nil {
			currentDay.LastAccess = make(map[string]map[string]int64)
		}
		lastAccess := currentDay.LastAccess[increment.device]
		if lastAccess == nil {
			lastAccess = make(map[string]int64)
			currentDay.LastAccess[increment.device] = lastAccess
		}
		lastAccess[increment.address] = max(lastAccess[increment.address], now.Unix())
		s.mappings.record(increment.target, today)
	}
	s.observeDownloads(p, currentDay, cfg, status, current, increments, now, baseline)
	if len(increments) != 0 {
		s.markHistoryChanged(today)
	}
	return nil
}

func addUsage(values map[string]usage, key string, increment usage) {
	record := values[key]
	record.Upload += increment.Upload
	record.Download += increment.Download
	values[key] = record
}

func (p paths) publish(topic string, value any) error {
	return writeJSON(filepath.Join(p.runtime, topic+".json"), value, false)
}

func (p paths) tick(s *sampler, hasRules *bool) error {
	release, err := p.lock()
	if err != nil {
		return err
	}
	defer release()
	now := time.Now()
	if now.Sub(s.zoneChecked) >= time.Minute {
		s.location, s.zoneKnown = openWrtLocation()
		s.zoneChecked = now
	}
	now = now.In(s.location)
	status := health{Updated: now.Format(time.RFC3339), Timezone: s.location.String(), Devices: []device{}, Active: []string{}, Accounting: "partial", HistoryIssue: s.historyIssue, MappingIssue: s.mappingIssue}
	cfg, cfgErr := p.configData()
	index, iface, prefixes, hosts, lanErr := lanInterface()
	status.LAN = iface
	if lanErr == nil {
		status.Devices, lanErr = inventory(iface, prefixes, p.leases, now)
	}
	hooks, allowed, reason := eligible(iface)
	status.CanEnforce, status.Reason = allowed, reason
	if lanErr != nil || cfgErr != nil {
		status.CanEnforce = false
		status.Reason = "无法验证 LAN 或设备设置"
	} else if !s.zoneKnown {
		status.CanEnforce = false
		status.Reason = "无法确认路由器时区，当前使用 UTC 记录"
	}
	owners := map[string]string{}
	if lanErr == nil && cfgErr == nil {
		owners = ownerMap(status.Devices, cfg.config, prefixes)
	}
	s.collectDNSMappings()
	status.DNSCapture = s.updateDNS(index, hosts, owners, cfg.config, now)
	if s.dns != nil {
		s.dns.mu.Lock()
		status.DNSEvictions, status.DNSDropped = s.dns.evictions, s.dns.dropped
		s.dns.mu.Unlock()
	}
	scheduled := scheduledCategories{}
	firstBatch := cfg.config
	held := map[string]bool{}
	if status.CanEnforce {
		scheduled = categorySchedule(cfg.config, owners, now, func() map[string][]string {
			return s.categoryGeo.rules(p, openClashGeoSite)
		})
		firstBatch.categoryGuard = map[string]bool{}
		for i, rule := range cfg.Devices {
			lists, required := scheduled.required[rule.ID]
			wasBlocked := slices.Contains(s.blocked, rule.ID)
			hold := wasBlocked && slices.Contains(scheduled.active, rule.ID)
			if required {
				firstBatch.categoryGuard[rule.ID] = true
				if hooks.offloaded {
					scheduled.issues[rule.ID] = "当前流量卸载路径无法确认名单覆盖"
				}
				hold = wasBlocked || scheduled.issues[rule.ID] != "" ||
					slices.ContainsFunc(lists.Addresses, func(ip string) bool {
						return scheduled.bySource[ip] != s.categories.sources[ip] || s.categories.pendingClose[ip]
					})
			}
			if hold {
				if len(held) == 0 {
					firstBatch.Devices = slices.Clone(cfg.Devices)
				}
				held[rule.ID] = true
				firstBatch.Devices[i].Paused = true
			}
		}
	}
	applyTimeRules(firstBatch, iface, prefixes, owners, now, hooks, &status, hasRules)
	if !status.CanEnforce {
		scheduled = scheduledCategories{}
	}
	status.CategoryAddress = scheduled.addressIssue
	status.CategoryActive, err = s.categories.sync(p, scheduled, now)
	status.sharedCategoryDeny = scheduled.sharedActive
	if err != nil {
		status.CategoryIssue = err.Error()
	}
	status.ScheduleStatus = map[string]activeSchedule{}
	if status.CanEnforce {
		finalBatch := cfg.config
		finalBatch.categoryGuard = firstBatch.categoryGuard
		var restricted bool
		finalBatch, restricted = confirmWindowPolicies(finalBatch, scheduled, &status)
		if len(held) > 0 || restricted {
			applyTimeRules(finalBatch, iface, prefixes, owners, now, hooks, &status, hasRules)
		}
		if !status.CanEnforce {
			status.CategoryActive, status.CategoryAddress = nil, nil
			if _, err := s.categories.sync(p, scheduledCategories{}, now); err != nil {
				status.CategoryIssue = err.Error()
			}
		}
	}
	for _, rule := range cfg.Devices {
		if rule.hasWindowActions() {
			resolved := rule.scheduleAt(now)
			resolved.Issue = status.ScheduleStatus[rule.ID].Issue
			status.ScheduleStatus[rule.ID] = resolved
		}
	}
	s.blocked = status.Active

	if lanErr == nil && cfgErr == nil && now.Sub(s.sampled) >= metricsInterval {
		if err := s.sample(p, owners, prefixes, now, cfg.config, status); err != nil {
			status.Issue = "当前无法读取连接计数"
		}
	} else if lanErr != nil || cfgErr != nil {
		s.previous, s.previousOwners = nil, nil
	}
	if err := s.checkpoint(p, now); err != nil {
		status.Issue = "流量历史暂时无法保存"
	}
	if !s.published {
		if err := s.publishHistory(p); err != nil {
			return err
		}
	}
	status.DomainSource = s.domainSource
	return p.publish("status", status)
}

func applyTimeRules(cfg config, iface string, prefixes []netip.Prefix, owners map[string]string, now time.Time, hooks lanHooks, status *health, hasRules *bool) {
	if status.CanEnforce {
		batch, active := renderRules(iface, prefixes, owners, cfg, now, hooks)
		hasGuard := len(cfg.categoryGuard) > 0
		if len(active) == 0 && !hasGuard && !*hasRules {
			return
		}
		if err := applyRules(batch); err == nil {
			*hasRules = len(active) > 0 || hasGuard
			status.Active = active
			return
		}
		status.Issue = "规则更新失败，正在撤回"
		status.CanEnforce = false
		status.Reason = status.Issue
		*hasRules = true
	}
	status.Active = []string{}
	if *hasRules {
		if err := clearRules(); err != nil {
			status.Issue = "规则撤回失败，内核计时器将自动过期"
		} else {
			*hasRules = false
		}
	}
}

func (p paths) run() error {
	s := sampler{}
	s.loadHistory(p, legacyUsagePath)
	// Capture startup history before the rolling traffic window can remove older data.
	s.mappings.legacyHistory = slices.Clone(s.days)
	s.saveMappings(p, time.Now())
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	rulesDone := make(chan struct{})
	go func() {
		defer close(rulesDone)
		p.runSubscriptions(ctx)
	}()
	hasRules := true
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()
	for ctx.Err() == nil {
		if err := p.tick(&s, &hasRules); err != nil {
			fmt.Fprintln(os.Stderr, err)
		}
		// Persist on the sampling thread, outside the policy lock.
		s.saveMappings(p, time.Now())
		select {
		case <-ctx.Done():
		case <-ticker.C:
		}
	}
	s.stopDNS()
	now := time.Now()
	s.flush = time.Time{}
	s.mappings.flushed = time.Time{}
	err := errors.Join(p.clear(), s.mappings.checkpoint(p, now), s.checkpoint(p, now))
	<-rulesDone
	return err
}

func (s *sampler) saveMappings(p paths, now time.Time) {
	if err := s.mappings.checkpoint(p, now); err != nil {
		s.mappingIssue = "域名映射暂时无法保存"
	} else if s.mappings.migrated {
		s.mappingIssue = ""
		if s.mappings.migrationIssue != nil {
			s.mappingIssue = "部分旧版域名映射无法导入，原文件已保留"
		}
	}
}

func (p paths) clear() error {
	release, err := p.lock()
	if err != nil {
		return err
	}
	defer release()
	return errors.Join(clearRules(), p.clearCategories())
}

func (p paths) applyCall(method string, input io.Reader) (any, error) {
	switch method {
	case "status":
		cfg, cfgErr := p.configData()
		status := health{Devices: []device{}, Active: []string{}}
		healthErr := readJSON(filepath.Join(p.runtime, "status.json"), &status)
		updated, _ := time.Parse(time.RFC3339, status.Updated)
		if healthErr != nil || time.Since(updated) > 3*pollInterval {
			status.CanEnforce = false
			status.Reason = "采集服务尚未启动或暂时不可用"
			status.DNSCapture = ""
			status.DNSEvictions, status.DNSDropped = 0, 0
			status.DomainSource = false
			status.Active = []string{}
			status.CategoryActive, status.CategoryAddress = nil, nil
			status.ScheduleStatus = nil
			status.CategoryIssue = status.Reason
		}
		days := []day{}
		if err := readJSON(filepath.Join(p.runtime, "usage-summary.json"), &days); err != nil {
			status.Issue = "当前流量快照无法读取"
			days = []day{}
		}
		for i := range days {
			days[i].Targets = nil
			days[i].LastAccess = nil
		}
		var configIssue string
		if cfgErr != nil {
			configIssue = "设备设置无法读取。可恢复备份，或将损坏文件备份后重置。"
			status.CanEnforce = false
			status.Active = []string{}
			status.CategoryActive, status.CategoryAddress = nil, nil
		}
		migration := map[string][]window{}
		for _, rule := range cfg.Devices {
			if len(rule.Windows) > 0 && !rule.hasWindowActions() {
				migration[rule.ID] = rule.migrateWindows(cfg.SharedCategoryDeny)
			}
		}
		return map[string]any{
			"ok": true, "state": status, "policies": cfg.Devices, "usage": days,
			"config_issue": configIssue, "invalid": cfg.Invalid, "revision": cfg.Revision,
			"categories": categoryDefinitions(cfg.LocalCategories), "local_categories": cfg.LocalCategories,
			"shared_category_deny": cfg.SharedCategoryDeny,
			"schedule_migration":   migration,
		}, nil
	case "targets":
		return p.targetDetails(input)
	case "observe_change":
		return p.setSourceObservation(input)
	case "observed_sources":
		return p.observedSources(input)
	case "category_preview", "category_edit":
		return p.editLocalCategory(input, method == "category_edit")
	case "shared_category_deny_change":
		return p.setSharedCategoryDeny(input)
	case "mappings":
		return p.mappingDetails(input)
	case "mapping_export":
		return p.exportMappings(input)
	case "mapping_clear":
		return p.clearMappings()
	case "subscriptions":
		return p.subscriptions(input)
	case "subscription_change":
		return p.changeSubscription(input)
	case "group":
		if err := p.groupDomain(input); err != nil {
			return nil, err
		}
		return map[string]bool{"ok": true}, nil
	case "change":
		var request struct {
			Rule     string  `json:"rule"`
			Remove   bool    `json:"remove"`
			Revision *string `json:"revision"`
		}
		if err := decodeInput(input, &request); err != nil {
			return nil, err
		}
		var update struct {
			policy
			Note           *string `json:"note"`
			ObserveSources *bool   `json:"observe_sources"`
		}
		if err := json.Unmarshal([]byte(request.Rule), &update); err != nil {
			return nil, err
		}
		rule := update.policy
		if update.Note != nil {
			rule.Note = *update.Note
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
		if request.Revision != nil && *request.Revision != cfg.Revision {
			return nil, fmt.Errorf("设置已变更，请刷新后重新检查时段")
		}
		if request.Remove {
			rule.ID, err = deviceID(rule.ID)
			if err != nil {
				return nil, err
			}
		} else {
			if err := rule.validate(cfg.LocalCategories); err != nil {
				return nil, err
			}
			if index := slices.IndexFunc(cfg.Devices, func(old policy) bool { return old.ID == rule.ID }); index >= 0 {
				if update.Note == nil {
					rule.Note = cfg.Devices[index].Note
				}
				rule.ObserveSources = cfg.Devices[index].ObserveSources
			}
			if update.ObserveSources != nil {
				rule.ObserveSources = *update.ObserveSources
			}
			if rule.Mode == "enforce" && len(rule.Windows) == 0 && !rule.Paused {
				return nil, fmt.Errorf("按时段上网至少需要一个允许时段")
			}
			if rule.Mode == "enforce" && !slices.ContainsFunc(cfg.Devices, func(old policy) bool {
				return old.ID == rule.ID && old.Mode == "enforce"
			}) {
				var status health
				err := readJSON(filepath.Join(p.runtime, "status.json"), &status)
				updated, _ := time.Parse(time.RFC3339, status.Updated)
				if err != nil || !status.CanEnforce || time.Since(updated) > 3*pollInterval {
					return nil, fmt.Errorf("暂时无法启用执行规则")
				}
			}
		}
		cfg.config, err = updatedConfig(cfg.config, rule, request.Remove)
		if err != nil {
			return nil, err
		}
		if err := p.writeConfig(cfg); err != nil {
			return nil, err
		}
		return map[string]bool{"ok": true}, nil
	case "repair":
		var request struct {
			Revision string `json:"revision"`
			Index    *int   `json:"index"`
		}
		if err := decodeInput(input, &request); err != nil {
			return nil, err
		}
		if request.Index == nil {
			return nil, fmt.Errorf("缺少修复条目")
		}
		release, err := p.lock()
		if err != nil {
			return nil, err
		}
		defer release()
		cfg, _ := p.configData()
		if err := p.repairConfig(cfg, request.Revision, *request.Index); err != nil {
			return nil, err
		}
		return map[string]bool{"ok": true}, nil
	default:
		return nil, fmt.Errorf("方法不可用")
	}
}

func main() {
	p := systemPaths()
	var err error
	switch {
	case len(os.Args) == 2 && os.Args[1] == "run":
		err = p.run()
	case len(os.Args) == 2 && os.Args[1] == "clear":
		err = p.clear()
	case len(os.Args) == 2 && os.Args[1] == "list":
		fmt.Println(`{"status":{},"targets":{"id":"String","day":"String","page":32,"query":"String","grouped":true,"target_group":"String"},"observe_change":{"id":"String","enabled":true},"observed_sources":{"id":"String","day":"String","filter":"String","page":32,"query":"String"},"category_preview":{"device":"String","day":"String","category":"String","name":"String","domain":"String","action":"String","address":"String","remove":true,"suffix":true,"manual":true,"from_category":"String","from_domain":"String","from_suffix":true,"revision":"String"},"category_edit":{"device":"String","day":"String","category":"String","name":"String","domain":"String","action":"String","address":"String","remove":true,"suffix":true,"manual":true,"from_category":"String","from_domain":"String","from_suffix":true,"revision":"String"},"shared_category_deny_change":{"categories":"String","revision":"String"},"mappings":{"page":32,"query":"String"},"mapping_export":{"after":"String"},"mapping_clear":{},"subscriptions":{"page":32,"query":"String"},"subscription_change":{"id":"String","action":"String"},"group":{"domain":"String","group":"String"},"change":{"rule":"String","remove":true,"revision":"String"},"repair":{"revision":"String","index":32}}`)
	case len(os.Args) == 3 && os.Args[1] == "call":
		result, rpcErr := p.applyCall(os.Args[2], os.Stdin)
		if rpcErr != nil {
			result = map[string]any{"ok": false, "error": rpcErr.Error()}
		}
		err = json.NewEncoder(os.Stdout).Encode(result)
	default:
		err = fmt.Errorf("family-accessd: run, clear, list or call <method>")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
