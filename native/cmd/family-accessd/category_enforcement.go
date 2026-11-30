package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const categoryProvider = "family-access-schedule"
const categoryProviderFile = "family-access-category-rules.yaml"
const categoryProviderLink = "/etc/openclash/" + categoryProviderFile

var errCategoryProviderMissing = errors.New("OpenClash 尚未加载家庭上网管理的分类规则")

type scheduledCategories struct {
	rules        []string
	active       []string
	sharedActive map[string][]string
	addressIssue []string
	bySource     map[string]string
	missing      []string
	required     map[string]categoryPolicy
	issues       map[string]string
}

func categorySchedule(cfg config, owners map[string]string, now time.Time, resolve func() map[string][]string) scheduledCategories {
	scheduled := scheduledCategories{bySource: map[string]string{}, sharedActive: map[string][]string{},
		required: map[string]categoryPolicy{}, issues: map[string]string{}}
	owned := map[string][]string{}
	for address, id := range owners {
		owned[id] = append(owned[id], address)
	}
	var available map[string][]string
	var sharedDeny []string
	var sharedIDs []string
	resolved, sharedResolved := false, false
	for _, rule := range cfg.Devices {
		if rule.Mode != "enforce" || rule.Paused {
			continue
		}
		w := rule.windowAt(now)
		if w == nil || w.Action == "block" ||
			(w.Action == "" && rule.Categories == nil && len(cfg.SharedCategoryDeny) == 0) ||
			(w.Action != "" && !w.listAction()) {
			continue
		}
		if !resolved {
			resolved = true
			if resolve != nil {
				available = resolve()
			}
		}
		if w.listAction() {
			settings := categoryPolicy{Allow: w.Allow, Deny: w.Deny, Addresses: owned[rule.ID]}
			scheduled.required[rule.ID] = settings
			bound := rule.CategoryAddresses
			if len(settings.Addresses) == 0 ||
				slices.ContainsFunc(bound, func(ip string) bool { return owners[ip] != rule.ID }) {
				scheduled.addressIssue = append(scheduled.addressIssue, rule.ID)
				scheduled.issues[rule.ID] = "尚未确认设备的名单地址"
				continue
			}
			slices.Sort(settings.Addresses)
			rules, missing := renderCategoryRules(settings, available, cfg.LocalCategories)
			if len(missing) > 0 {
				scheduled.issues[rule.ID] = "缺少域名分组：" + strings.Join(missing, "、")
				continue
			}
			scheduled.addRules(rules, settings.Addresses)
			scheduled.active = append(scheduled.active, rule.ID)
			continue
		}
		if !sharedResolved {
			sharedResolved = true
			for _, id := range cfg.SharedCategoryDeny {
				deny, missing := categoryGeoRules([]string{id}, available, cfg.LocalCategories)
				scheduled.missing = append(scheduled.missing, missing...)
				if len(missing) == 0 && len(deny) > 0 {
					sharedDeny = append(sharedDeny, deny...)
					sharedIDs = append(sharedIDs, id)
				}
			}
		}
		start := len(scheduled.rules)
		addressIssue := len(sharedDeny) > 0 && len(owned[rule.ID]) == 0
		if addresses := owned[rule.ID]; len(sharedDeny) > 0 && len(addresses) > 0 {
			slices.Sort(addresses)
			sharedRule := logicalRule("AND", []string{categorySourceMatch(addresses), anyRule(sharedDeny)})
			scheduled.addRules([]string{sharedRule}, addresses)
			scheduled.sharedActive[rule.ID] = sharedIDs
		}
		if rule.Categories != nil {
			settings := *rule.Categories
			settings.Addresses = nil
			for _, address := range rule.Categories.Addresses {
				if owners[address] == rule.ID {
					settings.Addresses = append(settings.Addresses, address)
				}
			}
			addressIssue = addressIssue || len(settings.Addresses) != len(rule.Categories.Addresses)
			if len(settings.Addresses) > 0 {
				rules, missing := renderCategoryRules(settings, available, cfg.LocalCategories)
				scheduled.missing = append(scheduled.missing, missing...)
				scheduled.addRules(rules, settings.Addresses)
			}
		}
		if addressIssue {
			scheduled.addressIssue = append(scheduled.addressIssue, rule.ID)
		}
		if len(scheduled.rules) != start {
			scheduled.active = append(scheduled.active, rule.ID)
		}
	}
	return scheduled
}

// Keep a device with a required list blocked until its own rules are confirmed.
func confirmWindowPolicies(cfg config, scheduled scheduledCategories, status *health) (config, bool) {
	status.activeWindowLists = make(map[string]categoryPolicy, len(scheduled.required))
	restricted := false
	for i, rule := range cfg.Devices {
		lists, required := scheduled.required[rule.ID]
		if !required {
			continue
		}
		issue := scheduled.issues[rule.ID]
		if issue == "" && !slices.Contains(status.CategoryActive, rule.ID) {
			issue = status.CategoryIssue
			if issue == "" {
				issue = "正在等待 OpenClash 确认名单"
			}
		}
		if issue == "" {
			status.activeWindowLists[rule.ID] = lists
			continue
		}
		if !restricted {
			cfg.Devices = slices.Clone(cfg.Devices)
			restricted = true
		}
		cfg.Devices[i].Paused = true
		status.CategoryActive = slices.DeleteFunc(status.CategoryActive, func(id string) bool { return id == rule.ID })
		status.ScheduleStatus[rule.ID] = activeSchedule{Issue: issue}
	}
	return cfg, restricted
}

func (s *scheduledCategories) addRules(rules []string, addresses []string) {
	if len(rules) == 0 {
		return
	}
	s.rules = append(s.rules, rules...)
	text := strings.Join(rules, "\n")
	for _, address := range addresses {
		if previous := s.bySource[address]; previous != "" {
			s.bySource[address] = previous + "\n" + text
		} else {
			s.bySource[address] = text
		}
	}
}

type categoryEnforcer struct {
	applied      string
	sources      map[string]string
	checked      time.Time
	pendingClose map[string]bool
}

func (p paths) categoryFile() string {
	return filepath.Join(p.runtime, categoryProviderFile)
}

func categoryPayload(rules []string) []byte {
	if len(rules) == 0 {
		return []byte("payload: []\n")
	}
	quoted := make([]string, 0, len(rules))
	for _, rule := range rules {
		quoted = append(quoted, strings.ReplaceAll(rule, "'", "''"))
	}
	return []byte("payload:\n  - '" + strings.Join(quoted, "'\n  - '") + "'\n")
}

func (p paths) writeCategoryPayload(payload []byte) error {
	return writeAtomic(p.categoryFile(), false, func(w io.Writer) error {
		_, err := w.Write(payload)
		return err
	})
}

func (c clashController) categoryProviderCount(ctx context.Context) (int, error) {
	var data struct {
		Providers map[string]struct {
			RuleCount   int    `json:"ruleCount"`
			Behavior    string `json:"behavior"`
			VehicleType string `json:"vehicleType"`
		} `json:"providers"`
	}
	if err := c.request(ctx, http.MethodGet, "/providers/rules", &data); err != nil {
		return 0, err
	}
	provider, exists := data.Providers[categoryProvider]
	if !exists || provider.Behavior != "Classical" || provider.VehicleType != "File" {
		return 0, errCategoryProviderMissing
	}
	return provider.RuleCount, nil
}

func (c clashController) checkCategoryMode(ctx context.Context) error {
	var config struct {
		Mode string `json:"mode"`
	}
	if err := c.request(ctx, http.MethodGet, "/configs", &config); err != nil {
		return err
	}
	if config.Mode != "rule" {
		return fmt.Errorf("请在 OpenClash 启用规则模式")
	}
	return nil
}

func (c clashController) refreshCategories(ctx context.Context, want int) error {
	if err := c.request(ctx, http.MethodPut, "/providers/rules/"+categoryProvider, nil); err != nil {
		return err
	}
	got, err := c.categoryProviderCount(ctx)
	if err != nil {
		return err
	}
	if got != want {
		return fmt.Errorf("OpenClash 只加载了 %d/%d 条分类规则", got, want)
	}
	return nil
}

func (c clashController) resetCategoryConnections(ctx context.Context, sources map[string]bool) error {
	if len(sources) == 0 {
		return nil
	}
	var snapshot struct {
		Connections []struct {
			ID       string               `json:"id"`
			Metadata controllerConnection `json:"metadata"`
		} `json:"connections"`
	}
	if err := c.request(ctx, http.MethodGet, "/connections", &snapshot); err != nil {
		return err
	}
	for _, connection := range snapshot.Connections {
		if sources[addressString(connection.Metadata.SourceIP)] && connection.ID != "" {
			if err := c.request(ctx, http.MethodDelete, "/connections/"+url.PathEscape(connection.ID), nil); err != nil {
				return err
			}
		}
	}
	return nil
}

func (e *categoryEnforcer) sync(p paths, scheduled scheduledCategories, now time.Time) ([]string, error) {
	active, err := e.syncProvider(p, scheduled, now)
	sources := scheduled.bySource
	if len(active) == 0 {
		sources = nil
	}
	if routeErr := syncCategoryRouting(sources); routeErr != nil {
		return nil, errors.Join(err, routeErr)
	}
	if len(scheduled.missing) != 0 {
		slices.Sort(scheduled.missing)
		err = errors.Join(err, fmt.Errorf("分类规则缺少域名分组：%s", strings.Join(slices.Compact(scheduled.missing), "、")))
	}
	return active, err
}

func (e *categoryEnforcer) syncProvider(p paths, scheduled scheduledCategories, now time.Time) ([]string, error) {
	target, err := os.Readlink(categoryProviderLink)
	if err != nil || target != p.categoryFile() {
		if len(scheduled.rules) > 0 {
			return nil, fmt.Errorf("请先在 OpenClash 接入分类时段规则")
		}
		return nil, nil
	}
	payload := categoryPayload(scheduled.rules)
	if string(payload) == e.applied && len(e.pendingClose) == 0 && now.Sub(e.checked) < 12*time.Second {
		return scheduled.active, nil
	}

	controller := discoverOpenClash()
	err = e.reconcile(p, controller, payload, len(scheduled.rules))
	if err != nil {
		e.applied = ""
		return nil, err
	}
	e.checked = now
	e.applied = string(payload)
	if e.pendingClose == nil {
		e.pendingClose = map[string]bool{}
	}
	for source := range e.pendingClose {
		if scheduled.bySource[source] == "" {
			delete(e.pendingClose, source)
		}
	}
	for source, rules := range scheduled.bySource {
		if rules != e.sources[source] {
			e.pendingClose[source] = true
		}
	}
	e.sources = scheduled.bySource

	ctx, cancel := context.WithTimeout(context.Background(), 1200*time.Millisecond)
	defer cancel()
	if err := controller.resetCategoryConnections(ctx, e.pendingClose); err != nil {
		ready := slices.DeleteFunc(slices.Clone(scheduled.active), func(id string) bool {
			return slices.ContainsFunc(scheduled.required[id].Addresses, func(ip string) bool { return e.pendingClose[ip] })
		})
		return ready, fmt.Errorf("分类规则已加载，正在重试关闭设备的旧连接")
	}
	clear(e.pendingClose)
	return scheduled.active, nil
}

func (e *categoryEnforcer) reconcile(p paths, controller clashController, payload []byte, count int) error {
	current, err := os.ReadFile(p.categoryFile())
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("无法读取分类规则文件")
	}
	needsWrite := !bytes.Equal(current, payload)
	if count == 0 && needsWrite {
		if err := p.writeCategoryPayload(payload); err != nil {
			return fmt.Errorf("无法清空分类规则文件")
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 1400*time.Millisecond)
	defer cancel()
	got, err := controller.categoryProviderCount(ctx)
	if err != nil {
		if count == 0 && (controller.port == "" || errors.Is(err, errCategoryProviderMissing)) {
			return nil
		}
		return err
	}
	if count != 0 {
		if err := controller.checkCategoryMode(ctx); err != nil {
			return err
		}
		if needsWrite {
			if err := p.writeCategoryPayload(payload); err != nil {
				return fmt.Errorf("无法写入分类规则文件")
			}
		}
	}
	if !needsWrite && got == count && e.applied == string(payload) {
		return nil
	}
	if err := controller.refreshCategories(ctx, count); err != nil {
		if count != 0 {
			if resetErr := p.writeCategoryPayload(categoryPayload(nil)); resetErr == nil {
				resetCtx, reset := context.WithTimeout(context.Background(), 1000*time.Millisecond)
				_ = controller.refreshCategories(resetCtx, 0)
				reset()
			}
		}
		return err
	}
	return nil
}

func (p paths) clearCategories() error {
	routeErr := syncCategoryRouting(nil)
	target, err := os.Readlink(categoryProviderLink)
	if err != nil || target != p.categoryFile() {
		return routeErr
	}
	return errors.Join(routeErr, (&categoryEnforcer{}).reconcile(p, discoverOpenClash(), categoryPayload(nil), 0))
}
