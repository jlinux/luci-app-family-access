package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"syscall"
	"time"
)

const pollInterval = 4 * time.Second
const metricsInterval = 12 * time.Second

type sampler struct {
	previous  map[string]counterSample
	days      []day
	flush     time.Time
	sampled   time.Time
	dirty     bool
	published bool
}

func (s *sampler) sample(p paths, owners map[string]string, prefixes []netip.Prefix, now time.Time) error {
	if len(owners) == 0 {
		s.previous = nil
		return nil
	}
	file, err := os.Open(p.conntrack)
	if err != nil {
		s.previous = nil
		return err
	}
	defer file.Close()
	current, increments, err := collect(file, owners, prefixes, s.previous, 24000)
	if err != nil {
		s.previous = nil
		return err
	}
	s.previous = current
	s.sampled = now
	today := now.Format(time.DateOnly)
	if len(s.days) == 0 || s.days[len(s.days)-1].Date != today {
		s.days = append(s.days, day{Date: today, Devices: make(map[string]usage)})
		cutoff := now.AddDate(0, 0, -6).Format(time.DateOnly)
		s.days = slices.DeleteFunc(s.days, func(old day) bool { return old.Date < cutoff })
		s.dirty = true
	}
	currentDay := &s.days[len(s.days)-1]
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
		target := increment.target
		if _, known := targets[target]; !known && len(targets) >= 64 {
			target = "other"
		}
		addUsage(targets, target, increment.bytes)
		s.dirty = true
	}
	if s.dirty {
		s.published = false
	}
	return nil
}

func addUsage(values map[string]usage, key string, increment usage) {
	record := values[key]
	record.Upload += increment.Upload
	record.Download += increment.Download
	values[key] = record
}

func (s *sampler) checkpoint(p paths, now time.Time) error {
	if !s.dirty || now.Sub(s.flush) < time.Minute {
		return nil
	}
	if err := writeJSON(p.usage, s.days, true); err != nil {
		return err
	}
	s.flush = now
	s.dirty = false
	return nil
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
	status := health{Updated: now.Format(time.RFC3339), Devices: []device{}, Active: []string{}, Accounting: "partial"}
	cfg, cfgErr := p.configData()
	iface, prefixes, lanErr := lanInterface()
	status.LAN = iface
	if lanErr == nil {
		status.Devices, lanErr = inventory(iface, prefixes, p.leases, now)
	}
	status.CanEnforce, status.Reason = eligible()
	if lanErr != nil || cfgErr != nil {
		status.CanEnforce = false
		status.Reason = "无法验证 LAN 或设备设置"
	}
	if status.CanEnforce && slices.ContainsFunc(cfg.Devices, func(rule policy) bool { return rule.Mode == "enforce" }) {
		owners := ownerMap(status.Devices, cfg, prefixes)
		batch, active := renderRules(iface, prefixes, owners, cfg, now)
		if len(active) > 0 || *hasRules {
			if err := applyRules(batch); err != nil {
				status.Issue = "规则更新失败，正在撤回"
				status.CanEnforce = false
				status.Reason = status.Issue
				*hasRules = true
			} else {
				*hasRules = len(active) > 0
				status.Active = active
			}
		}
	}
	if *hasRules && !status.CanEnforce {
		if err := clearRules(); err != nil {
			status.Issue = "规则撤回失败，内核计时器将自动过期"
		} else {
			*hasRules = false
		}
	}
	if *hasRules && !slices.ContainsFunc(cfg.Devices, func(rule policy) bool { return rule.Mode == "enforce" }) {
		if err := clearRules(); err != nil {
			status.Issue = "规则撤回失败，内核计时器将自动过期"
		} else {
			*hasRules = false
		}
	}

	if lanErr == nil && cfgErr == nil && now.Sub(s.sampled) >= metricsInterval {
		if err := s.sample(p, ownerMap(status.Devices, cfg, prefixes), prefixes, now); err != nil {
			status.Issue = "当前无法读取连接计数"
		}
		if err := s.checkpoint(p, now); err != nil {
			status.Issue = "流量历史暂时无法保存"
		}
	} else if lanErr != nil || cfgErr != nil {
		s.previous = nil
	}
	if !s.published {
		if err := p.publish("usage", s.days); err != nil {
			return err
		}
		s.published = true
	}
	return p.publish("status", status)
}

func (p paths) run() error {
	s := sampler{days: []day{}}
	if err := readJSON(p.usage, &s.days); err != nil {
		return fmt.Errorf("读取流量历史: %w", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	hasRules := true
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()
	for {
		if err := p.tick(&s, &hasRules); err != nil {
			fmt.Fprintln(os.Stderr, err)
		}
		select {
		case <-ctx.Done():
			s.flush = time.Time{}
			return errors.Join(clearRules(), s.checkpoint(p, time.Now()))
		case <-ticker.C:
		}
	}
}

func (p paths) applyCall(method string) (any, error) {
	release, err := p.lock()
	if err != nil {
		return nil, err
	}
	defer release()
	cfg, err := p.configData()
	if err != nil {
		return nil, err
	}
	status := health{Devices: []device{}, Active: []string{}}
	if err := readJSON(filepath.Join(p.runtime, "status.json"), &status); err != nil {
		return nil, err
	}
	switch method {
	case "status":
		days := []day{}
		err := readJSON(filepath.Join(p.runtime, "usage.json"), &days)
		if err != nil {
			return nil, err
		}
		for i := range days {
			days[i].Targets = nil
		}
		updated, _ := time.Parse(time.RFC3339, status.Updated)
		if time.Since(updated) > 3*pollInterval {
			status.CanEnforce = false
			status.Reason = "采集服务尚未启动或暂时不可用"
			status.Active = []string{}
		}
		return map[string]any{"ok": true, "state": status, "policies": cfg.Devices, "usage": days}, nil
	case "targets":
		var request struct {
			ID  string `json:"id"`
			Day string `json:"day"`
		}
		if err := decodeInput(os.Stdin, &request); err != nil {
			return nil, err
		}
		id, err := deviceID(request.ID)
		if err != nil {
			return nil, err
		}
		if _, err := time.Parse(time.DateOnly, request.Day); err != nil {
			return nil, fmt.Errorf("日期格式无效")
		}
		var days []day
		if err := readJSON(filepath.Join(p.runtime, "usage.json"), &days); err != nil {
			return nil, err
		}
		for _, day := range days {
			if day.Date == request.Day && day.Targets[id] != nil {
				return map[string]any{"ok": true, "targets": day.Targets[id]}, nil
			}
		}
		return map[string]any{"ok": true, "targets": map[string]usage{}}, nil
	case "change":
		var request struct {
			Rule   string `json:"rule"`
			Remove bool   `json:"remove"`
		}
		if err := decodeInput(os.Stdin, &request); err != nil {
			return nil, err
		}
		var rule policy
		if err := json.Unmarshal([]byte(request.Rule), &rule); err != nil {
			return nil, err
		}
		if err := rule.validate(); err != nil {
			return nil, err
		}
		if !request.Remove && rule.Mode == "enforce" {
			updated, _ := time.Parse(time.RFC3339, status.Updated)
			if !status.CanEnforce || time.Since(updated) > 3*pollInterval || (len(rule.Windows) == 0 && !rule.Paused) {
				return nil, fmt.Errorf("请检查当前执行条件并配置时段")
			}
		}
		cfg, err := updatedConfig(cfg, rule, request.Remove)
		if err != nil {
			return nil, err
		}
		if err := writeJSON(p.config, cfg, true); err != nil {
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
		err = clearRules()
	case len(os.Args) == 2 && os.Args[1] == "list":
		fmt.Println(`{"status":{},"targets":{"id":"String","day":"String"},"change":{"rule":"String","remove":true}}`)
	case len(os.Args) == 3 && os.Args[1] == "call":
		result, rpcErr := p.applyCall(os.Args[2])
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
