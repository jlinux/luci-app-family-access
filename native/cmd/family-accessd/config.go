package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"time"
)

type invalidPolicy struct {
	ID     string          `json:"id,omitempty"`
	Reason string          `json:"reason"`
	Raw    json.RawMessage `json:"-"`
}

type configState struct {
	config
	Invalid  []invalidPolicy
	Revision string
	Broken   bool
}

func (p paths) configData() (configState, error) {
	cfg := configState{config: config{Devices: []policy{}}, Invalid: []invalidPolicy{}}
	data, err := os.ReadFile(p.config)
	if errors.Is(err, os.ErrNotExist) {
		return cfg, nil
	}
	if err != nil {
		cfg.Broken = true
		return cfg, err
	}
	cfg.Revision = fmt.Sprintf("%x", sha256.Sum256(data))
	var stored struct {
		Devices            []json.RawMessage        `json:"devices"`
		Quarantined        []json.RawMessage        `json:"quarantined"`
		LocalCategories    map[string]localCategory `json:"local_categories"`
		SharedCategoryDeny []string                 `json:"shared_category_deny"`
	}
	if err := json.Unmarshal(data, &stored); err != nil || stored.Devices == nil {
		cfg.Broken = true
		return cfg, fmt.Errorf("设置文件损坏，可在界面备份并重置")
	}

	if err := validateLocalCategories(stored.LocalCategories); err != nil {
		cfg.Broken = true
		return cfg, err
	}
	cfg.LocalCategories = stored.LocalCategories
	if err := validateSharedCategoryDeny(stored.SharedCategoryDeny, cfg.LocalCategories); err != nil {
		cfg.Broken = true
		return cfg, err
	}
	cfg.SharedCategoryDeny = slices.Compact(stored.SharedCategoryDeny)
	seen := map[string]bool{}
	for _, raw := range stored.Devices {
		var rule policy
		err := json.Unmarshal(raw, &rule)
		if err != nil {
			err = fmt.Errorf("条目格式无效")
		} else {
			err = rule.validate(cfg.LocalCategories)
		}
		if err == nil && seen[rule.ID] {
			err = fmt.Errorf("设备地址重复")
		}
		if err == nil && len(cfg.Devices) >= maxDevices {
			err = fmt.Errorf("超出设备数量限制")
		}
		if err != nil {
			id, _ := deviceID(rule.ID)
			cfg.Invalid = append(cfg.Invalid, invalidPolicy{id, err.Error(), raw})
			continue
		}
		seen[rule.ID] = true
		cfg.Devices = append(cfg.Devices, rule)
	}
	for _, raw := range stored.Quarantined {
		var item struct {
			ID string `json:"id"`
		}
		_ = json.Unmarshal(raw, &item)
		id, _ := deviceID(item.ID)
		cfg.Invalid = append(cfg.Invalid, invalidPolicy{id, "已隔离的无效设备设置", raw})
	}
	return cfg, nil
}

func (p paths) writeConfig(cfg configState) error {
	var stored struct {
		Devices            []policy                 `json:"devices"`
		Quarantined        []json.RawMessage        `json:"quarantined,omitempty"`
		LocalCategories    map[string]localCategory `json:"local_categories,omitempty"`
		SharedCategoryDeny []string                 `json:"shared_category_deny,omitempty"`
	}
	stored.Devices = cfg.Devices
	stored.LocalCategories = cfg.LocalCategories
	stored.SharedCategoryDeny = cfg.SharedCategoryDeny
	if stored.Devices == nil {
		stored.Devices = []policy{}
	}
	for _, item := range cfg.Invalid {
		stored.Quarantined = append(stored.Quarantined, item.Raw)
	}
	return writeJSON(p.config, stored, true)
}

func (p paths) repairConfig(cfg configState, revision string, index int) error {
	if revision == "" || revision != cfg.Revision {
		return fmt.Errorf("设置已变更，请刷新后重试")
	}
	if index == -1 && cfg.Broken {
		if _, err := quarantine(p.config); err != nil {
			return err
		}
		return p.writeConfig(configState{})
	}
	if cfg.Broken || index < 0 || index >= len(cfg.Invalid) {
		return fmt.Errorf("无效条目已变更，请刷新后重试")
	}
	cfg.Invalid = append(cfg.Invalid[:index], cfg.Invalid[index+1:]...)
	return p.writeConfig(cfg)
}

func quarantine(path string) (string, error) {
	backup := fmt.Sprintf("%s.corrupt-%d", path, time.Now().UnixNano())
	return backup, os.Rename(path, backup)
}
