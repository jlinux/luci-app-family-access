package main

import (
	"errors"
	"fmt"
	"os"
	"time"
)

const legacyUsagePath = "/overlay/family-access/usage.json"
const historyFlushInterval = 10 * time.Minute

func (s *sampler) loadHistory(p paths, legacy string) {
	s.days = []day{}
	source := p.usage
	if _, err := os.Stat(source); errors.Is(err, os.ErrNotExist) && legacy != "" {
		source = legacy
	}
	var history []day
	if err := readJSON(source, &history); err != nil {
		s.historyIssue = "流量历史无法读取，采集已继续"
		var pathErr *os.PathError
		if errors.As(err, &pathErr) {
			s.storageBlocked = source == p.usage
			return
		}
		if _, err := quarantine(source); err != nil {
			s.storageBlocked = source == p.usage
			return
		}
		s.historyIssue = "已备份损坏的流量历史，采集已继续"
		return
	}
	if history != nil {
		s.days = history
		if source != p.usage {
			s.dirty = true
			s.legacySource = source
		}
	}
}

func (s *sampler) checkpoint(p paths, now time.Time) error {
	if !s.dirty || now.Sub(s.flush) < historyFlushInterval {
		return nil
	}
	if s.storageBlocked {
		return fmt.Errorf("保留未能备份的历史文件")
	}
	if err := writeJSON(p.usage, s.days, true); err != nil {
		return err
	}
	s.flush = now
	s.dirty = false
	if s.legacySource != "" {
		if err := os.Rename(s.legacySource, s.legacySource+".migrated"); err != nil {
			s.historyIssue = "流量历史已迁移，旧文件仍保留在原位置"
		}
		s.legacySource = ""
	}
	return nil
}
