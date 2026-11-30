package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const legacyUsagePath = "/overlay/family-access/usage.json"
const historyFlushInterval = 10 * time.Minute

func (s *sampler) loadHistory(p paths, legacy string) {
	s.days = []day{}
	source := p.historySummaryPath()
	_, statErr := os.Stat(source)
	split := !errors.Is(statErr, os.ErrNotExist)
	if !split {
		source = p.usage
		if _, err := os.Stat(source); errors.Is(err, os.ErrNotExist) && legacy != "" {
			source = legacy
		}
	}
	var history []day
	if err := readJSON(source, &history); err != nil {
		s.historyIssue = "流量历史无法读取，采集已继续"
		var pathErr *os.PathError
		if errors.As(err, &pathErr) {
			s.storageBlocked = source != legacy
			return
		}
		if _, err := quarantine(source); err != nil {
			s.storageBlocked = source != legacy
			return
		}
		s.historyIssue = "已备份损坏的流量历史，采集已继续"
		return
	}
	if history != nil {
		latest := ""
		for _, entry := range history {
			if _, err := time.Parse(time.DateOnly, entry.Date); err != nil {
				continue
			}
			latest = max(latest, entry.Date)
			file := dayPath(filepath.Dir(p.usage), entry.Date)
			if !split {
				s.markHistoryChanged(entry.Date)
			} else {
				var detail day
				if err := readJSON(file, &detail); err != nil || (detail.Date != "" && detail.Date != entry.Date) {
					s.historyIssue = "部分日期的访问明细无法读取"
				} else if detail.Date == entry.Date {
					entry = detail
				} else {
					s.markHistoryChanged(entry.Date)
				}
			}
			if s.publishDays == nil {
				s.publishDays = make(map[string]bool)
			}
			s.publishDays[entry.Date] = true
			s.days = append(s.days, entry)
		}
		if split {
			// A checkpoint can publish a new day immediately before the summary is replaced.
			root := filepath.Dir(p.usage)
			files, _ := os.ReadDir(filepath.Join(root, "usage-days"))
			for _, file := range files {
				date, ok := strings.CutSuffix(file.Name(), ".json")
				if _, err := time.Parse(time.DateOnly, date); !ok || err != nil || date <= latest {
					continue
				}
				var entry day
				if err := readJSON(dayPath(root, date), &entry); err == nil && entry.Date == date {
					s.days = append(s.days, entry)
					s.markHistoryChanged(date)
				}
			}
		} else if source == legacy {
			s.dirty = true
			s.legacySource = source
		}
	}
	slices.SortFunc(s.days, func(a, b day) int { return strings.Compare(a.Date, b.Date) })
}

func (s *sampler) checkpoint(p paths, now time.Time) error {
	if !s.dirty || now.Sub(s.flush) < historyFlushInterval {
		return nil
	}
	if s.storageBlocked {
		return fmt.Errorf("保留未能备份的历史文件")
	}
	dir := filepath.Dir(p.usage)
	for _, entry := range s.days {
		if s.dirtyDays[entry.Date] {
			if err := writeJSON(dayPath(dir, entry.Date), entry, true); err != nil {
				return err
			}
		}
	}
	if err := writeJSON(p.historySummaryPath(), historySummary(s.days), true); err != nil {
		return err
	}
	clear(s.dirtyDays)
	pruneDayFiles(dir, s.days)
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

func (p paths) historySummaryPath() string {
	return filepath.Join(filepath.Dir(p.usage), "usage-summary.json")
}

func dayPath(root, date string) string {
	return filepath.Join(root, "usage-days", date+".json")
}

func historySummary(days []day) []day {
	out := make([]day, len(days))
	for i, entry := range days {
		out[i] = day{Date: entry.Date, Devices: entry.Devices}
	}
	return out
}

func (s *sampler) markHistoryChanged(date string) {
	if s.dirtyDays == nil {
		s.dirtyDays = make(map[string]bool)
	}
	if s.publishDays == nil {
		s.publishDays = make(map[string]bool)
	}
	s.dirtyDays[date] = true
	s.publishDays[date] = true
	s.dirty = true
	s.published = false
}

func (s *sampler) publishHistory(p paths) error {
	for _, entry := range s.days {
		if s.publishDays[entry.Date] {
			if err := writeJSON(dayPath(p.runtime, entry.Date), entry, false); err != nil {
				return err
			}
		}
	}
	if err := p.publish("usage-summary", historySummary(s.days)); err != nil {
		return err
	}
	clear(s.publishDays)
	_ = os.Remove(filepath.Join(p.runtime, "usage.json"))
	pruneDayFiles(p.runtime, s.days)
	s.published = true
	return nil
}

func pruneDayFiles(root string, days []day) {
	dir := filepath.Join(root, "usage-days")
	files, _ := os.ReadDir(dir)
	retained := make(map[string]bool, len(days))
	for _, day := range days {
		retained[day.Date] = true
	}
	for _, file := range files {
		date, ok := strings.CutSuffix(file.Name(), ".json")
		if _, err := time.Parse(time.DateOnly, date); ok && err == nil && !retained[date] {
			_ = os.Remove(filepath.Join(dir, file.Name()))
		}
	}
}

func (p paths) targetDay(date string) (day, error) {
	var entry day
	for _, root := range []string{p.runtime, filepath.Dir(p.usage)} {
		if err := readJSON(dayPath(root, date), &entry); err != nil || entry.Date == date {
			return entry, err
		}
	}
	// Only use monolithic history before the first split snapshot is published.
	if _, err := os.Stat(filepath.Join(p.runtime, "usage-summary.json")); !errors.Is(err, os.ErrNotExist) {
		return entry, err
	}
	for _, path := range []string{filepath.Join(p.runtime, "usage.json"), p.usage} {
		var days []day
		if err := readJSON(path, &days); err != nil {
			return entry, err
		}
		for _, old := range days {
			if old.Date == date {
				return old, nil
			}
		}
	}
	return entry, nil
}
