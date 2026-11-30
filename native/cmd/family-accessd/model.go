package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"
)

const maxDevices = 64

type window struct {
	Days   []int    `json:"days"`
	Start  string   `json:"start"`
	End    string   `json:"end"`
	Action string   `json:"action,omitempty"`
	Allow  []string `json:"allow,omitempty"`
	Deny   []string `json:"deny,omitempty"`
}

type policy struct {
	ID                string          `json:"id"`
	Name              string          `json:"name"`
	Note              string          `json:"note,omitempty"`
	Mode              string          `json:"mode"`
	Paused            bool            `json:"paused"`
	Windows           []window        `json:"windows"`
	Categories        *categoryPolicy `json:"categories,omitempty"`
	CategoryAddresses []string        `json:"category_addresses,omitempty"`
	ObserveSources    bool            `json:"observe_sources,omitempty"`
}

type config struct {
	Devices            []policy                 `json:"devices"`
	LocalCategories    map[string]localCategory `json:"local_categories,omitempty"`
	SharedCategoryDeny []string                 `json:"shared_category_deny,omitempty"`
	categoryGuard      map[string]bool
}

type device struct {
	ID     string   `json:"id"`
	Name   string   `json:"name"`
	MAC    string   `json:"mac"`
	IPs    []string `json:"ips"`
	Online bool     `json:"online"`
}

type usage struct {
	Upload   uint64 `json:"upload"`
	Download uint64 `json:"download"`
}

type day struct {
	Date       string                                   `json:"date"`
	Devices    map[string]usage                         `json:"devices"`
	Targets    map[string]map[string]usage              `json:"targets,omitempty"`
	LastAccess map[string]map[string]int64              `json:"last_access,omitempty"`
	Sources    map[string]map[string]*sourceObservation `json:"sources,omitempty"`
}

type health struct {
	LAN                string                    `json:"lan"`
	Devices            []device                  `json:"devices"`
	Updated            string                    `json:"updated"`
	CanEnforce         bool                      `json:"can_enforce"`
	Reason             string                    `json:"reason"`
	DomainSource       bool                      `json:"domain_source"`
	DNSCapture         string                    `json:"dns_capture,omitempty"`
	DNSEvictions       uint64                    `json:"dns_cache_evictions,omitempty"`
	DNSDropped         uint64                    `json:"dns_observations_dropped,omitempty"`
	Accounting         string                    `json:"accounting"`
	Active             []string                  `json:"active"`
	Timezone           string                    `json:"timezone,omitempty"`
	HistoryIssue       string                    `json:"history_issue,omitempty"`
	MappingIssue       string                    `json:"mapping_issue,omitempty"`
	Issue              string                    `json:"issue,omitempty"`
	CategoryActive     []string                  `json:"category_active,omitempty"`
	CategoryAddress    []string                  `json:"category_address,omitempty"`
	CategoryIssue      string                    `json:"category_issue,omitempty"`
	ScheduleStatus     map[string]activeSchedule `json:"schedule_status,omitempty"`
	activeWindowLists  map[string]categoryPolicy
	sharedCategoryDeny map[string][]string
}

type paths struct {
	config, usage, runtime, leases, conntrack string
}

func systemPaths() paths {
	return paths{
		"/etc/family-access/settings.json", "/etc/family-access/usage.json",
		"/var/run/family-access", "/tmp/dhcp.leases", "/proc/net/nf_conntrack",
	}
}

func readJSON(path string, value any) error {
	file, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer file.Close()
	decoder := json.NewDecoder(file)
	if err := decoder.Decode(value); err != nil {
		return err
	}
	var extra json.RawMessage
	if err := decoder.Decode(&extra); err != io.EOF {
		return fmt.Errorf("JSON 文件包含多余数据")
	}
	return nil
}

func writeJSON(path string, value any, durable bool) error {
	return writeAtomic(path, durable, func(w io.Writer) error { return json.NewEncoder(w).Encode(value) })
}

func writeAtomic(path string, durable bool, write func(io.Writer) error) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	temp, err := os.CreateTemp(filepath.Dir(path), ".family-access-*")
	if err != nil {
		return err
	}
	defer os.Remove(temp.Name())
	defer temp.Close()
	if err := write(temp); err != nil {
		return err
	}
	if durable {
		if err := temp.Sync(); err != nil {
			return err
		}
	}
	if err := temp.Close(); err != nil {
		return err
	}
	if err := os.Rename(temp.Name(), path); err != nil {
		return err
	}
	if durable {
		dir, err := os.Open(filepath.Dir(path))
		if err != nil {
			return err
		}
		defer dir.Close()
		return dir.Sync()
	}
	return nil
}

func (p paths) lock() (func(), error) {
	return p.lockFile("lock")
}

func (p paths) lockFile(name string) (func(), error) {
	if err := os.MkdirAll(p.runtime, 0700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(p.runtime, name), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			break
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) || time.Now().After(deadline) {
			f.Close()
			return nil, fmt.Errorf("设置暂时忙，请重试")
		}
		time.Sleep(25 * time.Millisecond)
	}
	return func() { f.Close() }, nil
}

func deviceID(value string) (string, error) {
	if addr, err := netip.ParseAddr(value); err == nil && addr.Zone() == "" {
		addr = addr.Unmap()
		if !addr.IsGlobalUnicast() {
			return "", fmt.Errorf("设备 IP 必须是单播地址")
		}
		return addr.String(), nil
	}
	mac, err := net.ParseMAC(value)
	if err != nil || len(mac) != 6 || mac[0]&1 != 0 || bytes.Equal(mac, make([]byte, 6)) {
		return "", fmt.Errorf("设备地址无效")
	}
	return mac.String(), nil
}

var clockPattern = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]$`)

func (rule *policy) validate(local ...map[string]localCategory) error {
	id, err := deviceID(strings.TrimSpace(rule.ID))
	if err != nil {
		return err
	}
	rule.ID = id
	rule.Name = strings.TrimSpace(rule.Name)
	if rule.Name == "" {
		return fmt.Errorf("请输入设备名称")
	}
	if utf8.RuneCountInString(rule.Name) > 120 {
		return fmt.Errorf("设备名称最多 120 个字符")
	}
	rule.Note = strings.TrimSpace(rule.Note)
	if utf8.RuneCountInString(rule.Note) > 240 {
		return fmt.Errorf("设备备注最多 240 个字符")
	}
	if rule.Mode != "record" && rule.Mode != "enforce" {
		return fmt.Errorf("纳管模式无效")
	}
	if len(rule.Windows) > 28 {
		return fmt.Errorf("时段最多 28 个")
	}
	for _, w := range rule.Windows {
		if !clockPattern.MatchString(w.Start) || !clockPattern.MatchString(w.End) || w.Start == w.End || len(w.Days) == 0 || len(w.Days) > 7 {
			return fmt.Errorf("上网时段无效")
		}
		seen := [7]bool{}
		for _, d := range w.Days {
			if d < 0 || d > 6 || seen[d] {
				return fmt.Errorf("星期设置无效")
			}
			seen[d] = true
		}
	}
	if rule.hasWindowActions() {
		return rule.validateWindowActions(local...)
	}
	return rule.validateCategories(local...)
}

func (rule policy) denied(now time.Time) bool {
	if rule.Mode != "enforce" {
		return false
	}
	w := rule.windowAt(now)
	return rule.Paused || w == nil || w.Action == "block"
}

func (rule policy) windowAt(now time.Time) *window {
	today, yesterday := int(now.Weekday()), (int(now.Weekday())+6)%7
	current := now.Format("15:04")
	for i := range rule.Windows {
		w := &rule.Windows[i]
		for _, d := range w.Days {
			if w.Start < w.End {
				if d == today && current >= w.Start && current < w.End {
					return w
				}
			} else if (d == today && current >= w.Start) || (d == yesterday && current < w.End) {
				return w
			}
		}
	}
	return nil
}

func updatedConfig(cfg config, rule policy, remove bool) (config, error) {
	for i, existing := range cfg.Devices {
		if existing.ID != rule.ID {
			continue
		}
		if remove {
			cfg.Devices = append(cfg.Devices[:i], cfg.Devices[i+1:]...)
		} else {
			cfg.Devices[i] = rule
		}
		return cfg, nil
	}
	if remove {
		return cfg, nil
	}
	if len(cfg.Devices) == maxDevices {
		return cfg, fmt.Errorf("纳管设备已满")
	}
	cfg.Devices = append(cfg.Devices, rule)
	sort.Slice(cfg.Devices, func(i, j int) bool { return cfg.Devices[i].ID < cfg.Devices[j].ID })
	return cfg, nil
}

func decodeInput(r io.Reader, result any) error {
	data, err := io.ReadAll(io.LimitReader(r, 65537))
	if err != nil {
		return err
	}
	if len(data) > 65536 {
		return fmt.Errorf("请求超出大小限制")
	}
	return json.Unmarshal(data, result)
}
