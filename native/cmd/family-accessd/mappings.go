package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"
)

type mappingSource uint8

const (
	mappingConnection mappingSource = 1 << iota
	mappingDNS
	mappingPortCandidate
)

type domainMapping struct {
	LastSeen string        `json:"last_seen"`
	Sources  mappingSource `json:"sources"`
}

type domainMappings map[string]domainMapping

type mappingArchive struct {
	pending        domainMappings
	flushed        time.Time
	observedAt     map[string][3]int64
	migrated       bool
	legacyHistory  []day
	migrationIssue error
}

func (p paths) mappingPath() string {
	return filepath.Join(filepath.Dir(p.config), "domain-map.json")
}

func (m domainMappings) merge(key string, info domainMapping) bool {
	old := m[key]
	next := domainMapping{LastSeen: max(old.LastSeen, info.LastSeen), Sources: old.Sources | info.Sources}
	if old == next {
		return false
	}
	m[key] = next
	return true
}

func (a *mappingArchive) record(target, date string) {
	visitTargetDomains(target, func(host, address string, source mappingSource) {
		a.observe(host, address, date, source)
	})
}

func visitTargetDomains(target string, visit func(host, address string, source mappingSource)) {
	names, address, ok := strings.Cut(target, "|")
	if !ok {
		return
	}
	address = addressString(address)
	if address == "" {
		return
	}
	source := mappingConnection
	if names, ok = strings.CutPrefix(names, "~"); ok {
		source = mappingDNS
	} else if names, ok = strings.CutPrefix(names, "?"); ok {
		source = mappingPortCandidate
	}
	for name := range strings.SplitSeq(names, ",") {
		if host := domainName(name); host != "" {
			visit(host, address, source)
		}
	}
}

func (p paths) historicalDomains(details map[string]usage, days []day) map[string][]mappingRow {
	wanted := make(map[string]map[string]domainMapping)
	for key := range details {
		if strings.Contains(key, "|") {
			continue
		}
		if address := addressString(key); address != "" {
			wanted[address] = make(map[string]domainMapping)
		}
	}
	if len(wanted) == 0 {
		return nil
	}
	add := func(host, address string, info domainMapping) {
		if byName := wanted[address]; byName != nil {
			prior := byName[host]
			byName[host] = domainMapping{LastSeen: max(prior.LastSeen, info.LastSeen), Sources: prior.Sources | info.Sources}
		}
	}
	var cutoff int64
	db, err := p.openMappingDB(true)
	if err == nil {
		_ = db.View(func(tx *bolt.Tx) error {
			cutoff = mappingCutoff(tx)
			if bucket := tx.Bucket(mappingByIP); bucket != nil {
				cursor := bucket.Cursor()
				for address := range wanted {
					prefix := []byte(address + "|")
					for key, value := cursor.Seek(prefix); bytes.HasPrefix(key, prefix); key, value = cursor.Next() {
						row := indexedMapping(key, value)
						add(row.Domain, address, row.domainMapping)
					}
				}
			}
			return nil
		})
		_ = db.Close()
	} else if os.IsNotExist(err) {
		var stored domainMappings
		if err := readJSON(p.mappingPath(), &stored); err == nil {
			for key, info := range stored {
				host, address, ok := strings.Cut(key, "|")
				if ok && wanted[address] != nil && host != "" && domainName(host) == host {
					add(host, address, info)
				}
			}
		}
	}
	// Recent snapshots can contain observations that have yet to reach the durable archive.
	if cutoff != 0 || (err != nil && !os.IsNotExist(err)) {
		days = nil
	}
	for _, day := range days {
		for _, targets := range day.Targets {
			for key := range targets {
				_, address, ok := strings.Cut(key, "|")
				if !ok || wanted[address] == nil {
					continue
				}
				visitTargetDomains(key, func(host, address string, source mappingSource) {
					add(host, address, domainMapping{day.Date, source})
				})
			}
		}
	}
	out := make(map[string][]mappingRow)
	for address, byName := range wanted {
		if len(byName) == 0 {
			continue
		}
		rows := make([]mappingRow, 0, len(byName))
		for host, info := range byName {
			rows = append(rows, mappingRow{host, address, info})
		}
		sort.Slice(rows, func(i, j int) bool {
			if rows[i].LastSeen != rows[j].LastSeen {
				return rows[i].LastSeen > rows[j].LastSeen
			}
			return rows[i].Domain < rows[j].Domain
		})
		out[address] = rows
	}
	return out
}

func (a *mappingArchive) observe(domain, address, date string, source mappingSource) {
	a.observeAt(domain, address, date, source, time.Now())
}

func (a *mappingArchive) observeAt(domain, address, date string, source mappingSource, seen time.Time) {
	key := domain + "|" + address
	a.merge(key, domainMapping{LastSeen: date, Sources: source})
	if a.observedAt == nil {
		a.observedAt = make(map[string][3]int64)
	}
	times := a.observedAt[key]
	for i := range times {
		if source&(1<<i) != 0 {
			times[i] = max(times[i], seen.UnixNano())
		}
	}
	a.observedAt[key] = times
}

func (a *mappingArchive) merge(key string, info domainMapping) {
	if a.pending == nil {
		a.pending = make(domainMappings)
	}
	a.pending.merge(key, info)
}

func (a *mappingArchive) importHistory(days []day) {
	for _, day := range days {
		if _, err := time.Parse(time.DateOnly, day.Date); err != nil {
			continue
		}
		for _, targets := range day.Targets {
			for key := range targets {
				visitTargetDomains(key, func(host, address string, source mappingSource) {
					a.merge(host+"|"+address, domainMapping{day.Date, source})
				})
			}
		}
	}
}

func (a *mappingArchive) importDeviceMappings(p paths) error {
	dir := filepath.Join(filepath.Dir(p.config), "domains")
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var failures []error
	for _, entry := range entries {
		id, ok := strings.CutSuffix(entry.Name(), ".json")
		canonical, err := deviceID(id)
		if !ok || err != nil || canonical != id || !entry.Type().IsRegular() {
			continue
		}
		var stored domainMappings
		if err := readJSON(filepath.Join(dir, entry.Name()), &stored); err != nil {
			var pathErr *os.PathError
			if errors.As(err, &pathErr) {
				return err
			}
			failures = append(failures, err)
			continue
		}
		for key, info := range stored {
			a.merge(key, info)
		}
	}
	a.migrationIssue = errors.Join(failures...)
	return nil
}

func (a *mappingArchive) checkpoint(p paths, now time.Time) error {
	if (a.migrated && len(a.pending) == 0) || now.Sub(a.flushed) < historyFlushInterval {
		return nil
	}
	// Separate locking keeps durable mapping writes out of the firewall and RPC lock.
	release, err := p.lockFile("domains.lock")
	if err != nil {
		return err
	}
	defer release()
	a.flushed = now
	if err := p.saveMappings(a); err != nil {
		return err
	}
	a.migrated = true
	a.legacyHistory = nil
	clear(a.pending)
	clear(a.observedAt)
	return nil
}

type mappingRow struct {
	Domain  string `json:"domain"`
	Address string `json:"address"`
	domainMapping
}

type mappingPage struct {
	OK    bool         `json:"ok"`
	Rows  []mappingRow `json:"rows"`
	Total int          `json:"total"`
	Size  int          `json:"page_size"`
}

func (p paths) mappingDetails(input io.Reader) (mappingPage, error) {
	var request struct {
		Page  int    `json:"page"`
		Query string `json:"query"`
	}
	if err := decodeInput(input, &request); err != nil {
		return mappingPage{}, err
	}
	out := mappingPage{OK: true, Size: targetPageSize, Rows: []mappingRow{}}
	query := strings.ToLower(strings.TrimSpace(request.Query))
	ready, err := p.indexedMappingPage(query, request.Page, &out)
	if err != nil {
		return mappingPage{}, fmt.Errorf("无法读取域名映射历史: %w", err)
	}
	if ready {
		return out, nil
	}
	var stored domainMappings
	if err := readJSON(p.mappingPath(), &stored); err != nil {
		return mappingPage{}, fmt.Errorf("无法读取域名映射历史")
	}
	for key, info := range stored {
		host, address, ok := strings.Cut(key, "|")
		if ok && (strings.Contains(host, query) || strings.Contains(address, query)) {
			out.Rows = append(out.Rows, mappingRow{host, address, info})
		}
	}
	sort.Slice(out.Rows, func(i, j int) bool {
		a, b := out.Rows[i], out.Rows[j]
		if a.LastSeen != b.LastSeen {
			return a.LastSeen > b.LastSeen
		}
		if a.Domain != b.Domain {
			return a.Domain < b.Domain
		}
		return a.Address < b.Address
	})
	out.Total = len(out.Rows)
	if request.Page < 0 || request.Page > out.Total/out.Size {
		out.Rows = []mappingRow{}
	} else {
		start := request.Page * out.Size
		out.Rows = out.Rows[start:min(start+out.Size, out.Total)]
	}
	return out, nil
}
