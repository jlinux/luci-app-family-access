package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"
)

var mappingByIP = []byte("address")
var mappingRecent = []byte("recent")
var mappingMeta = []byte("metadata")
var mappingMigrated = []byte("migrated")
var mappingCleared = []byte("cleared_at")

func (p paths) mappingDBPath() string {
	return filepath.Join(filepath.Dir(p.config), "domain-map.db")
}

func (p paths) openMappingDB(readOnly bool) (*bolt.DB, error) {
	return bolt.Open(p.mappingDBPath(), 0600, &bolt.Options{ReadOnly: readOnly, Timeout: 250 * time.Millisecond})
}

func mappingCutoff(tx *bolt.Tx) int64 {
	bucket := tx.Bucket(mappingMeta)
	if bucket != nil {
		if raw := bucket.Get(mappingCleared); len(raw) == 8 {
			return int64(binary.BigEndian.Uint64(raw))
		}
	}
	return 0
}

func mappingValue(info domainMapping) []byte {
	return append([]byte{byte(info.Sources)}, info.LastSeen...)
}

func readMappingValue(raw []byte) domainMapping {
	if len(raw) == 0 {
		return domainMapping{}
	}
	return domainMapping{Sources: mappingSource(raw[0]), LastSeen: string(raw[1:])}
}

func mappingOrder(day, address, host string) []byte {
	// Reverse the date bytes so the first key contains the latest observation.
	key := make([]byte, 0, len(day)+len(address)+len(host)+2)
	for _, digit := range []byte(day) {
		key = append(key, ^digit)
	}
	return append(key, "\x00"+host+"|"+address...)
}

func putMapping(ip, recent *bolt.Bucket, target string, info domainMapping) error {
	host, address, ok := strings.Cut(target, "|")
	if !ok || domainName(host) != host || host == "" || addressString(address) != address || address == "" {
		return nil
	}
	if _, err := time.Parse(time.DateOnly, info.LastSeen); err != nil {
		return nil
	}
	key := []byte(address + "|" + host)
	old := readMappingValue(ip.Get(key))
	next := domainMapping{LastSeen: max(old.LastSeen, info.LastSeen), Sources: old.Sources | info.Sources}
	if old == next {
		return nil
	}
	if old.LastSeen != "" && old.LastSeen != next.LastSeen {
		if err := recent.Delete(mappingOrder(old.LastSeen, address, host)); err != nil {
			return err
		}
	}
	if err := ip.Put(key, mappingValue(next)); err != nil {
		return err
	}
	return recent.Put(mappingOrder(next.LastSeen, address, host), key)
}

func (p paths) saveMappings(archive *mappingArchive) error {
	if err := os.MkdirAll(filepath.Dir(p.mappingDBPath()), 0700); err != nil {
		return err
	}
	db, err := p.openMappingDB(false)
	if err != nil {
		return err
	}
	defer db.Close()
	return db.Update(func(tx *bolt.Tx) error {
		meta, err := tx.CreateBucketIfNotExists(mappingMeta)
		if err != nil {
			return err
		}
		ip, err := tx.CreateBucketIfNotExists(mappingByIP)
		if err != nil {
			return err
		}
		recent, err := tx.CreateBucketIfNotExists(mappingRecent)
		if err != nil {
			return err
		}
		if meta.Get(mappingMigrated) == nil {
			legacy := mappingArchive{}
			if err := readJSON(p.mappingPath(), &legacy.pending); err != nil {
				var pathErr *os.PathError
				if errors.As(err, &pathErr) {
					return fmt.Errorf("读取全局历史映射失败: %w", err)
				}
				legacy.pending = nil
				archive.migrationIssue = err
			}
			if err := legacy.importDeviceMappings(p); err != nil {
				return err
			}
			archive.migrationIssue = errors.Join(archive.migrationIssue, legacy.migrationIssue)
			legacy.importHistory(archive.legacyHistory)
			for key, info := range legacy.pending {
				if err := putMapping(ip, recent, key, info); err != nil {
					return err
				}
			}
			if err := meta.Put(mappingMigrated, []byte{1}); err != nil {
				return err
			}
		}
		cutoff := mappingCutoff(tx)
		for key, info := range archive.pending {
			if cutoff != 0 {
				for i, seen := range archive.observedAt[key] {
					if seen <= cutoff {
						info.Sources &^= 1 << i
					}
				}
			}
			if info.Sources != 0 {
				if err := putMapping(ip, recent, key, info); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

func (p paths) clearMappings() (any, error) {
	release, err := p.lockFile("domains.lock")
	if err != nil {
		return nil, err
	}
	defer release()
	if err := os.MkdirAll(filepath.Dir(p.mappingDBPath()), 0700); err != nil {
		return nil, err
	}
	db, err := p.openMappingDB(false)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	err = db.Update(func(tx *bolt.Tx) error {
		meta, err := tx.CreateBucketIfNotExists(mappingMeta)
		if err != nil {
			return err
		}
		for _, name := range [][]byte{mappingByIP, mappingRecent} {
			if tx.Bucket(name) != nil {
				if err := tx.DeleteBucket(name); err != nil {
					return err
				}
			}
			if _, err := tx.CreateBucket(name); err != nil {
				return err
			}
		}
		if err := meta.Put(mappingMigrated, []byte{1}); err != nil {
			return err
		}
		return meta.Put(mappingCleared, binary.BigEndian.AppendUint64(nil, uint64(time.Now().UnixNano())))
	})
	return map[string]bool{"ok": err == nil}, err
}

func indexedMapping(key, value []byte) mappingRow {
	addr, name, _ := strings.Cut(string(key), "|")
	return mappingRow{name, addr, readMappingValue(value)}
}

func (p paths) indexedMappingPage(query string, page int, out *mappingPage) (bool, error) {
	db, err := p.openMappingDB(true)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer db.Close()
	ready := false
	err = db.View(func(tx *bolt.Tx) error {
		ip, recent := tx.Bucket(mappingByIP), tx.Bucket(mappingRecent)
		if ip == nil || recent == nil {
			return nil
		}
		ready = true
		needle := []byte(query)
		return recent.ForEach(func(_, key []byte) error {
			address, host, _ := bytes.Cut(key, []byte("|"))
			if len(needle) == 0 || bytes.Contains(address, needle) || bytes.Contains(host, needle) {
				if out.Total/out.Size == page {
					out.Rows = append(out.Rows, indexedMapping(key, ip.Get(key)))
				}
				out.Total++
			}
			return nil
		})
	})
	return ready, err
}

func (p paths) exportMappings(input io.Reader) (any, error) {
	var request struct {
		After string `json:"after"`
	}
	if err := decodeInput(input, &request); err != nil {
		return nil, err
	}
	rows := []mappingRow{}
	next := ""
	db, err := p.openMappingDB(true)
	if os.IsNotExist(err) {
		return map[string]any{"ok": true, "rows": rows, "next": next}, nil
	}
	if err != nil {
		return nil, err
	}
	defer db.Close()
	err = db.View(func(tx *bolt.Tx) error {
		if bucket := tx.Bucket(mappingByIP); bucket != nil {
			cursor := bucket.Cursor()
			key, value := cursor.Seek([]byte(request.After))
			if request.After != "" && string(key) == request.After {
				key, value = cursor.Next()
			}
			for ; key != nil; key, value = cursor.Next() {
				if len(rows) == 100 {
					break
				}
				rows = append(rows, indexedMapping(key, value))
				next = string(key)
			}
			if key == nil {
				next = ""
			}
		}
		return nil
	})
	return map[string]any{"ok": true, "rows": rows, "next": next}, err
}
