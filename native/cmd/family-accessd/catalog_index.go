package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"
	"google.golang.org/protobuf/encoding/protowire"
)

var catalogGroups = []byte("groups")
var catalogDomains = []byte("domains")
var catalogPrefixes = []byte("prefixes")
var catalogPatterns = []byte("patterns")
var catalogMetadata = []byte("metadata")

type geoGroup struct {
	Name       string   `json:"name,omitempty"`
	Categories []string `json:"categories,omitempty"`
	ID         string   `json:"id"`
	Domains    int      `json:"domains"`
	IPs        int      `json:"ips"`
}

type geoCatalog struct {
	Format   int       `json:"format,omitempty"`
	SiteHash string    `json:"site_hash"`
	IPHash   string    `json:"ip_hash"`
	Updated  time.Time `json:"updated"`
	Groups   int       `json:"groups"`
	Domains  int       `json:"domains"`
	IPs      int       `json:"ips"`
}

type geoRecord struct {
	value []byte
	kind  uint64
}

func walkProto(data []byte, visit func(protowire.Number, uint64, []byte) error) error {
	for len(data) > 0 {
		number, wire, n := protowire.ConsumeTag(data)
		if n < 0 {
			return protowire.ParseError(n)
		}
		data = data[n:]
		var value uint64
		var body []byte
		switch wire {
		case protowire.BytesType:
			body, n = protowire.ConsumeBytes(data)
		case protowire.VarintType:
			value, n = protowire.ConsumeVarint(data)
		default:
			n = protowire.ConsumeFieldValue(number, wire, data)
		}
		if n < 0 {
			return protowire.ParseError(n)
		}
		if err := visit(number, value, body); err != nil {
			return err
		}
		data = data[n:]
	}
	return nil
}

var geoGroupName = regexp.MustCompile("^[a-z0-9_!@.+-]{1,100}$")

func walkGeo(ctx context.Context, data []byte, visit func(string, [][]byte, bool) error) error {
	count := 0
	err := walkProto(data, func(number protowire.Number, unused uint64, body []byte) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if number != 1 || len(body) == 0 {
			return fmt.Errorf("无效的 Geo 数据")
		}
		var id string
		var entries [][]byte
		var inverse bool
		err := walkProto(body, func(field protowire.Number, value uint64, raw []byte) error {
			switch field {
			case 1:
				id = strings.ToLower(string(raw))
			case 2:
				entries = append(entries, raw)
			case 3:
				inverse = value != 0
			}
			return nil
		})
		if err != nil {
			return err
		}
		if !geoGroupName.MatchString(id) || len(entries) == 0 {
			return fmt.Errorf("无效的 Geo 分组")
		}
		count++
		return visit(id, entries, inverse)
	})
	if err == nil && count == 0 {
		return fmt.Errorf("Geo 数据为空")
	}
	return err
}

func readGeoRecord(data []byte, ip bool) (geoRecord, error) {
	var record geoRecord
	err := walkProto(data, func(number protowire.Number, value uint64, body []byte) error {
		if (number == 1 && ip) || (number == 2 && !ip) {
			record.value = body
		} else if number == 1 || number == 2 {
			record.kind = value

		}
		return nil
	})
	return record, err
}

func geoSuffix(id string, key []byte) []byte {
	return append(append(key, 0), id...)
}

func prefixIndexKey(prefix netip.Prefix) []byte {
	addr := prefix.Masked().Addr().AsSlice()
	return append([]byte{byte(len(addr)), byte(prefix.Bits())}, addr...)
}

func indexGeoGroup(tx *bolt.Tx, id string, entries [][]byte, ip, inverse bool, meta *geoCatalog, regions *geoRegions) error {
	groups := tx.Bucket(catalogGroups)
	row := geoGroup{ID: id}
	if raw := groups.Get([]byte(id)); raw != nil {
		if err := json.Unmarshal(raw, &row); err != nil {
			return err
		}
	} else {
		meta.Groups++
	}
	for _, data := range entries {
		record, err := readGeoRecord(data, ip)
		if err != nil {
			return err
		}
		var bucket *bolt.Bucket
		var key []byte
		if ip {
			addr, valid := netip.AddrFromSlice(record.value)
			if !valid || record.kind > uint64(addr.BitLen()) {
				return fmt.Errorf("无效的 IP 网段")
			}
			row.IPs++
			meta.IPs++
			if inverse {
				continue
			}
			prefix := netip.PrefixFrom(addr, int(record.kind))
			if regionCode(id) {
				regions.add(id, prefix)
				continue
			}
			bucket = tx.Bucket(catalogPrefixes)
			key = prefixIndexKey(prefix)
		} else {
			if record.kind > 3 || len(record.value) == 0 || len(record.value) > 4096 || bytes.IndexByte(record.value, 0) >= 0 {
				return fmt.Errorf("无效的域名规则")
			}
			row.Domains++
			meta.Domains++
			bucket = tx.Bucket(catalogDomains)
			if record.kind < 2 {
				bucket = tx.Bucket(catalogPatterns)
			} else {
				record.value = bytes.ToLower(record.value)
			}
			key = append([]byte{byte(record.kind)}, record.value...)
		}
		if err := bucket.Put(geoSuffix(id, key), []byte{}); err != nil {
			return err
		}
	}
	raw, err := json.Marshal(row)
	if err != nil {
		return err
	}
	return groups.Put([]byte(id), raw)
}

func buildGeoCatalog(ctx context.Context, output string, site, ip []byte, meta geoCatalog) (geoCatalog, error) {
	dir := filepath.Dir(output)
	// The packed regions use fewer bytes than their input records; the domain index
	// needs additional B+ tree pages. Check free blocks before growing a new file.
	estimate := uint64(len(site))*5 + uint64(len(ip))*2
	if err := checkCatalogSpace(dir, estimate); err != nil {
		return meta, err
	}
	meta.Format = catalogFormat
	if err := os.MkdirAll(dir, 0700); err != nil {
		return meta, err
	}
	file, err := os.CreateTemp(dir, ".catalog-*")
	if err != nil {
		return meta, err
	}
	staging := file.Name()
	defer os.Remove(staging)
	if err := file.Close(); err != nil {
		return meta, err
	}
	db, err := bolt.Open(staging, 0600, &bolt.Options{NoFreelistSync: true, NoSync: true})
	if err != nil {
		return meta, err
	}
	err = db.Update(func(tx *bolt.Tx) error {
		for _, name := range [][]byte{catalogGroups, catalogDomains, catalogPrefixes, catalogPatterns, catalogMetadata, catalogRegions} {
			if _, err := tx.CreateBucket(name); err != nil {
				return err
			}
		}
		return nil
	})
	var regions geoRegions
	for _, catalog := range []struct {
		raw []byte
		ip  bool
	}{{site, false}, {ip, true}} {
		if err != nil {
			break
		}
		err = walkGeo(ctx, catalog.raw, func(id string, entries [][]byte, inverse bool) error {
			if err := checkCatalogSpace(dir, uint64(len(entries))*128+catalogChunk); err != nil {
				return err
			}
			return db.Update(func(tx *bolt.Tx) error {
				return indexGeoGroup(tx, id, entries, catalog.ip, inverse, &meta, &regions)
			})
		})
	}
	if err == nil {
		err = regions.write(db, dir)
	}
	if err == nil {
		err = db.Update(func(tx *bolt.Tx) error {
			raw, err := json.Marshal(meta)
			if err != nil {
				return err
			}
			return tx.Bucket(catalogMetadata).Put([]byte("version"), raw)
		})
	}
	if err == nil {
		err = db.Sync()
	}
	closeErr := db.Close()
	if err != nil {
		return meta, err
	}
	if closeErr != nil {
		return meta, closeErr
	}
	if err := ctx.Err(); err != nil {
		return meta, err
	}
	if err := os.Rename(staging, output); err != nil {
		return meta, err
	}
	folder, err := os.Open(dir)
	if err != nil {
		return meta, err
	}
	defer folder.Close()
	return meta, folder.Sync()
}

func geoNames(bucket *bolt.Bucket, key []byte) []string {
	cursor := bucket.Cursor()
	prefix := append(key, 0)
	var names []string
	for row, _ := cursor.Seek(prefix); bytes.HasPrefix(row, prefix); row, _ = cursor.Next() {
		names = append(names, string(row[len(prefix):]))
	}
	return names
}

func broadGeoGroup(id string) bool {
	if len(id) == 2 && id != "qq" && id != "ea" {
		return true
	}
	switch id {
	case "private", "global", "public-tracker", "gfw", "greatfire", "tld-!cn", "geolocation":
		return true
	}
	return strings.HasPrefix(id, "category-") || strings.HasPrefix(id, "geolocation-") ||
		strings.Contains(id, "@") || strings.HasPrefix(id, "tld-")
}

var geoDisplayNames = map[string]string{
	"bilibili": "哔哩哔哩", "douyin": "抖音及关联服务", "youtube": "YouTube", "telegram": "Telegram",
}

func geoDisplay(id string) string {
	if display := geoDisplayNames[id]; display != "" {
		return display
	}
	return id
}

func geoAppNames(ids []string) []string {
	var names []string
	for _, id := range ids {
		if !broadGeoGroup(id) {
			names = append(names, geoDisplay(id))
		}
	}
	// Favor a known product over its umbrella group on the same domain rule.
	parents := map[string][]string{"YouTube": {"google", "alphabet"}, "抖音及关联服务": {"bytedance"}}
	for product, umbrella := range parents {
		if slices.Contains(names, product) {
			names = slices.DeleteFunc(names, func(name string) bool { return slices.Contains(umbrella, name) })
		}
	}
	slices.Sort(names)
	return slices.Compact(names)
}

type geoPattern struct {
	group, keyword string
	regex          *regexp.Regexp
}

type geoMatcher struct {
	tx       *bolt.Tx
	patterns []geoPattern
}

func newGeoMatcher(tx *bolt.Tx) geoMatcher {
	m := geoMatcher{tx: tx}
	cursor := tx.Bucket(catalogPatterns).Cursor()
	for key, _ := cursor.First(); key != nil; key, _ = cursor.Next() {
		if len(key) < 4 {
			continue
		}
		value, group, ok := strings.Cut(string(key[1:]), "\x00")
		if !ok || broadGeoGroup(group) {
			continue
		}
		if key[0] == 0 {
			m.patterns = append(m.patterns, geoPattern{group: group, keyword: strings.ToLower(value)})
		} else if r, err := regexp.Compile(value); err == nil {
			m.patterns = append(m.patterns, geoPattern{group: group, regex: r})
		}
	}
	return m
}

func (m geoMatcher) matchDomain(host string) (group, hint string) {
	bucket := m.tx.Bucket(catalogDomains)
	apps := geoAppNames(geoNames(bucket, append([]byte{3}, host...)))
	for name := host; len(apps) == 0 && name != ""; {
		apps = geoAppNames(geoNames(bucket, append([]byte{2}, name...)))
		_, name, _ = strings.Cut(name, ".")
	}
	if len(apps) == 1 {
		return apps[0], ""
	}
	if len(apps) > 1 {
		return "", strings.Join(apps, "、")
	}
	var ids []string
	for _, pattern := range m.patterns {
		if pattern.regex != nil && pattern.regex.MatchString(host) ||
			pattern.keyword != "" && strings.Contains(host, pattern.keyword) {
			ids = append(ids, pattern.group)
			if len(ids) >= 8 {
				break
			}
		}
	}
	return "", strings.Join(geoAppNames(ids), "、")
}

func (m geoMatcher) matchIP(host string) (string, []string) {
	addr, err := netip.ParseAddr(host)
	if err != nil || addr.Zone() != "" {
		return "", nil
	}
	bucket := m.tx.Bucket(catalogPrefixes)
	regions := m.tx.Bucket(catalogRegions)
	var countries []string
	for bits := addr.BitLen(); bits > 0; bits-- {
		prefix := netip.PrefixFrom(addr, bits)
		ids := geoNames(bucket, prefixIndexKey(prefix))
		if regions != nil && len(countries) < 3 {
			countries = lookupRegions(regions, prefix, countries)
		}
		var services []string
		for _, id := range ids {
			if broadGeoGroup(id) {
				if len(countries) < 3 {
					countries = append(countries, strings.ToUpper(id))
				}
			} else {
				services = append(services, id)
			}
		}
		if len(services) > 0 {
			categories := categoryNames(services)
			for i, service := range services {
				services[i] = geoDisplay(service)
			}
			return strings.Join(services, "、"), categories
		}
	}
	if len(countries) > 0 {
		return "GeoIP " + strings.Join(countries, "、"), nil
	}
	return "", nil
}

func decodeCatalogVersion(tx *bolt.Tx, version *geoCatalog) error {
	return json.Unmarshal(tx.Bucket(catalogMetadata).Get([]byte("version")), version)
}
