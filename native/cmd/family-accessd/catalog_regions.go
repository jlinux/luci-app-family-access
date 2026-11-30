package main

import (
	"bytes"
	"fmt"
	"net/netip"
	"path/filepath"
	"sort"
	"strings"

	bolt "go.etcd.io/bbolt"
	"golang.org/x/sys/unix"
)

var catalogRegions = []byte("regions")

const catalogFormat = 2
const catalogReserve = 24 << 20
const catalogChunk = 8 << 20

type regionPrefix struct {
	address [16]byte
	code    [2]byte
}

type geoRegions [2][129][]regionPrefix

func regionCode(id string) bool {
	return len(id) == 2 && broadGeoGroup(id) && id[0] >= 'a' && id[0] <= 'z' && id[1] >= 'a' && id[1] <= 'z'
}

func (regions *geoRegions) add(id string, prefix netip.Prefix) {
	var row regionPrefix
	address := prefix.Masked().Addr()
	family := 0
	if address.Is6() {
		family = 1
	}
	copy(row.address[:], address.AsSlice())
	copy(row.code[:], id)
	regions[family][prefix.Bits()] = append(regions[family][prefix.Bits()], row)
}

func (regions *geoRegions) write(db *bolt.DB, dir string) error {
	for family, lengths := range regions {
		width := 4
		if family == 1 {
			width = 16
		}
		for bits, rows := range lengths {
			if len(rows) == 0 {
				continue
			}
			sort.Slice(rows, func(i, j int) bool {
				if cmp := bytes.Compare(rows[i].address[:width], rows[j].address[:width]); cmp != 0 {
					return cmp < 0
				}
				return bytes.Compare(rows[i].code[:], rows[j].code[:]) < 0
			})
			packed := make([]byte, 0, len(rows)*(width+2))
			for _, entry := range rows {
				packed = append(packed, entry.address[:width]...)
				packed = append(packed, entry.code[:]...)
			}
			if err := checkCatalogSpace(dir, uint64(len(packed))+catalogChunk); err != nil {
				return err
			}
			if err := db.Update(func(tx *bolt.Tx) error {
				return tx.Bucket(catalogRegions).Put([]byte{byte(width), byte(bits)}, packed)
			}); err != nil {
				return err
			}
		}
	}
	return nil
}

func lookupRegions(bucket *bolt.Bucket, prefix netip.Prefix, countries []string) []string {
	key := prefixIndexKey(prefix)
	packed := bucket.Get(key[:2])
	ip := key[2:]
	size := len(ip) + 2
	i := sort.Search(len(packed)/size, func(i int) bool {
		return bytes.Compare(packed[i*size:i*size+len(ip)], ip) >= 0
	})
	for offset := i * size; offset+size <= len(packed) && len(countries) < 3; offset += size {
		record := packed[offset : offset+size]
		if !bytes.Equal(record[:len(ip)], ip) {
			break
		}
		code := strings.ToUpper(string(record[len(ip):]))
		if len(countries) == 0 || countries[len(countries)-1] != code {
			countries = append(countries, code)
		}
	}
	return countries
}

type catalogSpaceError struct{ available, required uint64 }

func (e catalogSpaceError) Error() string {
	const mib = 1 << 20
	return fmt.Sprintf("规则索引空间不足，可用 %d MiB，需要 %d MiB（含系统余量），保留现有规则",
		e.available/mib, (e.required+mib-1)/mib)
}

func checkCatalogSpace(dir string, estimate uint64) error {
	var stats unix.Statfs_t
	for {
		err := unix.Statfs(dir, &stats)
		if err == nil {
			break
		}
		if err != unix.ENOENT || filepath.Dir(dir) == dir {
			return fmt.Errorf("无法检查规则索引可用空间: %w", err)
		}
		dir = filepath.Dir(dir)
	}
	available := uint64(stats.Bavail) * uint64(stats.Bsize)
	required := estimate + catalogReserve
	if available < required {
		return catalogSpaceError{available, required}
	}
	return nil
}
