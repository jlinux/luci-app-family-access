package main

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"strings"
	"time"
)

type dnsAnswer struct {
	address netip.Addr
	ttl     time.Duration
}

// dnsName follows only backward compression pointers and bounds name expansion.
func dnsName(packet []byte, start int) (string, int, bool) {
	pos, next, jumps := start, -1, 0
	var name strings.Builder
	for pos < len(packet) {
		n := int(packet[pos])
		pos++
		if n == 0 {
			if next < 0 {
				next = pos
			}
			return domainName(name.String()), next, true
		}
		if n&0xc0 == 0xc0 && pos < len(packet) && jumps < 16 {
			target := (n&0x3f)<<8 | int(packet[pos])
			if target >= pos-1 || target < 12 {
				break
			}
			if next < 0 {
				next = pos + 1
			}
			pos = target
			jumps++
			continue
		}
		if n > 63 || pos+n > len(packet) || name.Len()+n+1 > 254 {
			break
		}
		for _, ch := range packet[pos : pos+n] {
			if !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '-') {
				return "", 0, false
			}
		}
		if name.Len() > 0 {
			name.WriteByte('.')
		}
		name.Write(packet[pos : pos+n])
		pos += n
	}
	return "", 0, false
}

func dnsAnswers(packet []byte) (string, []dnsAnswer) {
	if len(packet) < 12 {
		return "", nil
	}
	flags := binary.BigEndian.Uint16(packet[2:4])
	count := int(binary.BigEndian.Uint16(packet[6:8]))
	if flags&0xfa0f != 0x8000 || binary.BigEndian.Uint16(packet[4:6]) != 1 || count < 1 || count > 64 {
		return "", nil
	}
	host, offset, ok := dnsName(packet, 12)
	if !ok || host == "" || offset+4 > len(packet) || binary.BigEndian.Uint16(packet[offset+2:offset+4]) != 1 {
		return "", nil
	}
	queryType := binary.BigEndian.Uint16(packet[offset : offset+2])
	if queryType != 1 && queryType != 28 {
		return "", nil
	}
	offset += 4
	type resource struct {
		name, alias string
		answer      dnsAnswer
	}
	records := make([]resource, 0, count)
	for range count {
		name, pos, ok := dnsName(packet, offset)
		if !ok || pos+10 > len(packet) {
			return "", nil
		}
		typ := binary.BigEndian.Uint16(packet[pos : pos+2])
		class := binary.BigEndian.Uint16(packet[pos+2 : pos+4])
		ttl := time.Duration(binary.BigEndian.Uint32(packet[pos+4:pos+8])) * time.Second
		data := pos + 10
		offset = data + int(binary.BigEndian.Uint16(packet[pos+8:pos+10]))
		if offset > len(packet) {
			return "", nil
		}
		if class != 1 || name == "" {
			continue
		}
		record := resource{name: name, answer: dnsAnswer{ttl: ttl}}
		switch {
		case typ == 5:
			alias, end, ok := dnsName(packet, data)
			if !ok || end != offset || alias == "" {
				return "", nil
			}
			record.alias = alias
		case typ == queryType && typ == 1 && offset-data == 4:
			record.answer.address = netip.AddrFrom4([4]byte(packet[data:offset]))
		case typ == queryType && typ == 28 && offset-data == 16:
			record.answer.address = netip.AddrFrom16([16]byte(packet[data:offset])).Unmap()
		default:
			continue
		}
		records = append(records, record)
	}
	name, maxTTL := host, time.Hour
	for range 9 {
		var answers []dnsAnswer
		var alias string
		for _, record := range records {
			if record.name != name {
				continue
			}
			if record.alias != "" {
				if alias != "" && record.alias != alias {
					return "", nil
				}
				alias = record.alias
				maxTTL = min(maxTTL, record.answer.ttl)
			} else if record.answer.address.IsGlobalUnicast() {
				answers = append(answers, record.answer)
			}
		}
		if alias == "" {
			for i := range answers {
				answers[i].ttl = min(answers[i].ttl, maxTTL)
			}
			return host, answers
		}
		if len(answers) != 0 {
			return "", nil
		}
		name = alias
	}
	return "", nil
}

type dnsKey struct {
	device  string
	address netip.Addr
}

type dnsEvidence struct {
	name         string
	seen, expiry time.Time
}

type dnsCandidates struct {
	names    [4]dnsEvidence
	overflow time.Time
}

const dnsGrace = metricsInterval

func (c *dnsCandidates) add(host string, now, expiry time.Time) {
	slot := -1
	for i, evidence := range c.names {
		if evidence.name == host {
			slot = i
			break
		}
		if slot < 0 && !evidence.expiry.Add(dnsGrace).After(now) {
			slot = i
		}
	}
	if slot >= 0 {
		c.names[slot] = dnsEvidence{host, now, expiry}
	} else if expiry.After(c.overflow) {
		c.overflow = expiry
	}
}

func (c *dnsCandidates) label(now time.Time) string {
	return c.labelWithin(now, 0)
}

func (c *dnsCandidates) labelWithin(now time.Time, grace time.Duration) string {
	if !c.overflow.IsZero() && c.overflow.Add(grace).After(now) {
		return ""
	}
	var names [4]string
	n := 0
	for _, evidence := range c.names {
		if !evidence.seen.After(now) && evidence.name != "" && evidence.expiry.Add(grace).After(now) {
			names[n] = evidence.name
			n++
		}
	}
	slices.Sort(names[:n])
	return strings.Join(names[:n], ",")
}
