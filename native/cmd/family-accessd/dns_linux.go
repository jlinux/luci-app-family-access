package main

import (
	"container/list"
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"runtime"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

const maxDNSAddresses = 8192

type resolvedDomain struct {
	domain  string
	address netip.Addr
}

type dnsEntry struct {
	key   dnsKey
	names dnsCandidates
}

type dnsListener struct {
	file *os.File
	done chan struct{}

	mu                 sync.Mutex
	sources            map[netip.Addr]bool
	owners             map[string]string
	macs               map[[6]byte]string
	cache              map[dnsKey]*list.Element
	observed           map[resolvedDomain]time.Time
	recent             list.List
	evictions, dropped uint64
}

// Filter Ethernet frames before they reach Go. Only locally sent UDP/53
// packets on the bound interface are delivered to this packet socket.
func attachDNSFilter(fd int) error {
	const (
		loadByte = syscall.BPF_LD | syscall.BPF_B | syscall.BPF_ABS
		loadHalf = syscall.BPF_LD | syscall.BPF_H | syscall.BPF_ABS
		equal    = syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K
		returnK  = syscall.BPF_RET | syscall.BPF_K
	)
	filters := []syscall.SockFilter{
		{Code: loadByte, K: 0xfffff004}, // SKF_AD_OFF + SKF_AD_PKTTYPE
		{Code: equal, Jt: 1, K: syscall.PACKET_OUTGOING},
		{Code: returnK},
		{Code: loadHalf, K: 12}, // EtherType
		{Code: equal, Jf: 7, K: syscall.ETH_P_IP},
		{Code: loadByte, K: 23}, // IPv4 protocol
		{Code: equal, Jf: 10, K: syscall.IPPROTO_UDP},
		{Code: loadHalf, K: 20}, // Reject IPv4 fragments
		{Code: syscall.BPF_JMP | syscall.BPF_JSET | syscall.BPF_K, Jt: 8, K: 0x3fff},
		{Code: syscall.BPF_LDX | syscall.BPF_B | syscall.BPF_MSH, K: 14}, // IPv4 IHL
		{Code: syscall.BPF_LD | syscall.BPF_H | syscall.BPF_IND, K: 14},
		{Code: equal, Jt: 6, Jf: 5, K: 53},
		{Code: equal, Jf: 4, K: syscall.ETH_P_IPV6},
		{Code: loadByte, K: 20}, // IPv6 next header
		{Code: equal, Jf: 2, K: syscall.IPPROTO_UDP},
		{Code: loadHalf, K: 54}, // UDP without IPv6 extension headers
		{Code: equal, Jt: 1, K: 53},
		{Code: returnK},
		{Code: returnK, K: 8192},
	}
	program := syscall.SockFprog{Len: uint16(len(filters)), Filter: &filters[0]}
	_, _, err := syscall.Syscall6(syscall.SYS_SETSOCKOPT, uintptr(fd), syscall.SOL_SOCKET,
		syscall.SO_ATTACH_FILTER, uintptr(unsafe.Pointer(&program)), unsafe.Sizeof(program), 0)
	runtime.KeepAlive(filters)
	if err != 0 {
		return err
	}
	return nil
}

func listenDNS(index int) (*dnsListener, error) {
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC|syscall.SOCK_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	if err = attachDNSFilter(fd); err == nil {
		protocol := binary.NativeEndian.Uint16([]byte{0, syscall.ETH_P_ALL})
		err = syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: protocol, Ifindex: index})
	}
	if err != nil {
		syscall.Close(fd)
		return nil, err
	}
	listener := &dnsListener{
		file: os.NewFile(uintptr(fd), "lan-dns"), done: make(chan struct{}),
		cache: make(map[dnsKey]*list.Element), observed: make(map[resolvedDomain]time.Time),
	}
	go listener.read()
	return listener, nil
}

func (d *dnsListener) read() {
	defer close(d.done)
	defer d.file.Close()
	var frame [8192]byte
	for {
		n, err := d.file.Read(frame[:])
		if err != nil {
			return
		}
		d.observe(frame[:n], time.Now())
	}
}

// Bounds check all headers again before touching DNS data. The socket filter
// only narrows the feed and does not validate protocol lengths.
func dnsDatagram(frame []byte) (src, dst netip.Addr, payload []byte) {
	if len(frame) < 14 {
		return
	}
	ip := frame[14:]
	var udp []byte
	switch binary.BigEndian.Uint16(frame[12:14]) {
	case syscall.ETH_P_IP:
		if len(ip) < 20 || ip[0]>>4 != 4 || ip[9] != syscall.IPPROTO_UDP || binary.BigEndian.Uint16(ip[6:8])&0x3fff != 0 {
			return
		}
		start, end := int(ip[0]&15)*4, int(binary.BigEndian.Uint16(ip[2:4]))
		if start < 20 || end > len(ip) || end < start+8 {
			return
		}
		src, dst = netip.AddrFrom4([4]byte(ip[12:16])), netip.AddrFrom4([4]byte(ip[16:20]))
		udp = ip[start:end]
	case syscall.ETH_P_IPV6:
		if len(ip) < 48 || ip[0]>>4 != 6 || ip[6] != syscall.IPPROTO_UDP {
			return
		}
		end := 40 + int(binary.BigEndian.Uint16(ip[4:6]))
		if end > len(ip) || end < 48 {
			return
		}
		src, dst = netip.AddrFrom16([16]byte(ip[8:24])), netip.AddrFrom16([16]byte(ip[24:40]))
		udp = ip[40:end]
	default:
		return
	}
	size := int(binary.BigEndian.Uint16(udp[4:6]))
	if binary.BigEndian.Uint16(udp[:2]) == 53 && size >= 8 && size <= len(udp) {
		payload = udp[8:size]
	}
	return
}

func (d *dnsListener) observe(frame []byte, now time.Time) {
	src, dst, packet := dnsDatagram(frame)
	if packet == nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.sources[src] {
		return
	}
	macOwner := d.macs[[6]byte(frame[:6])]
	address := dst.String()
	owner := d.owners[address]
	if owner == "" && dst.IsLinkLocalUnicast() {
		owner = macOwner
	}
	if owner == "" || (owner != address && owner != macOwner) {
		return
	}
	host, answers := dnsAnswers(packet)
	for _, answer := range answers {
		item := resolvedDomain{host, answer.address}
		if _, known := d.observed[item]; known || len(d.observed) < maxDNSAddresses {
			d.observed[item] = now
		} else {
			d.dropped++
		}
		d.remember(dnsKey{owner, answer.address}, host, now, answer.ttl)
	}
}

func (d *dnsListener) forget(element *list.Element) {
	delete(d.cache, element.Value.(*dnsEntry).key)
	d.recent.Remove(element)
}

func (d *dnsListener) remember(key dnsKey, host string, now time.Time, ttl time.Duration) {
	element := d.cache[key]
	if element == nil {
		if len(d.cache) >= maxDNSAddresses {
			d.forget(d.recent.Back())
			d.evictions++
		}
		element = d.recent.PushFront(&dnsEntry{key: key})
		d.cache[key] = element
	} else {
		d.recent.MoveToFront(element)
	}
	element.Value.(*dnsEntry).names.add(host, now, now.Add(ttl))
}

func (d *dnsListener) update(sources map[netip.Addr]bool, owners map[string]string, cfg config, now time.Time) {
	macs := make(map[[6]byte]string)
	managed := make(map[string]bool)
	for _, rule := range cfg.Devices {
		managed[rule.ID] = true
		if mac, err := net.ParseMAC(rule.ID); err == nil && len(mac) == 6 {
			macs[[6]byte(mac)] = rule.ID
		}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.sources, d.owners, d.macs = sources, owners, macs
	for key, element := range d.cache {
		entry := &element.Value.(*dnsEntry).names
		if !managed[key.device] {
			d.forget(element)
			continue
		}
		for i, item := range entry.names {
			if !item.expiry.Add(dnsGrace).After(now) {
				entry.names[i] = dnsEvidence{}
			}
		}
		if !entry.overflow.Add(dnsGrace).After(now) && entry.names == ([4]dnsEvidence{}) {
			d.forget(element)
		}
	}
}

func (d *dnsListener) candidate(device string, address netip.Addr, now time.Time) string {
	d.mu.Lock()
	defer d.mu.Unlock()
	if recent := d.cache[dnsKey{device, address}]; recent != nil {
		return recent.Value.(*dnsEntry).names.labelWithin(now, dnsGrace)
	}
	return ""
}

func (s *sampler) collectDNSMappings() {
	if s.dns == nil {
		return
	}
	s.dns.mu.Lock()
	observed := s.dns.observed
	if len(observed) == 0 {
		s.dns.mu.Unlock()
		return
	}
	s.dns.observed = make(map[resolvedDomain]time.Time)
	s.dns.mu.Unlock()
	for item, seen := range observed {
		if s.location != nil {
			seen = seen.In(s.location)
		}
		s.mappings.observeAt(item.domain, item.address.String(), seen.Format(time.DateOnly), mappingDNS, seen)
	}
}

func (s *sampler) stopDNS() {
	if s.dns != nil {
		s.dns.file.Close()
		<-s.dns.done
		s.collectDNSMappings()
		s.dns = nil
	}
}

func (s *sampler) updateDNS(index int, sources map[netip.Addr]bool, owners map[string]string, cfg config, now time.Time) string {
	if index == 0 || len(owners) == 0 {
		s.stopDNS()
		s.dnsIndex = 0
		return ""
	}
	if s.dnsIndex != index {
		s.stopDNS()
		s.dnsIndex, s.dnsAttempt = index, time.Time{}
	}
	if s.dns != nil {
		select {
		case <-s.dns.done:
			s.collectDNSMappings()
			s.dns = nil
		default:
		}
	}
	if s.dns == nil && now.Sub(s.dnsAttempt) >= 30*time.Second {
		s.dnsAttempt = now
		s.dns, _ = listenDNS(index)
	}
	if s.dns == nil {
		return "unavailable"
	}
	s.dns.update(sources, owners, cfg, now)
	return "listening"
}
