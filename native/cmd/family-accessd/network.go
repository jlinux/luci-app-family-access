package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

var interfaceName = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,15}$`)

func command(input, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin = strings.NewReader(input)
	return cmd.CombinedOutput()
}

func lanInterface() (string, []netip.Prefix, error) {
	data, err := command("", "ubus", "call", "network.interface.lan", "status")
	if err != nil {
		return "", nil, err
	}
	var status struct {
		LAN string `json:"l3_device"`
		Up  bool   `json:"up"`
	}
	if err := json.Unmarshal(data, &status); err != nil || !status.Up || !interfaceName.MatchString(status.LAN) {
		return "", nil, errors.New("LAN 接口不可用")
	}
	iface, err := net.InterfaceByName(status.LAN)
	if err != nil {
		return "", nil, err
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return "", nil, err
	}
	var prefixes []netip.Prefix
	for _, addr := range addrs {
		prefix, err := netip.ParsePrefix(addr.String())
		if err == nil && prefix.Bits() > 0 {
			prefix = prefix.Masked()
			if !slices.Contains(prefixes, prefix) {
				prefixes = append(prefixes, prefix)
			}
		}
	}
	if len(prefixes) == 0 {
		return "", nil, errors.New("LAN 前缀不可用")
	}
	return status.LAN, prefixes, nil
}

func localAddress(host netip.Addr, prefixes []netip.Prefix) bool {
	if !host.IsGlobalUnicast() {
		return true
	}
	return slices.ContainsFunc(prefixes, func(prefix netip.Prefix) bool { return prefix.Contains(host) })
}

func inventory(iface string, prefixes []netip.Prefix, leaseFile string, now time.Time) ([]device, error) {
	data, err := command("", "ip", "-j", "neigh", "show", "dev", iface)
	if err != nil {
		return nil, fmt.Errorf("无法读取 LAN 邻居")
	}
	var entries []struct {
		IP    string   `json:"dst"`
		MAC   string   `json:"lladdr"`
		State []string `json:"state"`
	}
	if err := json.Unmarshal(data, &entries); err != nil {
		return nil, err
	}
	items := map[string]*device{}
	byIP := map[string]string{}
	for _, entry := range entries {
		if slices.Contains(entry.State, "FAILED") || slices.Contains(entry.State, "INCOMPLETE") {
			continue
		}
		id, err := deviceID(entry.MAC)
		if err != nil || id != strings.ToLower(entry.MAC) {
			continue
		}
		ip, err := netip.ParseAddr(entry.IP)
		if err != nil || !ip.IsGlobalUnicast() || !localAddress(ip, prefixes) {
			continue
		}
		if items[id] == nil {
			items[id] = &device{ID: id, MAC: id, Name: id}
		}
		item := items[id]
		item.IPs = append(item.IPs, ip.String())
		item.Online = item.Online || slices.Contains(entry.State, "REACHABLE")
		byIP[ip.String()] = id
	}
	if file, err := os.Open(leaseFile); err == nil {
		defer file.Close()
		scanner := bufio.NewScanner(file)
		for scanner.Scan() {
			fields := strings.Fields(scanner.Text())
			if len(fields) < 4 {
				continue
			}
			expiry, err := strconv.ParseInt(fields[0], 10, 64)
			if err != nil || (expiry != 0 && expiry <= now.Unix()) {
				continue
			}
			id, err := deviceID(fields[1])
			ip, ipErr := netip.ParseAddr(fields[2])
			if err != nil || ipErr != nil || !ip.IsGlobalUnicast() || !localAddress(ip, prefixes) {
				continue
			}
			if owner := byIP[ip.String()]; owner != "" && owner != id {
				continue
			}
			if items[id] == nil {
				items[id] = &device{ID: id, MAC: id, Name: id}
			}
			item := items[id]
			if fields[3] != "*" {
				item.Name = fields[3]
			}
			if !slices.Contains(item.IPs, ip.String()) {
				item.IPs = append(item.IPs, ip.String())
			}
		}
		if err := scanner.Err(); err != nil {
			return nil, err
		}
	}
	devices := make([]device, 0, len(items))
	for _, item := range items {
		sort.Strings(item.IPs)
		devices = append(devices, *item)
	}
	sort.Slice(devices, func(i, j int) bool { return devices[i].ID < devices[j].ID })
	return devices, nil
}

type flow struct {
	key, source, target string
	bytes               usage
}

func parseFlow(line string) (flow, bool) {
	fields := strings.Fields(line)
	var tuples [2][]string
	var counters [2]uint64
	var src, dst string
	direction := -1
	var counted [2]bool
	for _, field := range fields {
		name, value, ok := strings.Cut(field, "=")
		if !ok {
			continue
		}
		if name == "src" {
			direction++
		}
		if direction < 0 || direction > 1 {
			continue
		}
		switch name {
		case "src", "dst", "sport", "dport", "type", "code", "id", "zone":
			tuples[direction] = append(tuples[direction], field)
			if direction == 0 && name == "src" {
				src = value
			}
			if direction == 0 && name == "dst" {
				dst = value
			}
		case "bytes":
			number, err := strconv.ParseUint(value, 10, 64)
			if err != nil {
				return flow{}, false
			}
			counters[direction], counted[direction] = number, true
		}
	}
	if len(fields) < 4 || direction != 1 || src == "" || dst == "" || !counted[0] || !counted[1] {
		return flow{}, false
	}
	key := strings.Join(fields[:4], " ") + " " + strings.Join(tuples[0], " ") + " " + strings.Join(tuples[1], " ")
	return flow{key, src, dst, usage{counters[0], counters[1]}}, true
}

type counterSample struct {
	device string
	bytes  usage
}

type observedTraffic struct {
	device, target string
	bytes          usage
}

func collect(reader io.Reader, managed map[string]string, prefixes []netip.Prefix, previous map[string]counterSample, limit int) (map[string]counterSample, []observedTraffic, error) {
	current := map[string]counterSample{}
	increments := []observedTraffic{}
	scanner := bufio.NewScanner(reader)
	for scanner.Scan() {
		f, ok := parseFlow(scanner.Text())
		if !ok {
			continue
		}
		id := managed[f.source]
		peer := f.target
		if id == "" {
			id, peer = managed[f.target], f.source
			f.bytes.Upload, f.bytes.Download = f.bytes.Download, f.bytes.Upload
		}
		if id == "" {
			continue
		}
		remote, err := netip.ParseAddr(peer)
		if err != nil || localAddress(remote, prefixes) {
			continue
		}
		if len(current) >= limit {
			return nil, nil, fmt.Errorf("可见连接超出采样限制")
		}
		current[f.key] = counterSample{id, f.bytes}
		old, seen := previous[f.key]
		if previous == nil || (seen && old.device != id) {
			continue
		}
		delta := f.bytes
		if seen {
			if delta.Upload >= old.bytes.Upload {
				delta.Upload -= old.bytes.Upload
			}
			if delta.Download >= old.bytes.Download {
				delta.Download -= old.bytes.Download
			}
		}
		if delta != (usage{}) {
			increments = append(increments, observedTraffic{id, remote.String(), delta})
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, nil, err
	}
	return current, increments, nil
}
