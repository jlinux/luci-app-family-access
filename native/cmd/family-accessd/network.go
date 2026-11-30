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

func commandOutput(name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, name, args...).Output()
	if failure, ok := err.(*exec.ExitError); ok && len(failure.Stderr) > 0 {
		return nil, fmt.Errorf("%s: %w: %s", name, err, strings.TrimSpace(string(failure.Stderr)))
	}
	return output, err
}

func lanInterface() (int, string, []netip.Prefix, map[netip.Addr]bool, error) {
	data, err := commandOutput("ubus", "call", "network.interface.lan", "status")
	if err != nil {
		return 0, "", nil, nil, err
	}
	var status struct {
		LAN string `json:"l3_device"`
		Up  bool   `json:"up"`
	}
	if err := json.Unmarshal(data, &status); err != nil || !status.Up || !interfaceName.MatchString(status.LAN) {
		return 0, "", nil, nil, errors.New("LAN 接口不可用")
	}
	iface, err := net.InterfaceByName(status.LAN)
	if err != nil {
		return 0, "", nil, nil, err
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return 0, "", nil, nil, err
	}
	var prefixes []netip.Prefix
	hosts := make(map[netip.Addr]bool)
	for _, addr := range addrs {
		prefix, err := netip.ParsePrefix(addr.String())
		if err == nil && prefix.Bits() > 0 {
			hosts[prefix.Addr().Unmap()] = true
			prefix = prefix.Masked()
			if !slices.Contains(prefixes, prefix) {
				prefixes = append(prefixes, prefix)
			}
		}
	}
	if len(prefixes) == 0 {
		return 0, "", nil, nil, errors.New("LAN 前缀不可用")
	}
	return iface.Index, status.LAN, prefixes, hosts, nil
}

func localAddress(host netip.Addr, prefixes []netip.Prefix) bool {
	if !host.IsGlobalUnicast() {
		return true
	}
	return slices.ContainsFunc(prefixes, func(prefix netip.Prefix) bool { return prefix.Contains(host) })
}

func inventory(iface string, prefixes []netip.Prefix, leaseFile string, now time.Time) ([]device, error) {
	data, err := commandOutput("ip", "-j", "neigh", "show", "dev", iface)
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
	tuple               flowTuple
}

func parseFlow(line string) (flow, bool) {
	fields := strings.Fields(line)
	var tuples [2][]string
	var counters [2]uint64
	var src, dst, sport, dport string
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
			if direction == 0 {
				switch name {
				case "dst":
					dst = value
				case "sport":
					sport = value
				case "dport":
					dport = value
				}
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
	src, dst = addressString(src), addressString(dst)
	if src == "" || dst == "" {
		return flow{}, false
	}
	return flow{key, src, dst, usage{counters[0], counters[1]}, flowTuple{fields[2], src, dst, sport, dport}}, true
}

type counterSample struct {
	device string
	bytes  usage
	host   string
	dns    string
}

type observedTraffic struct {
	device, target, address string
	bytes                   usage
	key                     string
	proxied                 bool
}

func collect(reader io.Reader, managed map[string]string, prefixes []netip.Prefix, previous map[string]counterSample, previousOwners map[string]string, limit int, evidence domainEvidence) (map[string]counterSample, []observedTraffic, error) {
	current := map[string]counterSample{}
	increments := []observedTraffic{}
	labels := evidence.clash
	type candidateResult struct {
		count, increment int
		host             string
	}
	candidates := map[flowTuple]candidateResult{}
	scanner := bufio.NewScanner(reader)
	for scanner.Scan() {
		f, ok := parseFlow(scanner.Text())
		if !ok {
			continue
		}
		local := f.source
		id := managed[local]
		peer := f.target
		if id == "" {
			local, peer = f.target, f.source
			id = managed[local]
			f.bytes.Upload, f.bytes.Download = f.bytes.Download, f.bytes.Upload
		}
		if id == "" {
			continue
		}
		endpoint := f.tuple.withoutTarget()
		candidate := labels[endpoint]
		if local == f.source && candidate != "" {
			item := candidates[endpoint]
			item.count++
			item.increment = -1
			item.host = candidate
			candidates[endpoint] = item
		}
		remote, err := netip.ParseAddr(peer)
		if err != nil || localAddress(remote, prefixes) {
			continue
		}
		if len(current) >= limit {
			return nil, nil, fmt.Errorf("可见连接超出采样限制")
		}
		old, seen := previous[f.key]
		var host, dns string
		if local == f.source {
			continuous := seen && old.device == id && f.bytes.Upload >= old.bytes.Upload && f.bytes.Download >= old.bytes.Download
			if label, present := labels[f.tuple]; present {
				host = label
			} else if continuous {
				host = old.host
			}
			if continuous {
				dns = old.dns
			} else if !seen && evidence.dns != nil && previousOwners[local] == id {
				dns = evidence.dns(id, remote, evidence.now)
			}
		}
		current[f.key] = counterSample{id, f.bytes, host, dns}
		if previousOwners[local] != id || (seen && old.device != id) {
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
			address := remote.String()
			target := address
			if host != "" {
				target = host + "|" + target
			} else if dns != "" {
				target = "~" + dns + "|" + target
			} else if item, found := candidates[endpoint]; found && local == f.source {
				item.increment = len(increments)
				candidates[endpoint] = item
			}
			increments = append(increments, observedTraffic{id, target, address, delta, f.key, evidence.proxied[f.tuple] && local == f.source})
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, nil, err
	}
	for _, item := range candidates {
		if item.count == 1 && item.increment >= 0 {
			row := &increments[item.increment]
			row.target = "?" + item.host + "|" + row.target
		}
	}
	return current, increments, nil
}
