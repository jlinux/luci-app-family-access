package main

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

const categorySourceSet = "family_access_category4"
const categoryRouteComment = "family-access-category"

var chinaBypass = regexp.MustCompile(`(?m)^\s*ip daddr @china_ip_route ip daddr != @china_ip_route_pass counter return # handle ([0-9]+)$`)
var clashTUNMark = regexp.MustCompile(`(?m)^\s*meta mark set (0x[0-9a-f]+) counter # handle [0-9]+$`)
var categoryRouteHandle = regexp.MustCompile(`(?m)comment "family-access-category" # handle ([0-9]+)$`)

func syncCategoryRouting(sources map[string]string) error {
	var addresses []string
	for source := range sources {
		if ip, err := netip.ParseAddr(source); err == nil && ip.Is4() {
			addresses = append(addresses, ip.String())
		}
	}
	if len(addresses) == 0 {
		return clearCategoryRouting()
	}
	setting, err := commandOutput("uci", "-q", "get", "openclash.config.china_ip_route")
	if err != nil || strings.TrimSpace(string(setting)) != "1" {
		return clearCategoryRouting()
	}

	raw, err := commandOutput("nft", "-a", "-s", "list", "chain", "inet", "fw4", "openclash_mangle")
	if err != nil {
		return categoryRoutingError("无法确认 OpenClash 的大陆 IP 绕过链")
	}
	chain := string(raw)
	bypass, mark := chinaBypass.FindStringSubmatch(chain), clashTUNMark.FindStringSubmatch(chain)
	if len(bypass) != 2 || len(mark) != 2 || strings.Index(chain, bypass[0]) >= strings.Index(chain, mark[0]) {
		return categoryRoutingError("当前 OpenClash 模式无法为受管设备接入大陆 IP 流量")
	}
	route, err := commandOutput("ip", "-4", "route", "get", "114.114.114.114", "mark", mark[1])
	if err != nil || !strings.Contains(" "+strings.TrimSpace(string(route))+" ", " dev utun ") {
		return categoryRoutingError("无法确认 OpenClash TUN 的策略路由")
	}
	_, setErr := commandOutput("nft", "list", "set", "inet", "fw4", categorySourceSet)
	batch := categoryRoutingBatch(chain, setErr == nil, bypass[1], mark[1], addresses)
	if _, err := command(batch, "nft", "-f", "-"); err != nil {
		return fmt.Errorf("无法更新受管设备的 OpenClash 路由")
	}
	return nil
}

func categoryRoutingError(message string) error {
	if err := clearCategoryRouting(); err != nil {
		return fmt.Errorf("%s。%w", message, err)
	}
	return fmt.Errorf("%s", message)
}

func categoryRoutingBatch(chain string, hasSet bool, bypass, mark string, addresses []string) string {
	var batch strings.Builder
	if hasSet {
		fmt.Fprintf(&batch, "flush set inet fw4 %s\n", categorySourceSet)
	} else {
		fmt.Fprintf(&batch, "add set inet fw4 %s { type ipv4_addr; flags timeout; }\n", categorySourceSet)
	}
	slices.Sort(addresses)
	elements := make([]string, 0, len(addresses))
	for _, address := range addresses {
		elements = append(elements, fmt.Sprintf("%s timeout %ds", address, leaseSeconds))
	}
	fmt.Fprintf(&batch, "add element inet fw4 %s { %s }\n", categorySourceSet, strings.Join(elements, ", "))
	// Re-insert the owned rule if OpenClash changes the mark or the order.
	owned := categoryRouteHandle.FindStringSubmatchIndex(chain)
	if len(owned) != 0 {
		lineStart := strings.LastIndex(chain[:owned[0]], "\n") + 1
		if strings.Contains(chain[lineStart:owned[0]], "meta mark set "+mark+" ") &&
			owned[0] < strings.Index(chain, "return # handle "+bypass) {
			return batch.String()
		}
		fmt.Fprintf(&batch, "delete rule inet fw4 openclash_mangle handle %s\n", chain[owned[2]:owned[3]])
	}
	fmt.Fprintf(&batch, "insert rule inet fw4 openclash_mangle position %s ip saddr @%s meta l4proto { tcp, udp } ip daddr @china_ip_route ip daddr != @china_ip_route_pass meta mark set %s counter return comment %q\n", bypass, categorySourceSet, mark, categoryRouteComment)
	return batch.String()
}

func clearCategoryRouting() error {
	if _, err := commandOutput("nft", "list", "set", "inet", "fw4", categorySourceSet); err != nil {
		return nil
	}
	if _, err := commandOutput("nft", "flush", "set", "inet", "fw4", categorySourceSet); err != nil {
		return fmt.Errorf("无法清空受管设备的 OpenClash 路由")
	}
	return nil
}
