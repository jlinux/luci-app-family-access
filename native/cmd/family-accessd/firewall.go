package main

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const table = "family_access"
const leaseSeconds = 15
const listForwardPriority = -5

type lanFlowtable struct {
	Family   string   `json:"family"`
	Table    string   `json:"table"`
	Name     string   `json:"name"`
	Priority *int     `json:"prio"`
	Hook     string   `json:"hook"`
	Flags    []string `json:"flags"`
	Devices  []string `json:"dev"`
}

func eligible(iface string) (lanHooks, bool, string) {
	data, err := commandOutput("nft", "-j", "list", "flowtables")
	if err != nil {
		return lanHooks{}, false, "无法确认流量卸载状态"
	}
	var flowtables struct {
		Entries []struct {
			Flowtable *lanFlowtable `json:"flowtable"`
		} `json:"nftables"`
	}
	if json.Unmarshal(data, &flowtables) != nil || flowtables.Entries == nil {
		return lanHooks{}, false, "无法解析流量卸载状态"
	}
	accelerated := false
	var offloaded []lanFlowtable
	for _, entry := range flowtables.Entries {
		if entry.Flowtable == nil {
			continue
		}
		accelerated = true
		offloaded = append(offloaded, *entry.Flowtable)
		if entry.Flowtable.Hook != "ingress" || entry.Flowtable.Priority == nil || *entry.Flowtable.Priority <= lanHookPriority {
			return lanHooks{}, false, "当前流量加速优先级无法安全应用规则"
		}
	}
	if enabled, err := commandOutput("uci", "-q", "get", "openclash.config.enable"); err == nil && strings.TrimSpace(string(enabled)) == "1" {
		accelerated = true
	}
	networks, err := net.Interfaces()
	if err != nil {
		return lanHooks{}, false, "无法确认代理接口"
	}
	for _, iface := range networks {
		if _, err := os.Stat(filepath.Join("/sys/class/net", iface.Name, "tun_flags")); err == nil && iface.Flags&net.FlagUp != 0 {
			accelerated = true
		}
	}
	if !accelerated {
		return lanHooks{}, true, ""
	}
	hooks, err := softwareLANHooks(iface)
	if err != nil {
		return lanHooks{}, false, err.Error()
	}
	hooks.offloaded = offloaded
	return hooks, true, ""
}

func ownerMap(devices []device, cfg config, prefixes []netip.Prefix) map[string]string {
	managed := map[string]bool{}
	for _, rule := range cfg.Devices {
		managed[rule.ID] = true
	}
	owners := map[string]string{}
	for _, device := range devices {
		if managed[device.ID] {
			for _, addr := range device.IPs {
				owners[addr] = device.ID
			}
		}
	}
	for _, rule := range cfg.Devices {
		addr, err := netip.ParseAddr(rule.ID)
		if err == nil && addr.IsGlobalUnicast() && localAddress(addr, prefixes) {
			owners[rule.ID] = rule.ID
		}
	}
	return owners
}

const clearTable = "destroy table inet " + table + "\n"

func clearRules() error {
	out, err := command(clearTable+clearLANRules, "nft", "-f", "-")
	if err != nil {
		return fmt.Errorf("无法撤回规则: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

func setLine(name, kind, flags string, values []string, expires bool) string {
	sort.Strings(values)
	line := fmt.Sprintf(" set %s { type %s; %s", name, kind, flags)
	if len(values) != 0 {
		if expires {
			for i := range values {
				values[i] += fmt.Sprintf(" timeout %ds", leaseSeconds)
			}
		}
		line += " elements = { " + strings.Join(values, ", ") + " };"
	}
	return line + " }\n"
}

func renderRules(iface string, prefixes []netip.Prefix, ipOwners map[string]string, cfg config, now time.Time, hooks ...lanHooks) (string, []string) {
	active := []string{}
	denied := map[string]bool{}
	matched := map[string]bool{}
	var macs, deny4, deny6, local4, local6 []string
	var guardMACs, guard4, guard6 []string
	for _, rule := range cfg.Devices {
		if cfg.categoryGuard[rule.ID] {
			if _, err := net.ParseMAC(rule.ID); err == nil {
				guardMACs = append(guardMACs, rule.ID)
			}
		}
		if !rule.denied(now) {
			continue
		}
		denied[rule.ID] = true
		if _, err := net.ParseMAC(rule.ID); err == nil {
			macs = append(macs, rule.ID)
			matched[rule.ID] = true
		}
	}
	for ip, owner := range ipOwners {
		if cfg.categoryGuard[owner] {
			switch addr, err := netip.ParseAddr(ip); {
			case err != nil:
			case addr.Is4():
				guard4 = append(guard4, addr.String())
			default:
				guard6 = append(guard6, addr.String())
			}
		}
		if !denied[owner] {
			continue
		}
		switch addr, err := netip.ParseAddr(ip); {
		case err != nil:
		case addr.Is4():
			deny4 = append(deny4, addr.String())
			matched[owner] = true
		default:
			deny6 = append(deny6, addr.String())
			matched[owner] = true
		}
	}
	guard := len(guardMACs)+len(guard4)+len(guard6) != 0
	if len(macs)+len(deny4)+len(deny6) == 0 && !guard {
		return clearTable + clearLANRules, []string{}
	}
	for _, rule := range cfg.Devices {
		if matched[rule.ID] {
			active = append(active, rule.ID)
		}
	}
	useHooks := len(hooks) != 0 && len(hooks[0].ports) != 0
	if useHooks && !guard {
		return hooks[0].render(prefixes, macs, deny4, deny6), active
	}
	for _, prefix := range prefixes {
		if prefix.Addr().Is4() {
			local4 = append(local4, prefix.String())
		} else {
			local6 = append(local6, prefix.String())
		}
	}
	var body strings.Builder
	if useHooks {
		body.WriteString(hooks[0].render(prefixes, macs, deny4, deny6))
	} else {
		body.WriteString(clearTable + clearLANRules)
	}
	fmt.Fprintf(&body, "table inet %s {\n", table)
	body.WriteString(setLine("local4", "ipv4_addr", "flags interval; auto-merge;", local4, false))
	body.WriteString(setLine("local6", "ipv6_addr", "flags interval; auto-merge;", local6, false))
	body.WriteString(setLine("macs", "ether_addr", "flags timeout;", macs, true))
	body.WriteString(setLine("blocked4", "ipv4_addr", "flags timeout;", deny4, true))
	body.WriteString(setLine("blocked6", "ipv6_addr", "flags timeout;", deny6, true))
	if !useHooks {
		fmt.Fprintf(&body, ` chain uplink {
  type filter hook prerouting priority -175; policy accept;
  iifname != %q return
  fib daddr type { local, broadcast, multicast } return
  ip daddr @local4 return
  ip6 daddr @local6 return
  ether saddr @macs counter drop
  ip saddr @blocked4 counter drop
  ip6 saddr @blocked6 counter drop
 }
 chain downlink {
  type filter hook forward priority -5; policy accept;
  oifname != %q return
  ip saddr @local4 return
  ip6 saddr @local6 return
  ip daddr @blocked4 counter drop
  ip6 daddr @blocked6 counter drop
 }
`, iface, iface)
	}
	if guard {
		body.WriteString(setLine("listed_macs", "ether_addr", "flags timeout;", guardMACs, true))
		body.WriteString(setLine("listed4", "ipv4_addr", "flags timeout;", guard4, true))
		body.WriteString(setLine("listed6", "ipv6_addr", "flags timeout;", guard6, true))
		fmt.Fprintf(&body, ` chain list_forward {
  type filter hook forward priority %d; policy accept;
  iifname != %q return
  oifname "utun" return
  ip daddr @local4 return
  ip6 daddr @local6 return
  ether saddr @listed_macs counter drop
  ip saddr @listed4 counter drop
  ip6 saddr @listed6 counter drop
 }
 chain list_return {
  type filter hook forward priority %d; policy accept;
  oifname != %q return
  iifname "utun" return
  ip saddr @local4 return
  ip6 saddr @local6 return
  ip daddr @listed4 counter drop
  ip6 daddr @listed6 counter drop
 }
`, listForwardPriority, iface, listForwardPriority, iface)
	}
	body.WriteString("}\n")
	return body.String(), active
}

func applyRules(batch string) error {
	// nft applies the complete batch atomically.
	if output, err := command(batch, "nft", "-f", "-"); err != nil {
		return fmt.Errorf("规则提交失败: %s", strings.TrimSpace(string(output)))
	}
	return nil
}
