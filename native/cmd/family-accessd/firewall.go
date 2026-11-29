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

func eligible() (bool, string) {
	data, err := command("", "nft", "-j", "list", "flowtables")
	if err != nil {
		return false, "无法确认流量卸载状态"
	}
	var flowtables struct {
		Entries []map[string]json.RawMessage `json:"nftables"`
	}
	if json.Unmarshal(data, &flowtables) != nil || flowtables.Entries == nil {
		return false, "无法解析流量卸载状态"
	}
	for _, entry := range flowtables.Entries {
		if _, present := entry["flowtable"]; present {
			return false, "当前有流量卸载规则，等待验证按设备排除"
		}
	}
	if enabled, err := command("", "uci", "-q", "get", "openclash.config.enable"); err == nil && strings.TrimSpace(string(enabled)) == "1" {
		return false, "当前启用了 OpenClash，等待验证代理接管和回程"
	}
	networks, err := net.Interfaces()
	if err != nil {
		return false, "无法确认代理接口"
	}
	for _, iface := range networks {
		if _, err := os.Stat(filepath.Join("/sys/class/net", iface.Name, "tun_flags")); err == nil && iface.Flags&net.FlagUp != 0 {
			return false, "当前有运行中的 TUN 接口"
		}
	}
	return true, ""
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
	out, err := command(clearTable, "nft", "-f", "-")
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

func renderRules(iface string, prefixes []netip.Prefix, ipOwners map[string]string, cfg config, now time.Time) (string, []string) {
	active := []string{}
	denied := map[string]bool{}
	var macs, deny4, deny6, local4, local6 []string
	for _, rule := range cfg.Devices {
		if !rule.denied(now) {
			continue
		}
		denied[rule.ID] = true
		active = append(active, rule.ID)
		if _, err := net.ParseMAC(rule.ID); err == nil {
			macs = append(macs, rule.ID)
		}
	}
	for ip, owner := range ipOwners {
		if !denied[owner] {
			continue
		}
		switch addr, err := netip.ParseAddr(ip); {
		case err != nil:
		case addr.Is4():
			deny4 = append(deny4, addr.String())
		default:
			deny6 = append(deny6, addr.String())
		}
	}
	if len(macs)+len(deny4)+len(deny6) == 0 {
		return clearTable, []string{}
	}
	for _, prefix := range prefixes {
		if prefix.Addr().Is4() {
			local4 = append(local4, prefix.String())
		} else {
			local6 = append(local6, prefix.String())
		}
	}
	var body strings.Builder
	fmt.Fprintf(&body, "%stable inet %s {\n", clearTable, table)
	body.WriteString(setLine("local4", "ipv4_addr", "flags interval; auto-merge;", local4, false))
	body.WriteString(setLine("local6", "ipv6_addr", "flags interval; auto-merge;", local6, false))
	body.WriteString(setLine("macs", "ether_addr", "flags timeout;", macs, true))
	body.WriteString(setLine("blocked4", "ipv4_addr", "flags timeout;", deny4, true))
	body.WriteString(setLine("blocked6", "ipv6_addr", "flags timeout;", deny6, true))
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
}
`, iface, iface)
	return body.String(), active
}

func applyRules(batch string) error {
	if output, err := command(batch, "nft", "-c", "-f", "-"); err != nil {
		return fmt.Errorf("规则检查失败: %s", strings.TrimSpace(string(output)))
	}
	if output, err := command(batch, "nft", "-f", "-"); err != nil {
		return fmt.Errorf("规则提交失败: %s", strings.TrimSpace(string(output)))
	}
	return nil
}
