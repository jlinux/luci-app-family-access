package main

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
)

const lanHookPriority = -500
const clearLANRules = "destroy table netdev " + table + "\n"

type lanHooks struct {
	ports     []string
	mac       string
	offloaded []lanFlowtable
}

func softwareLANHooks(iface string) (lanHooks, error) {
	var hooks lanHooks
	ports, err := os.ReadDir(filepath.Join("/sys/class/net", iface, "brif"))
	if err != nil || len(ports) == 0 {
		return hooks, fmt.Errorf("无法确认 LAN 网桥端口")
	}
	vlan, err := os.ReadFile(filepath.Join("/sys/class/net", iface, "bridge/vlan_filtering"))
	if err != nil || strings.TrimSpace(string(vlan)) != "0" {
		return hooks, fmt.Errorf("当前流量加速环境的 VLAN 尚未验证")
	}
	bridge, err := net.InterfaceByName(iface)
	if err != nil || len(bridge.HardwareAddr) != 6 {
		return hooks, fmt.Errorf("无法确认 LAN 网桥地址")
	}
	hooks.mac = bridge.HardwareAddr.String()
	for _, entry := range ports {
		port := entry.Name()
		if !interfaceName.MatchString(port) {
			return lanHooks{}, fmt.Errorf("LAN 端口名称无效")
		}
		driver, err := os.Readlink(filepath.Join("/sys/class/net", port, "device/driver"))
		if err != nil || filepath.Base(driver) != "virtio_net" {
			return lanHooks{}, fmt.Errorf("当前流量加速环境的 LAN 端口尚未验证")
		}
		hooks.ports = append(hooks.ports, port)
	}
	return hooks, nil
}

func (h lanHooks) render(prefixes []netip.Prefix, macs, deny4, deny6 []string) string {
	var local4, local6 []string
	for _, prefix := range prefixes {
		if prefix.Addr().Is4() {
			local4 = append(local4, prefix.String())
		} else {
			local6 = append(local6, prefix.String())
		}
	}
	var body strings.Builder
	fmt.Fprintf(&body, "%s%s table netdev %s {\n", clearTable, clearLANRules, table)
	body.WriteString(setLine("local4", "ipv4_addr", "flags interval; auto-merge;", local4, false))
	body.WriteString(setLine("local6", "ipv6_addr", "flags interval; auto-merge;", local6, false))
	body.WriteString(setLine("macs", "ether_addr", "flags timeout;", macs, true))
	body.WriteString(setLine("blocked4", "ipv4_addr", "flags timeout;", deny4, true))
	body.WriteString(setLine("blocked6", "ipv6_addr", "flags timeout;", deny6, true))
	for index, port := range h.ports {
		fmt.Fprintf(&body, ` chain uplink_%d {
  type filter hook ingress device %q priority %d; policy accept;
  ether daddr != %s return
  ip daddr @local4 return
  ip6 daddr @local6 return
  ip daddr { 0.0.0.0/8, 169.254.0.0/16, 224.0.0.0/4, 255.255.255.255 } return
  ip6 daddr { fe80::/10, ff00::/8 } return
  meta protocol { ip, ip6 } ether saddr @macs counter drop
  ip saddr @blocked4 counter drop
  ip6 saddr @blocked6 counter drop
 }
 chain downlink_%d {
  type filter hook egress device %q priority %d; policy accept;
  ether saddr != %s return
  ip saddr @local4 return
  ip6 saddr @local6 return
  ip daddr { 224.0.0.0/4, 255.255.255.255 } return
  ip6 daddr ff00::/8 return
  ip6 saddr fe80::/10 return
  meta protocol { ip, ip6 } ether daddr @macs counter drop
  ip daddr @blocked4 counter drop
  ip6 daddr @blocked6 counter drop
 }
`, index, port, lanHookPriority, h.mac, index, port, lanHookPriority, h.mac)
	}
	body.WriteString("}\n")
	return body.String()
}
