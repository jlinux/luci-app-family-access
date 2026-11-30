package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"slices"
	"strings"
)

// The forward guard must run before fw4 can add a connection to its flowtable.
// Already offloaded connections still bypass the forward hook until they drain.
func validateWindowOffload(tables []lanFlowtable, raw []byte) error {
	if len(tables) != 1 {
		return fmt.Errorf("当前有多个流量卸载路径")
	}
	ft := tables[0]
	if ft.Family != "inet" || ft.Table != "fw4" || ft.Name != "ft" || len(ft.Flags) != 0 ||
		slices.Contains(ft.Devices, "utun") {
		return fmt.Errorf("当前流量卸载路径无法确认名单覆盖")
	}
	var ruleset struct {
		Entries []struct {
			Chain *struct {
				Name     string `json:"name"`
				Hook     string `json:"hook"`
				Priority *int   `json:"prio"`
			} `json:"chain"`
			Rule *struct {
				Chain string                       `json:"chain"`
				Expr  []map[string]json.RawMessage `json:"expr"`
			} `json:"rule"`
		} `json:"nftables"`
	}
	if json.Unmarshal(raw, &ruleset) != nil || ruleset.Entries == nil {
		return fmt.Errorf("无法读取 fw4 流量卸载规则")
	}
	validForward := false
	for _, entry := range ruleset.Entries {
		if chain := entry.Chain; chain != nil && chain.Name == "forward" {
			validForward = chain.Hook == "forward" && chain.Priority != nil && *chain.Priority > listForwardPriority
		}
		if rule := entry.Rule; rule != nil {
			for _, expr := range rule.Expr {
				if flow := expr["flow"]; flow != nil {
					var spec struct {
						Operation string `json:"op"`
						Table     string `json:"flowtable"`
					}
					if json.Unmarshal(flow, &spec) != nil || rule.Chain != "forward" ||
						spec.Operation != "add" || spec.Table != "@ft" {
						return fmt.Errorf("fw4 流量卸载规则可能早于名单防护")
					}
				}
			}
		}
	}
	if !validForward {
		return fmt.Errorf("无法确认 fw4 转发优先级")
	}
	return nil
}

func offloadedWindowDevices(input io.Reader, owners map[string]string, prefixes []netip.Prefix) (map[string]bool, error) {
	pending := map[string]bool{}
	scanner := bufio.NewScanner(input)
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.Contains(line, "[OFFLOAD]") && !strings.Contains(line, "[HW_OFFLOAD]") {
			continue
		}
		var addresses []string
		external := false
		for _, field := range strings.Fields(line) {
			key, value, _ := strings.Cut(field, "=")
			if key == "src" || key == "dst" {
				addr, err := netip.ParseAddr(value)
				if err != nil {
					return nil, fmt.Errorf("无法核对已卸载连接的地址")
				}
				addr = addr.Unmap()
				external = external || !localAddress(addr, prefixes)
				addresses = append(addresses, addr.String())
			}
		}
		if len(addresses) != 4 {
			return nil, fmt.Errorf("无法核对已卸载连接的地址")
		}
		if external {
			for _, addr := range addresses {
				if id := owners[addr]; id != "" {
					pending[id] = true
				}
			}
		}
	}
	return pending, scanner.Err()
}

func (p paths) windowOffloadIssues(tables []lanFlowtable, owners map[string]string, prefixes []netip.Prefix, scheduled scheduledCategories) {
	if len(tables) == 0 || len(scheduled.required) == 0 {
		return
	}
	raw, err := commandOutput("nft", "-j", "-s", "-t", "list", "table", "inet", "fw4")
	if err == nil {
		err = validateWindowOffload(tables, raw)
	} else {
		err = fmt.Errorf("无法读取 fw4 流量卸载规则")
	}
	var pending map[string]bool
	if err == nil {
		file, openErr := os.Open(p.conntrack)
		if openErr == nil {
			defer file.Close()
			pending, openErr = offloadedWindowDevices(file, owners, prefixes)
		}
		if openErr != nil {
			err = fmt.Errorf("无法核对设备已卸载的连接")
		}
	}
	for id := range scheduled.required {
		if scheduled.issues[id] == "" {
			if err != nil {
				scheduled.issues[id] = err.Error()
			} else if pending[id] {
				scheduled.issues[id] = "正在等待该设备的旧卸载连接结束"
			}
		}
	}
}
