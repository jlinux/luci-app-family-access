package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type domainEvidence struct {
	clash   map[flowTuple]string
	proxied map[flowTuple]bool
	dns     func(string, netip.Addr, time.Time) string
	now     time.Time
}

type flowTuple struct {
	protocol, source, target, sport, dport string
}

func (tuple flowTuple) withoutTarget() flowTuple {
	tuple.target = ""
	return tuple
}

type controllerConnection struct {
	Network         string          `json:"network"`
	SourceIP        string          `json:"sourceIP"`
	DestinationIP   string          `json:"destinationIP"`
	SourcePort      json.RawMessage `json:"sourcePort"`
	DestinationPort json.RawMessage `json:"destinationPort"`
	SniffHost       string          `json:"sniffHost"`
	Host            string          `json:"host"`
}

func domainName(value string) string {
	name := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(value)), ".")
	if len(name) > 253 || !strings.Contains(name, ".") || net.ParseIP(name) != nil {
		return ""
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return ""
		}
		for _, ch := range label {
			if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-') {
				return ""
			}
		}
	}
	return name
}

func addressString(value string) string {
	if ip, err := netip.ParseAddr(value); err == nil && ip.Zone() == "" {
		return ip.Unmap().String()
	}
	return ""
}

func connectionPort(value json.RawMessage) string {
	n, err := strconv.ParseUint(strings.Trim(string(value), "\""), 10, 16)
	if err != nil || n == 0 {
		return ""
	}
	return strconv.FormatUint(n, 10)
}

func readConnectionDomains(r io.Reader, owners map[string]string, observed ...map[flowTuple]bool) (map[flowTuple]string, error) {
	var snapshot struct {
		Connections []struct {
			Metadata controllerConnection `json:"metadata"`
			Chains   []string             `json:"chains"`
		} `json:"connections"`
	}
	if err := json.NewDecoder(r).Decode(&snapshot); err != nil {
		return nil, err
	}
	domains := map[flowTuple]string{}
	endpointCounts := map[flowTuple]int{}
	candidates := map[flowTuple]string{}
	for _, entry := range snapshot.Connections {
		m := entry.Metadata
		tuple := flowTuple{strings.ToLower(m.Network), addressString(m.SourceIP), addressString(m.DestinationIP),
			connectionPort(m.SourcePort), connectionPort(m.DestinationPort)}
		if owners[tuple.source] == "" || tuple.sport == "" || tuple.dport == "" {
			continue
		}
		if len(observed) != 0 && tuple.target != "" && len(entry.Chains) != 0 {
			observed[0][tuple] = true
		}
		endpoint := tuple.withoutTarget()
		endpointCounts[endpoint]++
		host := domainName(m.SniffHost)
		if host == "" {
			host = domainName(m.Host)
		}
		if host == "" {
			continue
		}
		if tuple.target == "" {
			// UDP clients may use one socket for multiple destinations.
			if tuple.protocol == "tcp" && m.DestinationIP == "" {
				candidates[endpoint] = host
			}
			continue
		}
		if previous, found := domains[tuple]; found && previous != host {
			// Ambiguous tuples are not used for attribution.
			domains[tuple] = ""
		} else {
			domains[tuple] = host
		}
	}
	for endpoint, host := range candidates {
		if endpointCounts[endpoint] == 1 {
			domains[endpoint] = host
		}
	}
	return domains, nil
}

type clashController struct {
	port, secret string
}

func controllerConfig(r io.Reader) clashController {
	var controller clashController
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		line := scanner.Text()
		key, value, ok := strings.Cut(line, ":")
		if !ok || (key != "external-controller" && key != "secret") {
			continue
		}
		value = strings.TrimSpace(value)
		switch {
		case strings.HasPrefix(value, "\""):
			decoded, err := strconv.Unquote(value)
			if err != nil {
				continue
			}
			value = decoded
		case strings.HasPrefix(value, "'") && strings.HasSuffix(value, "'") && len(value) >= 2:
			value = strings.ReplaceAll(value[1:len(value)-1], "''", "'")
		default:
			if head, _, ok := strings.Cut(value, " #"); ok {
				value = strings.TrimSpace(head)
			}
		}
		if key == "secret" {
			controller.secret = value
		} else if host, port, err := net.SplitHostPort(value); err == nil {
			// An explicitly external listener is never used. Requests stay on IPv4 loopback.
			if host != "" && host != "0.0.0.0" && host != "127.0.0.1" && host != "localhost" && host != "::" {
				continue
			}
			if n, err := strconv.ParseUint(port, 10, 16); err == nil && n != 0 {
				controller.port = port
			}
		}
	}
	return controller
}

func discoverOpenClash() clashController {
	pids, err := commandOutput("pidof", "clash", "mihomo", "clash_meta")
	if err != nil && len(pids) == 0 {
		return clashController{}
	}
	for _, id := range strings.Fields(string(pids)) {
		if n, err := strconv.ParseUint(id, 10, 32); err != nil || n == 0 {
			continue
		}
		args, err := os.ReadFile(filepath.Join("/proc", id, "cmdline"))
		if err != nil {
			continue
		}
		var config string
		root := "/etc/openclash"
		fields := strings.Split(string(args), "\x00")
		for i := 1; i+1 < len(fields); i++ {
			switch fields[i] {
			case "-f":
				config = fields[i+1]
			case "-d":
				root = fields[i+1]
			}
		}
		if config == "" {
			config = "config.yaml"
		}
		if !filepath.IsAbs(config) {
			config = filepath.Join(root, config)
		}
		resolved, err := filepath.EvalSymlinks(config)
		if err != nil || !strings.HasPrefix(resolved, "/etc/openclash/") {
			continue
		}
		file, err := os.Open(resolved)
		if err != nil {
			continue
		}
		controller := controllerConfig(file)
		file.Close()
		if controller.port != "" {
			return controller
		}
	}
	return clashController{}
}

var controllerClient = &http.Client{
	Transport:     &http.Transport{Proxy: nil, DisableKeepAlives: true},
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

func (c clashController) currentDomains(owners map[string]string, observed ...map[flowTuple]bool) (map[flowTuple]string, bool) {
	if c.port == "" || len(owners) == 0 {
		return nil, false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 800*time.Millisecond)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1:"+c.port+"/connections", nil)
	if err != nil {
		return nil, false
	}
	if c.secret != "" {
		request.Header.Set("Authorization", "Bearer "+c.secret)
	}
	response, err := controllerClient.Do(request)
	if err != nil {
		return nil, false
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, false
	}
	values, err := readConnectionDomains(io.LimitReader(response.Body, 8<<20), owners, observed...)
	return values, err == nil
}

func (c clashController) request(ctx context.Context, method, path string, out any) error {
	if c.port == "" {
		return fmt.Errorf("无法连接 OpenClash 控制器")
	}
	request, err := http.NewRequestWithContext(ctx, method, "http://127.0.0.1:"+c.port+path, nil)
	if err != nil {
		return fmt.Errorf("无法创建 OpenClash 控制器请求")
	}
	if c.secret != "" {
		request.Header.Set("Authorization", "Bearer "+c.secret)
	}
	response, err := controllerClient.Do(request)
	if err != nil {
		return fmt.Errorf("无法连接 OpenClash 控制器")
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNotFound && method == http.MethodDelete {
		return nil // The connection may have closed since the snapshot.
	}
	if response.StatusCode != http.StatusOK && response.StatusCode != http.StatusNoContent {
		return fmt.Errorf("OpenClash 控制器返回 HTTP %d", response.StatusCode)
	}
	if out != nil {
		if err := json.NewDecoder(io.LimitReader(response.Body, 8<<20)).Decode(out); err != nil {
			return fmt.Errorf("无法解析 OpenClash 控制器响应")
		}
	}
	return nil
}
