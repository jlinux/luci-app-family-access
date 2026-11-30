package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"
)

const rulesProject = "https://github.com/MetaCubeX/meta-rules-dat"
const catalogID = "catalog"

const releaseCommitURL = "https://api.github.com/repos/MetaCubeX/meta-rules-dat/commits/release"

var catalogMirrors = []struct {
	name, url string
	pinned    bool
}{
	{"jsDelivr", "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/", false},
	{"jsDelivr 固定版本", "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@", true},
	{"GitHub Raw", "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/release/", false},
}

type catalogSync struct {
	Checked time.Time `json:"checked"`
	Error   string    `json:"error,omitempty"`
	Source  string    `json:"source,omitempty"`
}

func (p paths) catalogPath() string {
	return filepath.Join(filepath.Dir(p.config), "catalog", "rules.db")
}

func (p paths) catalogStatusPath() string {
	return filepath.Join(filepath.Dir(p.config), "catalog", "status.json")
}

func (p paths) openCatalog() (*bolt.DB, error) {
	return bolt.Open(p.catalogPath(), 0600, &bolt.Options{ReadOnly: true, Timeout: 500 * time.Millisecond})
}

func catalogVersion(db *bolt.DB) (geoCatalog, error) {
	var version geoCatalog
	err := db.View(func(tx *bolt.Tx) error {
		for _, name := range [][]byte{catalogGroups, catalogDomains, catalogPrefixes, catalogPatterns, catalogMetadata} {
			if tx.Bucket(name) == nil {
				return fmt.Errorf("规则索引缺少数据")
			}
		}
		return decodeCatalogVersion(tx, &version)
	})
	return version, err
}

func (p paths) currentCatalog() (geoCatalog, error) {
	db, err := p.openCatalog()
	if err != nil {
		return geoCatalog{}, err
	}
	defer db.Close()
	return catalogVersion(db)
}

func catalogClient() *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.DialContext = (&net.Dialer{Timeout: 8 * time.Second, KeepAlive: 30 * time.Second}).DialContext
	transport.ResponseHeaderTimeout = 12 * time.Second
	return &http.Client{Transport: transport, Timeout: 90 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func fetchCatalogData(ctx context.Context, client *http.Client, url string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	res, err := client.Do(req)
	if err != nil {
		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			return nil, fmt.Errorf("连接或下载超时")
		}
		return nil, fmt.Errorf("HTTPS 连接失败")
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", res.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil || len(raw) == 0 || int64(len(raw)) > limit {
		return nil, fmt.Errorf("文件读取失败或超出大小限制")
	}
	return raw, nil
}

func catalogHash(ctx context.Context, client *http.Client, base, file string) (string, error) {
	raw, err := fetchCatalogData(ctx, client, base+file+".sha256sum", 1024)
	if err != nil {
		return "", err
	}
	fields := strings.Fields(string(raw))
	if len(fields) != 2 || strings.TrimPrefix(fields[1], "*") != file {
		return "", fmt.Errorf("校验文件格式错误")
	}
	hash, err := hex.DecodeString(fields[0])
	if err != nil || len(hash) != sha256.Size {
		return "", fmt.Errorf("无效的 SHA-256")
	}
	return hex.EncodeToString(hash), nil
}

func catalogFile(ctx context.Context, client *http.Client, base, file, want string) ([]byte, error) {
	raw, err := fetchCatalogData(ctx, client, base+file, 48<<20)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(raw)
	if hex.EncodeToString(digest[:]) != want {
		return nil, fmt.Errorf("SHA-256 不匹配")
	}
	return raw, nil
}

func catalogReleaseCommit(ctx context.Context, client *http.Client) (string, error) {
	data, err := fetchCatalogData(ctx, client, releaseCommitURL, 128<<10)
	if err != nil {
		return "", err
	}
	var release struct {
		SHA string `json:"sha"`
	}
	if err := json.Unmarshal(data, &release); err != nil || len(release.SHA) != 40 {
		return "", fmt.Errorf("上游提交格式无效")
	}
	commit, err := hex.DecodeString(release.SHA)
	if err != nil {
		return "", fmt.Errorf("上游提交格式无效")
	}
	return hex.EncodeToString(commit), nil
}

func (p paths) refreshCatalog(ctx context.Context, client *http.Client, now time.Time, old geoCatalog) catalogSync {
	result := catalogSync{Checked: now}
	var issues []string
	for _, mirror := range catalogMirrors {
		if ctx.Err() != nil {
			break
		}
		base := mirror.url
		if mirror.pinned {
			commit, err := catalogReleaseCommit(ctx, client)
			if err != nil {
				issues = append(issues, mirror.name+" "+err.Error())
				continue
			}
			// An immutable ref keeps the files and their checksums on the same revision.
			base += commit + "/"
		}
		siteHash, err := catalogHash(ctx, client, base, "geosite.dat")
		var ipHash string
		if err == nil {
			ipHash, err = catalogHash(ctx, client, base, "geoip.dat")
		}
		if err == nil && siteHash == old.SiteHash && ipHash == old.IPHash && old.Format == catalogFormat {
			result.Source = mirror.name
			return result
		}
		var site, ip []byte
		if err == nil {
			site, err = catalogFile(ctx, client, base, "geosite.dat", siteHash)
		}
		if err == nil {
			ip, err = catalogFile(ctx, client, base, "geoip.dat", ipHash)
		}
		if err != nil {
			issues = append(issues, mirror.name+" "+err.Error())
			continue
		}
		result.Source = mirror.name
		_, err = buildGeoCatalog(ctx, p.catalogPath(), site, ip, geoCatalog{
			SiteHash: siteHash, IPHash: ipHash, Updated: time.Now().UTC(),
		})
		if err == nil {
			return result
		}
		fmt.Fprintln(os.Stderr, "构建应用规则索引:", err)
		var space catalogSpaceError
		if errors.As(err, &space) {
			issues = append(issues, space.Error())
		} else {
			issues = append(issues, mirror.name+" 规则索引构建失败")
		}
		break
	}
	result.Error = strings.Join(issues, "；")
	return result
}

func (p paths) syncSubscriptions(ctx context.Context, client *http.Client, now time.Time) error {
	cfg, err := p.subscriptionSettings()
	if err != nil || !cfg.enabled() {
		return err
	}
	var status catalogSync
	if err := readJSON(p.catalogStatusPath(), &status); err != nil {
		status = catalogSync{}
	}
	interval := 24 * time.Hour
	if status.Error != "" {
		interval = 10 * time.Minute
	}
	manual := os.Remove(p.syncRequestPath(catalogID)) == nil
	if !manual && !status.Checked.After(now) && now.Sub(status.Checked) < interval {
		return nil
	}
	old, _ := p.currentCatalog()
	next := p.refreshCatalog(ctx, client, now, old)
	if ctx.Err() != nil {
		return nil
	}
	return writeJSON(p.catalogStatusPath(), next, true)
}

func (p paths) runSubscriptions(ctx context.Context) {
	client := catalogClient()
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	var previousError string
	for ctx.Err() == nil {
		err := p.syncSubscriptions(ctx, client, time.Now().UTC())
		if err == nil {
			previousError = ""
		} else if message := err.Error(); message != previousError {
			fmt.Fprintln(os.Stderr, "应用规则订阅:", message)
			previousError = message
		}
		select {
		case <-ticker.C:
		case <-ctx.Done():
		}
	}
}
