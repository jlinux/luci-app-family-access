package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCatalogMeasureFixture(t *testing.T) {
	fixture := os.Getenv("FAMILY_RULES_FIXTURE")
	var data [2][]byte
	for i, name := range []string{"geosite.dat", "geoip.dat"} {
		body, err := os.ReadFile(filepath.Join(fixture, name))
		if err != nil {
			t.Fatal(err)
		}
		fmt.Printf("%s %d bytes sha256 %x\n", name, len(body), sha256.Sum256(body))
		data[i] = body
	}
	output := filepath.Join(t.TempDir(), "rules.db")
	meta, err := buildGeoCatalog(context.Background(), output, data[0], data[1], geoCatalog{})
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(output)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Printf("groups=%d domains=%d ip_prefixes=%d index_bytes=%d\n", meta.Groups, meta.Domains, meta.IPs, info.Size())
}

func TestCatalogTightSpace(t *testing.T) {
	root := os.Getenv("FAMILY_RULES_TIGHT_DIR")
	if root == "" {
		t.Skip("isolated small tmpfs required")
	}
	output := filepath.Join(root, "rules.db")
	previous := []byte("existing catalog fixture")
	if err := os.WriteFile(output, previous, 0600); err != nil {
		t.Fatal(err)
	}
	_, err := buildGeoCatalog(context.Background(), output, nil, nil, geoCatalog{})
	var space interface{ Error() string }
	if !errors.As(err, &space) || !strings.Contains(space.Error(), "规则索引空间不足") {
		t.Fatalf("expected preflight to fail: %v", err)
	}
	current, err := os.ReadFile(output)
	if err != nil || string(current) != string(previous) {
		t.Fatalf("existing catalog changed: %v", err)
	}
	files, err := os.ReadDir(root)
	if err != nil || len(files) != 1 {
		t.Fatalf("preflight created a staged index: %v", err)
	}
	t.Log(space.Error())
}
