package main

import (
	"os"
	"strings"
	"testing"
)

func TestDiagnosticExportVideoDeny(t *testing.T) {
	p := testPaths(t)
	if err := os.WriteFile(p.config, []byte(`{"devices":[{"id":"02:00:00:00:00:15","name":"Fixture phone","mode":"record","categories":{"deny":["video"],"addresses":["127.0.0.2"]}}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	out, err := p.applyCall("category_rules", strings.NewReader(`{"id":"02:00:00:00:00:15"}`))
	if err != nil {
		t.Fatal(err)
	}
	yaml := out.(map[string]any)["yaml"].(string)
	if !strings.Contains(yaml, "GEOSITE,bilibili") || !strings.Contains(yaml, "SRC-IP-CIDR,127.0.0.2/32") || !strings.Contains(yaml, ",REJECT") {
		t.Fatalf("unexpected video export: %s", yaml)
	}
	if err := os.WriteFile(os.Getenv("FAMILY_ACCESS_EXPORTED_RULES"), []byte(yaml), 0600); err != nil {
		t.Fatal(err)
	}
}
