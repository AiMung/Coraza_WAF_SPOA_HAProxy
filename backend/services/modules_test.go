package services

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"waf-backend/database"
)

func TestModuleRegistrySeedAndAdapterConfig(t *testing.T) {
	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "test_modules.db")

	database.InitDB(dbPath)
	defer func() {
		if database.DB != nil {
			_ = database.DB.Close()
		}
		_ = os.RemoveAll(tmpDir)
	}()

	SeedDefaultModules()

	mod, err := GetActiveModule("waf_engine")
	if err != nil {
		t.Fatalf("Expected active waf_engine module, got err: %v", err)
	}
	if mod.ID != "coraza-spoa" {
		t.Errorf("Expected default waf_engine to be coraza-spoa, got %s", mod.ID)
	}

	if ep := GetActiveSPOAEndpoint(); ep != "coraza-spoa:9000" {
		t.Errorf("Expected default SPOA endpoint coraza-spoa:9000, got %s", ep)
	}

	nginxCfg := GenerateEdgeProxyAdapterConfig("nginx-openresty")
	if !strings.Contains(nginxCfg, "modsecurity") || !strings.Contains(nginxCfg, "192.168.246.100") {
		t.Errorf("Expected generated nginx adapter config to contain modsecurity & seeded site domain, got:\n%s", nginxCfg)
	}

	envoyCfg := GenerateEdgeProxyAdapterConfig("envoy-extauthz")
	if !strings.Contains(envoyCfg, "envoy.filters.http.ext_authz") {
		t.Errorf("Expected generated envoy adapter config to contain ext_authz filter")
	}
}
