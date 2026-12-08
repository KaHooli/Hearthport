package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func env(m map[string]string) Getenv { return func(k string) string { return m[k] } }

func TestDefaults(t *testing.T) {
	c, err := Load(env(nil))
	if err != nil {
		t.Fatal(err)
	}
	if c.ListenAddr != ":8080" || c.DataDir != "/data" || c.UsesPostgres() || c.SecureCookies() ||
		c.SessionTTL != 12*time.Hour || c.DBMaxConns != 10 || c.EnableLocalLogin || c.BaseURL != nil {
		t.Fatalf("unexpected defaults: %+v", c)
	}
}

func TestParse(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "db")
	if err := os.WriteFile(f, []byte("postgres://u:p@db/hp\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(env(map[string]string{
		"HEARTHPORT_BASE_URL":           "https://portal.example.com/",
		"HEARTHPORT_DATABASE_URL_FILE":  f,
		"HEARTHPORT_ENABLE_LOCAL_LOGIN": "true",
		"HEARTHPORT_TRUSTED_PROXIES":    "10.0.0.0/8, 192.168.1.7",
		"HEARTHPORT_SESSION_TTL":        "1h",
		"HEARTHPORT_LOG_FORMAT":         "JSON",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if c.BaseURL.String() != "https://portal.example.com" || !c.SecureCookies() {
		t.Errorf("base URL: %v", c.BaseURL)
	}
	if c.DatabaseURL != "postgres://u:p@db/hp" || !c.UsesPostgres() {
		t.Errorf("database URL from file: %q", c.DatabaseURL)
	}
	if len(c.TrustedProxies) != 2 || c.TrustedProxies[1].String() != "192.168.1.7/32" {
		t.Errorf("trusted proxies: %v", c.TrustedProxies)
	}
	if !c.EnableLocalLogin || c.LogFormat != "json" {
		t.Errorf("flags: %+v", c)
	}
	if c.SessionIdle != time.Hour {
		t.Errorf("idle timeout should be capped at the session TTL, got %v", c.SessionIdle)
	}
}

func TestErrorsAreCollected(t *testing.T) {
	_, err := Load(env(map[string]string{
		"HEARTHPORT_BASE_URL":           "portal.example.com",
		"HEARTHPORT_SECRET_KEY":         "x",
		"HEARTHPORT_SECRET_KEY_FILE":    "/nope",
		"HEARTHPORT_DATABASE_URL":       "mysql://x",
		"HEARTHPORT_SESSION_TTL":        "forever",
		"HEARTHPORT_TRUSTED_PROXIES":    "not-an-ip",
		"HEARTHPORT_ENABLE_LOCAL_LOGIN": "yes please",
	}))
	if err == nil {
		t.Fatal("expected errors")
	}
	for _, want := range []string{"HEARTHPORT_BASE_URL", "only one of HEARTHPORT_SECRET_KEY", "postgres://", "HEARTHPORT_SESSION_TTL", "TRUSTED_PROXIES", "ENABLE_LOCAL_LOGIN"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("missing error about %s in:\n%v", want, err)
		}
	}
}
