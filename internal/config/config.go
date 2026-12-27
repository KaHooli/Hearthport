// Package config reads Hearthport's deployment settings from environment
// variables (PLAN.md §8). Everything about OIDC and branding lives in the
// database and the web UI instead.
package config

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config holds the parsed environment.
type Config struct {
	BaseURL            *url.URL // nil when HEARTHPORT_BASE_URL is unset
	ListenAddr         string
	DataDir            string
	DatabaseURL        string // empty: use SQLite in DataDir
	DBMaxConns         int
	DBStartupTimeout   time.Duration
	EnableLocalLogin   bool
	ResetAdminPassword bool
	SecretKey          string // raw value from HEARTHPORT_SECRET_KEY(_FILE); empty: use DataDir/secret.key
	TrustedProxies     []netip.Prefix
	SessionTTL         time.Duration
	SessionIdle        time.Duration
	AppCacheTTL        time.Duration
	LogLevel           string
	LogFormat          string
	CAFile             string
}

// Getenv is the lookup function Load uses; tests replace it.
type Getenv func(string) string

// Load parses the environment. It collects every problem so an operator can
// fix them all at once.
func Load(getenv Getenv) (*Config, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	p := parser{getenv: getenv}
	c := &Config{
		ListenAddr:         p.str("HEARTHPORT_LISTEN_ADDR", ":80"),
		DataDir:            p.str("HEARTHPORT_DATA_DIR", "/data"),
		DatabaseURL:        p.secret("HEARTHPORT_DATABASE_URL"),
		DBMaxConns:         p.int("HEARTHPORT_DB_MAX_CONNS", 10),
		DBStartupTimeout:   p.duration("HEARTHPORT_DB_STARTUP_TIMEOUT", 60*time.Second),
		EnableLocalLogin:   p.bool("HEARTHPORT_ENABLE_LOCAL_LOGIN", false),
		ResetAdminPassword: p.bool("HEARTHPORT_RESET_ADMIN_PASSWORD", false),
		SecretKey:          p.secret("HEARTHPORT_SECRET_KEY"),
		SessionTTL:         p.duration("HEARTHPORT_SESSION_TTL", 12*time.Hour),
		SessionIdle:        p.duration("HEARTHPORT_SESSION_IDLE", 2*time.Hour),
		AppCacheTTL:        p.duration("HEARTHPORT_APP_CACHE_TTL", 60*time.Second),
		LogLevel:           strings.ToLower(p.str("HEARTHPORT_LOG_LEVEL", "info")),
		LogFormat:          strings.ToLower(p.str("HEARTHPORT_LOG_FORMAT", "text")),
		CAFile:             p.str("HEARTHPORT_CA_FILE", ""),
	}
	if raw := p.str("HEARTHPORT_BASE_URL", ""); raw != "" {
		u, err := url.Parse(strings.TrimRight(raw, "/"))
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			p.errf("HEARTHPORT_BASE_URL must be an absolute http(s) URL, got %q", raw)
		} else {
			c.BaseURL = u
		}
	}
	for _, s := range strings.Split(p.str("HEARTHPORT_TRUSTED_PROXIES", ""), ",") {
		if s = strings.TrimSpace(s); s == "" {
			continue
		}
		pfx, err := netip.ParsePrefix(s)
		if err != nil {
			addr, err2 := netip.ParseAddr(s)
			if err2 != nil {
				p.errf("HEARTHPORT_TRUSTED_PROXIES: %q is not a CIDR or IP address", s)
				continue
			}
			pfx = netip.PrefixFrom(addr, addr.BitLen())
		}
		c.TrustedProxies = append(c.TrustedProxies, pfx.Masked())
	}
	if _, _, err := net.SplitHostPort(c.ListenAddr); err != nil {
		p.errf("HEARTHPORT_LISTEN_ADDR %q: %v", c.ListenAddr, err)
	}
	if c.DatabaseURL != "" && !strings.HasPrefix(c.DatabaseURL, "postgres://") && !strings.HasPrefix(c.DatabaseURL, "postgresql://") {
		p.errf("HEARTHPORT_DATABASE_URL must start with postgres:// or postgresql://")
	}
	if c.DBMaxConns < 1 {
		p.errf("HEARTHPORT_DB_MAX_CONNS must be at least 1")
	}
	switch c.LogLevel {
	case "debug", "info", "warn", "error":
	default:
		p.errf("HEARTHPORT_LOG_LEVEL must be debug, info, warn or error")
	}
	switch c.LogFormat {
	case "text", "json":
	default:
		p.errf("HEARTHPORT_LOG_FORMAT must be text or json")
	}
	if c.SessionIdle > c.SessionTTL {
		c.SessionIdle = c.SessionTTL
	}
	return c, errors.Join(p.errs...)
}

// SecureCookies reports whether cookies get the Secure flag: whenever the
// public URL is https.
func (c *Config) SecureCookies() bool {
	return c.BaseURL != nil && c.BaseURL.Scheme == "https"
}

// UsesPostgres reports whether an external PostgreSQL database is configured.
func (c *Config) UsesPostgres() bool { return c.DatabaseURL != "" }

type parser struct {
	getenv Getenv
	errs   []error
}

func (p *parser) errf(format string, args ...any) {
	p.errs = append(p.errs, fmt.Errorf(format, args...))
}

func (p *parser) str(key, def string) string {
	if v := strings.TrimSpace(p.getenv(key)); v != "" {
		return v
	}
	return def
}

// secret reads KEY, or the file named by KEY_FILE (Docker secrets). Setting
// both is an error, so an operator can't think one is in use when it isn't.
func (p *parser) secret(key string) string {
	v, file := strings.TrimSpace(p.getenv(key)), strings.TrimSpace(p.getenv(key+"_FILE"))
	switch {
	case v != "" && file != "":
		p.errf("set only one of %s and %s_FILE", key, key)
		return ""
	case file != "":
		b, err := os.ReadFile(file)
		if err != nil {
			p.errf("%s_FILE: %v", key, err)
			return ""
		}
		return strings.TrimSpace(string(b))
	}
	return v
}

func (p *parser) bool(key string, def bool) bool {
	v := p.str(key, "")
	if v == "" {
		return def
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		p.errf("%s must be true or false, got %q", key, v)
		return def
	}
	return b
}

func (p *parser) int(key string, def int) int {
	v := p.str(key, "")
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		p.errf("%s must be a whole number, got %q", key, v)
		return def
	}
	return n
}

func (p *parser) duration(key string, def time.Duration) time.Duration {
	v := p.str(key, "")
	if v == "" {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		p.errf("%s must be a positive duration such as 30s or 12h, got %q", key, v)
		return def
	}
	return d
}
