// Package app wires Hearthport together: config, logging, keys, database,
// startup tasks and the HTTP server.
package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/kahooli/hearthport/internal/auth"
	"github.com/kahooli/hearthport/internal/config"
	"github.com/kahooli/hearthport/internal/crypto"
	"github.com/kahooli/hearthport/internal/httpx"
	"github.com/kahooli/hearthport/internal/store"
	"github.com/kahooli/hearthport/internal/store/postgres"
	"github.com/kahooli/hearthport/internal/store/sqlite"
	"github.com/kahooli/hearthport/internal/web"
)

// NewLogger builds the process logger from the config.
func NewLogger(cfg *config.Config, w io.Writer) *slog.Logger {
	var level slog.Level
	_ = level.UnmarshalText([]byte(cfg.LogLevel))
	opts := &slog.HandlerOptions{Level: level}
	if cfg.LogFormat == "json" {
		return slog.New(slog.NewJSONHandler(w, opts))
	}
	return slog.New(slog.NewTextHandler(w, opts))
}

// Deps are the long-lived objects every command needs.
type Deps struct {
	Config *config.Config
	Log    *slog.Logger
	Keys   *crypto.Keys
	Store  store.Store
}

// Open loads the key, connects to the database, migrates it and checks the
// key matches, all under the startup lock so replicas don't race (§6).
func Open(ctx context.Context, cfg *config.Config, log *slog.Logger) (*Deps, error) {
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, fmt.Errorf("creating data directory %s: %w", cfg.DataDir, err)
	}
	keys, src, err := crypto.LoadKeys(cfg.SecretKey, cfg.DataDir)
	if err != nil {
		return nil, err
	}
	log.Info("secret key loaded", "source", string(src))
	if src == crypto.KeyFileGenerated {
		log.Warn("generated a new secret key in the data directory; back it up, or set HEARTHPORT_SECRET_KEY",
			"path", filepath.Join(cfg.DataDir, "secret.key"))
	}

	var st store.Store
	if cfg.UsesPostgres() {
		st, err = postgres.Open(ctx, cfg.DatabaseURL, postgres.Options{
			MaxConns: cfg.DBMaxConns, StartupTimeout: cfg.DBStartupTimeout, CAFile: cfg.CAFile, Logger: log,
		})
	} else {
		path := filepath.Join(cfg.DataDir, "hearthport.db")
		st, err = sqlite.Open(path)
		if err == nil {
			log.Info("using SQLite", "path", path)
		}
	}
	if err != nil {
		return nil, err
	}

	err = st.WithStartupLock(ctx, func(ctx context.Context) error {
		if err := st.Migrate(ctx); err != nil {
			return fmt.Errorf("migrating database: %w", err)
		}
		return auth.CheckKey(ctx, st, keys)
	})
	if err != nil {
		st.Close()
		return nil, err
	}
	return &Deps{Config: cfg, Log: log, Keys: keys, Store: st}, nil
}

// Bootstrap runs EnsureBootstrapAdmin under the startup lock.
func (d *Deps) Bootstrap(ctx context.Context, reset bool, out io.Writer) error {
	return d.Store.WithStartupLock(ctx, func(ctx context.Context) error {
		_, err := d.Store.GetOIDCConfig(ctx, store.OIDCConfirmed)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		confirmed := err == nil
		_, err = auth.EnsureBootstrapAdmin(ctx, d.Store, auth.BootstrapOptions{
			Reset:               reset,
			LocalLoginAvailable: auth.Methods(confirmed, d.Config.EnableLocalLogin).Local,
			Out:                 out,
			Log:                 d.Log,
		})
		return err
	})
}

// Serve runs the HTTP server until ctx is cancelled, then shuts down
// gracefully.
func (d *Deps) Serve(ctx context.Context, version string) error {
	cfg := d.Config
	if cfg.BaseURL == nil {
		d.Log.Warn("HEARTHPORT_BASE_URL is not set; cookies are not marked Secure and Origin checks are relaxed. Set it before exposing Hearthport.")
	}
	outbound, err := httpx.New(cfg.CAFile, 15*time.Second)
	if err != nil {
		return err
	}
	oidc := &auth.OIDC{Store: d.Store, Keys: d.Keys, HTTP: outbound, BaseURL: cfg.BaseURL, Secure: cfg.SecureCookies(), Log: d.Log}
	if cfg.EnableLocalLogin {
		d.Log.Warn("HEARTHPORT_ENABLE_LOCAL_LOGIN is on: local admin sign-in stays available once Authentik is confirmed")
	}
	sessions := &auth.Sessions{
		Store: d.Store, Keys: d.Keys, TTL: cfg.SessionTTL, Idle: cfg.SessionIdle, Secure: cfg.SecureCookies(), Log: d.Log,
	}
	srv, err := web.New(web.Server{
		Config:   cfg,
		Store:    d.Store,
		Sessions: sessions,
		CSRF:     &auth.CSRF{Keys: d.Keys, Secure: cfg.SecureCookies()},
		Limiter:  auth.NewLimiter(),
		OIDC:     oidc,
		Log:      d.Log,
		Version:  version,
	})
	if err != nil {
		return err
	}
	hs := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          slog.NewLogLogger(d.Log.Handler(), slog.LevelWarn),
	}

	go func() {
		t := time.NewTicker(10 * time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if n, err := sessions.Sweep(ctx); err != nil {
					d.Log.Warn("sweeping expired sessions", "err", err)
				} else if n > 0 {
					d.Log.Debug("swept expired sessions", "count", n)
				}
			}
		}
	}()

	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", cfg.ListenAddr)
	if err != nil {
		return listenError(cfg.ListenAddr, err)
	}
	errc := make(chan error, 1)
	go func() {
		d.Log.Info("listening", "addr", cfg.ListenAddr, "version", version, "database", d.Store.Kind())
		errc <- hs.Serve(ln)
	}()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	d.Log.Info("shutting down")
	sctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := hs.Shutdown(sctx); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// listenError explains the usual cause when a non-root process can't bind a
// port below 1024 (the default is :80): outside a container, or in one that
// doesn't allow unprivileged low ports.
func listenError(addr string, err error) error {
	if errors.Is(err, os.ErrPermission) {
		return fmt.Errorf("listening on %s: %w (ports below 1024 need root or CAP_NET_BIND_SERVICE; "+
			"set HEARTHPORT_LISTEN_ADDR=:8080 or another port above 1023)", addr, err)
	}
	return fmt.Errorf("listening on %s: %w", addr, err)
}
