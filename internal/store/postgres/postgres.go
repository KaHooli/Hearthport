// Package postgres is the optional Store for an external PostgreSQL server
// (14 or newer), selected with HEARTHPORT_DATABASE_URL (PLAN.md §7.1).
package postgres

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	"github.com/kahooli/hearthport/internal/store"
	"github.com/kahooli/hearthport/internal/store/postgres/db"
)

//go:embed migrations/*.sql
var migrations embed.FS

// Store is the PostgreSQL implementation of store.Store.
type Store struct {
	pool *pgxpool.Pool
	q    *db.Queries
}

var _ store.Store = (*Store)(nil)

// Options configure Open.
type Options struct {
	MaxConns       int
	StartupTimeout time.Duration // keep retrying an unreachable server this long
	CAFile         string        // extra trusted CA (HEARTHPORT_CA_FILE)
	Logger         *slog.Logger
}

// Open connects to the database, retrying with backoff while the server isn't
// reachable yet (e.g. still starting in the same compose stack).
func Open(ctx context.Context, url string, o Options) (*Store, error) {
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		// pgx errors can echo the URL; never let the password reach a log.
		return nil, errors.New("HEARTHPORT_DATABASE_URL is not a valid PostgreSQL connection URL")
	}
	if o.MaxConns > 0 {
		cfg.MaxConns = int32(min(o.MaxConns, 1000)) // #nosec G115 -- clamped
	}
	if o.CAFile != "" && cfg.ConnConfig.TLSConfig != nil {
		if err := addCA(cfg.ConnConfig.TLSConfig, o.CAFile); err != nil {
			return nil, err
		}
		for _, fb := range cfg.ConnConfig.Fallbacks {
			if fb.TLSConfig != nil {
				if err := addCA(fb.TLSConfig, o.CAFile); err != nil {
					return nil, err
				}
			}
		}
	}
	log := o.Logger
	if log == nil {
		log = slog.Default()
	}
	deadline := time.Now().Add(o.StartupTimeout)
	backoff := 500 * time.Millisecond
	for attempt := 1; ; attempt++ {
		pool, err := pgxpool.NewWithConfig(ctx, cfg)
		if err == nil {
			err = pool.Ping(ctx)
			if err == nil {
				return &Store{pool: pool, q: db.New(pool)}, nil
			}
			pool.Close()
		}
		if time.Now().Add(backoff).After(deadline) {
			return nil, fmt.Errorf("PostgreSQL at %s not reachable after %s: %w", redactHost(cfg), o.StartupTimeout, err)
		}
		log.Warn("waiting for PostgreSQL", "host", redactHost(cfg), "attempt", attempt, "err", err)
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, 5*time.Second)
	}
}

func redactHost(cfg *pgxpool.Config) string {
	return fmt.Sprintf("%s:%d/%s", cfg.ConnConfig.Host, cfg.ConnConfig.Port, cfg.ConnConfig.Database)
}

func addCA(t *tls.Config, file string) error {
	pem, err := os.ReadFile(file)
	if err != nil {
		return fmt.Errorf("HEARTHPORT_CA_FILE: %w", err)
	}
	pool := t.RootCAs
	if pool == nil {
		if pool, err = x509.SystemCertPool(); err != nil {
			pool = x509.NewCertPool()
		}
	}
	if !pool.AppendCertsFromPEM(pem) {
		return fmt.Errorf("HEARTHPORT_CA_FILE %s: no PEM certificates found", file)
	}
	t.RootCAs = pool
	return nil
}

func (s *Store) Kind() string                   { return "postgres" }
func (s *Store) Close() error                   { s.pool.Close(); return nil }
func (s *Store) Ping(ctx context.Context) error { return s.pool.Ping(ctx) }

func (s *Store) Migrate(ctx context.Context) error {
	sub, err := fs.Sub(migrations, "migrations")
	if err != nil {
		return err
	}
	sqlDB := stdlib.OpenDBFromPool(s.pool)
	defer sqlDB.Close()
	p, err := goose.NewProvider(goose.DialectPostgres, sqlDB, sub)
	if err != nil {
		return err
	}
	_, err = p.Up(ctx)
	return err
}

// WithStartupLock holds a session-level advisory lock on one pooled
// connection while fn runs on any connection.
func (s *Store) WithStartupLock(ctx context.Context, fn func(context.Context) error) error {
	conn, err := s.pool.Acquire(ctx)
	if err != nil {
		return err
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, "SELECT pg_advisory_lock($1)", store.StartupLockID); err != nil {
		return fmt.Errorf("taking startup lock: %w", err)
	}
	defer func() {
		// Use a fresh context: ctx may be cancelled, and the lock must go.
		if _, err := conn.Exec(context.Background(), "SELECT pg_advisory_unlock($1)", store.StartupLockID); err != nil {
			conn.Conn().Close(context.Background()) // closing the session drops the lock
		}
	}()
	return fn(ctx)
}

func (s *Store) tx(ctx context.Context, fn func(*db.Queries) error) error {
	return pgx.BeginFunc(ctx, s.pool, func(t pgx.Tx) error { return fn(s.q.WithTx(t)) })
}

func notFound(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return store.ErrNotFound
	}
	return err
}

func utc(t time.Time) time.Time { return t.UTC() }

func (s *Store) GetMeta(ctx context.Context, key string) (string, error) {
	v, err := s.q.GetMeta(ctx, key)
	return v, notFound(err)
}

func (s *Store) SetMeta(ctx context.Context, key, value string) error {
	return s.q.SetMeta(ctx, db.SetMetaParams{Key: key, Value: value})
}

func toUser(u db.LocalUser) *store.LocalUser {
	out := &store.LocalUser{ID: u.ID, Username: u.Username, PasswordHash: u.PasswordHash, MustChange: u.MustChange,
		CreatedAt: utc(u.CreatedAt), UpdatedAt: utc(u.UpdatedAt)}
	if u.PasswordChangedAt != nil {
		t := utc(*u.PasswordChangedAt)
		out.PasswordChangedAt = &t
	}
	return out
}

func (s *Store) GetLocalUser(ctx context.Context, username string) (*store.LocalUser, error) {
	u, err := s.q.GetLocalUser(ctx, username)
	if err != nil {
		return nil, notFound(err)
	}
	return toUser(u), nil
}

func (s *Store) CreateLocalUser(ctx context.Context, username, hash string, mustChange bool) (*store.LocalUser, error) {
	u, err := s.q.CreateLocalUser(ctx, db.CreateLocalUserParams{Username: username, PasswordHash: hash, MustChange: mustChange, Now: time.Now()})
	if err != nil {
		return nil, err
	}
	return toUser(u), nil
}

func (s *Store) ResetBootstrapPassword(ctx context.Context, userID int64, username, hash string) error {
	return s.tx(ctx, func(q *db.Queries) error {
		n, err := q.SetLocalPassword(ctx, db.SetLocalPasswordParams{PasswordHash: hash, MustChange: true, Now: time.Now(), ID: userID})
		if err != nil {
			return err
		}
		if n == 0 {
			return store.ErrNotFound
		}
		_, err = q.DeleteSessionsFor(ctx, db.DeleteSessionsForParams{UserKind: store.SessionLocal, Subject: username})
		return err
	})
}

func (s *Store) SetMustChange(ctx context.Context, username string, mustChange bool) error {
	n, err := s.q.SetMustChange(ctx, db.SetMustChangeParams{MustChange: mustChange, Now: time.Now(), Username: username})
	if err == nil && n == 0 {
		err = store.ErrNotFound
	}
	return err
}

func (s *Store) ChangeLocalPassword(ctx context.Context, c store.PasswordChange) error {
	return s.tx(ctx, func(q *db.Queries) error {
		at := c.At
		n, err := q.SetLocalPassword(ctx, db.SetLocalPasswordParams{PasswordHash: c.PasswordHash, MustChange: false,
			PasswordChangedAt: &at, Now: at, ID: c.UserID})
		if err != nil {
			return err
		}
		if n == 0 {
			return store.ErrNotFound
		}
		if err := addAudit(ctx, q, c.Audit); err != nil {
			return err
		}
		if err := q.DeleteSession(ctx, c.OldSessionID); err != nil {
			return err
		}
		return createSession(ctx, q, c.NewSession)
	})
}

func createSession(ctx context.Context, q *db.Queries, s store.Session) error {
	return q.CreateSession(ctx, db.CreateSessionParams{ID: s.ID, UserKind: s.Kind, Subject: s.Subject, DataEnc: s.Data,
		CreatedAt: s.CreatedAt, LastSeenAt: s.LastSeenAt, ExpiresAt: s.ExpiresAt})
}

func (s *Store) CreateSession(ctx context.Context, sess store.Session) error {
	return createSession(ctx, s.q, sess)
}

func (s *Store) GetSession(ctx context.Context, id string) (*store.Session, error) {
	r, err := s.q.GetSession(ctx, id)
	if err != nil {
		return nil, notFound(err)
	}
	return &store.Session{ID: r.ID, Kind: r.UserKind, Subject: r.Subject, Data: r.DataEnc,
		CreatedAt: utc(r.CreatedAt), LastSeenAt: utc(r.LastSeenAt), ExpiresAt: utc(r.ExpiresAt)}, nil
}

func (s *Store) TouchSession(ctx context.Context, id string, at time.Time) error {
	return s.q.TouchSession(ctx, db.TouchSessionParams{LastSeenAt: at, ID: id})
}

func (s *Store) DeleteSession(ctx context.Context, id string) error {
	return s.q.DeleteSession(ctx, id)
}

func (s *Store) DeleteSessionsFor(ctx context.Context, kind, subject string) (int64, error) {
	return s.q.DeleteSessionsFor(ctx, db.DeleteSessionsForParams{UserKind: kind, Subject: subject})
}

func (s *Store) DeleteExpiredSessions(ctx context.Context, now, idleCutoff time.Time) (int64, error) {
	return s.q.DeleteExpiredSessions(ctx, db.DeleteExpiredSessionsParams{Now: now, IdleCutoff: idleCutoff})
}

func (s *Store) ReplaceSession(ctx context.Context, oldID string, sess store.Session) error {
	return s.tx(ctx, func(q *db.Queries) error {
		if err := q.DeleteSession(ctx, oldID); err != nil {
			return err
		}
		return createSession(ctx, q, sess)
	})
}

func addAudit(ctx context.Context, q *db.Queries, e store.AuditEntry) error {
	if e.Detail == "" {
		e.Detail = "{}"
	}
	return q.AddAudit(ctx, db.AddAuditParams{At: e.At, Actor: e.Actor, Action: e.Action, DetailJson: e.Detail})
}

func (s *Store) AddAudit(ctx context.Context, e store.AuditEntry) error { return addAudit(ctx, s.q, e) }

func (s *Store) ListAudit(ctx context.Context, limit int) ([]store.AuditEntry, error) {
	rows, err := s.q.ListAudit(ctx, int32(min(max(limit, 0), 10000))) // #nosec G115 -- clamped
	if err != nil {
		return nil, err
	}
	out := make([]store.AuditEntry, len(rows))
	for i, r := range rows {
		out[i] = store.AuditEntry{ID: r.ID, At: utc(r.At), Actor: r.Actor, Action: r.Action, Detail: r.DetailJson}
	}
	return out, nil
}
