// Package sqlite is the default Store, a single SQLite file in the data
// directory, using the pure-Go modernc.org/sqlite driver (no CGO).
package sqlite

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/pressly/goose/v3"
	_ "modernc.org/sqlite"

	"github.com/kahooli/hearthport/internal/store"
	"github.com/kahooli/hearthport/internal/store/sqlite/db"
)

//go:embed migrations/*.sql
var migrations embed.FS

// Store is the SQLite implementation of store.Store.
type Store struct {
	sql  *sql.DB
	q    *db.Queries
	lock sync.Mutex
}

var _ store.Store = (*Store)(nil)

// Open opens (creating if needed) the database file at path.
func Open(path string) (*Store, error) {
	// WAL lets readers run alongside a writer; busy_timeout makes a second
	// writer (e.g. `hearthport reset-admin-password` while the server runs)
	// wait instead of failing; _txlock=immediate takes the write lock at BEGIN
	// so transactions can't deadlock upgrading from read to write.
	dsn := "file:" + path + "?_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)&_pragma=synchronous(NORMAL)&_txlock=immediate"
	d, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	d.SetMaxOpenConns(4)
	if err := d.PingContext(context.Background()); err != nil {
		d.Close()
		return nil, fmt.Errorf("opening %s: %w", path, err)
	}
	return &Store{sql: d, q: db.New(d)}, nil
}

func (s *Store) Kind() string                   { return "sqlite" }
func (s *Store) Close() error                   { return s.sql.Close() }
func (s *Store) Ping(ctx context.Context) error { return s.sql.PingContext(ctx) }

func (s *Store) Migrate(ctx context.Context) error {
	p, err := goose.NewProvider(goose.DialectSQLite3, s.sql, mustSub(migrations, "migrations"))
	if err != nil {
		return err
	}
	_, err = p.Up(ctx)
	return err
}

// WithStartupLock only needs an in-process lock: a SQLite file is used by one
// Hearthport container at a time.
func (s *Store) WithStartupLock(ctx context.Context, fn func(context.Context) error) error {
	s.lock.Lock()
	defer s.lock.Unlock()
	return fn(ctx)
}

func (s *Store) tx(ctx context.Context, fn func(*db.Queries) error) error {
	t, err := s.sql.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := fn(s.q.WithTx(t)); err != nil {
		t.Rollback()
		return err
	}
	return t.Commit()
}

func ms(t time.Time) int64 { return t.UnixMilli() }

func fromMS(v int64) time.Time { return time.UnixMilli(v).UTC() }

func notFound(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return store.ErrNotFound
	}
	return err
}

func b2i(b bool) int64 {
	if b {
		return 1
	}
	return 0
}

func (s *Store) GetMeta(ctx context.Context, key string) (string, error) {
	v, err := s.q.GetMeta(ctx, key)
	return v, notFound(err)
}

func (s *Store) SetMeta(ctx context.Context, key, value string) error {
	return s.q.SetMeta(ctx, db.SetMetaParams{Key: key, Value: value})
}

func toUser(u db.LocalUser) *store.LocalUser {
	out := &store.LocalUser{
		ID: u.ID, Username: u.Username, PasswordHash: u.PasswordHash, MustChange: u.MustChange != 0,
		CreatedAt: fromMS(u.CreatedAt), UpdatedAt: fromMS(u.UpdatedAt),
	}
	if u.PasswordChangedAt.Valid {
		t := fromMS(u.PasswordChangedAt.Int64)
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
	u, err := s.q.CreateLocalUser(ctx, db.CreateLocalUserParams{Username: username, PasswordHash: hash, MustChange: b2i(mustChange), Now: ms(time.Now())})
	if err != nil {
		return nil, err
	}
	return toUser(u), nil
}

func (s *Store) ResetBootstrapPassword(ctx context.Context, userID int64, username, hash string) error {
	return s.tx(ctx, func(q *db.Queries) error {
		n, err := q.SetLocalPassword(ctx, db.SetLocalPasswordParams{PasswordHash: hash, MustChange: 1, Now: ms(time.Now()), ID: userID})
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
	n, err := s.q.SetMustChange(ctx, db.SetMustChangeParams{MustChange: b2i(mustChange), Now: ms(time.Now()), Username: username})
	if err == nil && n == 0 {
		err = store.ErrNotFound
	}
	return err
}

func (s *Store) ChangeLocalPassword(ctx context.Context, c store.PasswordChange) error {
	return s.tx(ctx, func(q *db.Queries) error {
		n, err := q.SetLocalPassword(ctx, db.SetLocalPasswordParams{
			PasswordHash: c.PasswordHash, MustChange: 0,
			PasswordChangedAt: sql.NullInt64{Int64: ms(c.At), Valid: true}, Now: ms(c.At), ID: c.UserID,
		})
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
	return q.CreateSession(ctx, db.CreateSessionParams{
		ID: s.ID, UserKind: s.Kind, Subject: s.Subject, DataEnc: s.Data,
		CreatedAt: ms(s.CreatedAt), LastSeenAt: ms(s.LastSeenAt), ExpiresAt: ms(s.ExpiresAt),
	})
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
		CreatedAt: fromMS(r.CreatedAt), LastSeenAt: fromMS(r.LastSeenAt), ExpiresAt: fromMS(r.ExpiresAt)}, nil
}

func (s *Store) TouchSession(ctx context.Context, id string, at time.Time) error {
	return s.q.TouchSession(ctx, db.TouchSessionParams{LastSeenAt: ms(at), ID: id})
}

func (s *Store) DeleteSession(ctx context.Context, id string) error {
	return s.q.DeleteSession(ctx, id)
}

func (s *Store) DeleteSessionsFor(ctx context.Context, kind, subject string) (int64, error) {
	return s.q.DeleteSessionsFor(ctx, db.DeleteSessionsForParams{UserKind: kind, Subject: subject})
}

func (s *Store) DeleteExpiredSessions(ctx context.Context, now, idleCutoff time.Time) (int64, error) {
	return s.q.DeleteExpiredSessions(ctx, db.DeleteExpiredSessionsParams{Now: ms(now), IdleCutoff: ms(idleCutoff)})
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
	return q.AddAudit(ctx, db.AddAuditParams{At: ms(e.At), Actor: e.Actor, Action: e.Action, DetailJson: e.Detail})
}

func (s *Store) AddAudit(ctx context.Context, e store.AuditEntry) error { return addAudit(ctx, s.q, e) }

func (s *Store) ListAudit(ctx context.Context, limit int) ([]store.AuditEntry, error) {
	rows, err := s.q.ListAudit(ctx, int64(limit))
	if err != nil {
		return nil, err
	}
	out := make([]store.AuditEntry, len(rows))
	for i, r := range rows {
		out[i] = store.AuditEntry{ID: r.ID, At: fromMS(r.At), Actor: r.Actor, Action: r.Action, Detail: r.DetailJson}
	}
	return out, nil
}
