// Package storetest holds the contract tests every store.Store must pass. The
// sqlite and postgres packages run them against their own implementation.
package storetest

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/kahooli/hearthport/internal/store"
)

// Opener returns a fresh, migrated, empty store for one test.
type Opener func(t *testing.T) store.Store

// Run runs every contract test.
func Run(t *testing.T, open Opener) {
	tests := map[string]func(*testing.T, store.Store){
		"Meta":                   testMeta,
		"LocalUser":              testLocalUser,
		"ResetBootstrapPassword": testResetBootstrap,
		"ChangeLocalPassword":    testChangePassword,
		"Sessions":               testSessions,
		"ExpiredSessions":        testExpiredSessions,
		"Audit":                  testAudit,
		"MigrateIsIdempotent":    testMigrateAgain,
		"StartupLockSerialises":  testStartupLock,
		"Settings":               testSettings,
		"OIDCLifecycle":          testOIDCLifecycle,
		"Users":                  testUsers,
		"Uploads":                testUploads,
		"Catalog":                testCatalog,
		"CatalogConflicts":       testCatalogConflicts,
		"StarterTemplate":        testStarterTemplate,
	}
	for name, fn := range tests {
		t.Run(name, func(t *testing.T) { fn(t, open(t)) })
	}
}

var ctx = context.Background()

// ms truncates to milliseconds, the precision both databases keep.
func ms(t time.Time) time.Time { return t.UTC().Truncate(time.Millisecond) }

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func testMeta(t *testing.T, s store.Store) {
	if _, err := s.GetMeta(ctx, "k"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("missing key: %v", err)
	}
	must(t, s.SetMeta(ctx, "k", "1"))
	must(t, s.SetMeta(ctx, "k", "2"))
	if v, err := s.GetMeta(ctx, "k"); err != nil || v != "2" {
		t.Fatalf("got %q %v", v, err)
	}
}

func testLocalUser(t *testing.T, s store.Store) {
	if _, err := s.GetLocalUser(ctx, "admin"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("missing user: %v", err)
	}
	u, err := s.CreateLocalUser(ctx, "admin", "h1", true)
	must(t, err)
	if u.ID == 0 || !u.MustChange || u.PasswordChangedAt != nil || u.CreatedAt.IsZero() {
		t.Fatalf("created: %+v", u)
	}
	if _, err := s.CreateLocalUser(ctx, "admin", "h2", true); err == nil {
		t.Fatal("duplicate username accepted")
	}
	must(t, s.SetMustChange(ctx, "admin", false))
	got, err := s.GetLocalUser(ctx, "admin")
	must(t, err)
	if got.MustChange || got.PasswordHash != "h1" {
		t.Fatalf("after SetMustChange: %+v", got)
	}
	if err := s.SetMustChange(ctx, "nobody", true); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("unknown user: %v", err)
	}
}

func session(id, subject string, now time.Time) store.Session {
	return store.Session{ID: id, Kind: store.SessionLocal, Subject: subject, Data: []byte{1, 2, 3},
		CreatedAt: now, LastSeenAt: now, ExpiresAt: now.Add(time.Hour)}
}

func testResetBootstrap(t *testing.T, s store.Store) {
	u, err := s.CreateLocalUser(ctx, "admin", "old", false)
	must(t, err)
	now := time.Now()
	must(t, s.CreateSession(ctx, session("a", "admin", now)))
	must(t, s.CreateSession(ctx, session("b", "someone-else", now)))
	must(t, s.ResetBootstrapPassword(ctx, u.ID, "admin", "new"))
	got, _ := s.GetLocalUser(ctx, "admin")
	if got.PasswordHash != "new" || !got.MustChange {
		t.Fatalf("after reset: %+v", got)
	}
	if _, err := s.GetSession(ctx, "a"); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("admin session survived the reset")
	}
	if _, err := s.GetSession(ctx, "b"); err != nil {
		t.Fatal("another user's session was deleted")
	}
}

func testChangePassword(t *testing.T, s store.Store) {
	u, err := s.CreateLocalUser(ctx, "admin", "generated", true)
	must(t, err)
	now := ms(time.Now())
	must(t, s.CreateSession(ctx, session("old", "admin", now)))
	must(t, s.ChangeLocalPassword(ctx, store.PasswordChange{
		UserID: u.ID, PasswordHash: "chosen", At: now,
		Audit:        store.AuditEntry{At: now, Actor: "local:admin", Action: "local.password_changed"},
		OldSessionID: "old", NewSession: session("new", "admin", now),
	}))
	got, _ := s.GetLocalUser(ctx, "admin")
	if got.PasswordHash != "chosen" || got.MustChange || got.PasswordChangedAt == nil || !got.PasswordChangedAt.Equal(now) {
		t.Fatalf("after change: %+v", got)
	}
	if _, err := s.GetSession(ctx, "old"); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("old session not rotated away")
	}
	if _, err := s.GetSession(ctx, "new"); err != nil {
		t.Fatal("new session missing")
	}
	if a, _ := s.ListAudit(ctx, 10); len(a) != 1 || a[0].Action != "local.password_changed" {
		t.Fatalf("audit: %+v", a)
	}

	// A failure part-way rolls the whole change back.
	err = s.ChangeLocalPassword(ctx, store.PasswordChange{
		UserID: u.ID, PasswordHash: "second", At: now,
		Audit:        store.AuditEntry{At: now, Actor: "local:admin", Action: "local.password_changed"},
		OldSessionID: "missing", NewSession: session("new", "admin", now), // duplicate ID
	})
	if err == nil {
		t.Fatal("expected the duplicate session to fail the transaction")
	}
	if got, _ := s.GetLocalUser(ctx, "admin"); got.PasswordHash != "chosen" {
		t.Fatal("password changed although the transaction failed")
	}
	if a, _ := s.ListAudit(ctx, 10); len(a) != 1 {
		t.Fatal("audit entry kept although the transaction failed")
	}
}

func testSessions(t *testing.T, s store.Store) {
	now := ms(time.Now())
	sess := session("id1", "admin", now)
	must(t, s.CreateSession(ctx, sess))
	got, err := s.GetSession(ctx, "id1")
	must(t, err)
	if got.Kind != store.SessionLocal || got.Subject != "admin" || string(got.Data) != "\x01\x02\x03" ||
		!got.CreatedAt.Equal(now) || !got.ExpiresAt.Equal(now.Add(time.Hour)) {
		t.Fatalf("round trip: %+v", got)
	}
	later := now.Add(time.Minute)
	must(t, s.TouchSession(ctx, "id1", later))
	got, _ = s.GetSession(ctx, "id1")
	if !got.LastSeenAt.Equal(later) {
		t.Fatalf("touch: %v", got.LastSeenAt)
	}
	must(t, s.ReplaceSession(ctx, "id1", session("id2", "admin", now)))
	if _, err := s.GetSession(ctx, "id1"); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("replaced session still there")
	}
	must(t, s.CreateSession(ctx, session("id3", "admin", now)))
	if n, err := s.DeleteSessionsFor(ctx, store.SessionLocal, "admin"); err != nil || n != 2 {
		t.Fatalf("DeleteSessionsFor: %d %v", n, err)
	}
	must(t, s.DeleteSession(ctx, "does-not-exist"))
}

func testExpiredSessions(t *testing.T, s store.Store) {
	now := ms(time.Now())
	live := session("live", "a", now)
	expired := session("expired", "a", now.Add(-2*time.Hour)) // expires an hour ago
	idle := session("idle", "a", now)
	idle.LastSeenAt = now.Add(-3 * time.Hour)
	idle.ExpiresAt = now.Add(time.Hour)
	for _, x := range []store.Session{live, expired, idle} {
		must(t, s.CreateSession(ctx, x))
	}
	n, err := s.DeleteExpiredSessions(ctx, now, now.Add(-2*time.Hour))
	if err != nil || n != 2 {
		t.Fatalf("deleted %d, %v", n, err)
	}
	if _, err := s.GetSession(ctx, "live"); err != nil {
		t.Fatal("live session deleted")
	}
}

func testAudit(t *testing.T, s store.Store) {
	now := ms(time.Now())
	must(t, s.AddAudit(ctx, store.AuditEntry{At: now, Actor: "a", Action: "first"}))
	must(t, s.AddAudit(ctx, store.AuditEntry{At: now, Actor: "a", Action: "second", Detail: `{"ip":"10.0.0.1"}`}))
	got, err := s.ListAudit(ctx, 10)
	must(t, err)
	if len(got) != 2 || got[0].Action != "second" || got[1].Detail != "{}" || !got[0].At.Equal(now) {
		t.Fatalf("audit: %+v", got)
	}
	if got[0].Detail != `{"ip":"10.0.0.1"}` && got[0].Detail != `{"ip": "10.0.0.1"}` { // JSONB normalises spacing
		t.Fatalf("detail: %q", got[0].Detail)
	}
}

func testMigrateAgain(t *testing.T, s store.Store) {
	must(t, s.Migrate(ctx))
	must(t, s.Ping(ctx))
}

func testStartupLock(t *testing.T, s store.Store) {
	var mu sync.Mutex
	inside, maxInside := 0, 0
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := s.WithStartupLock(ctx, func(context.Context) error {
				mu.Lock()
				inside++
				maxInside = max(maxInside, inside)
				mu.Unlock()
				time.Sleep(20 * time.Millisecond)
				mu.Lock()
				inside--
				mu.Unlock()
				return nil
			})
			if err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if maxInside != 1 {
		t.Fatalf("%d callers held the startup lock at once", maxInside)
	}
}
