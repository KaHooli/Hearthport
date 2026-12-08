package auth

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kahooli/hearthport/internal/crypto"
	"github.com/kahooli/hearthport/internal/store"
	"github.com/kahooli/hearthport/internal/store/sqlite"
)

var ctx = context.Background()

func newStore(t *testing.T) store.Store {
	t.Helper()
	s, err := sqlite.Open(filepath.Join(t.TempDir(), "hp.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	if err := s.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	return s
}

func newKeys(t *testing.T) *crypto.Keys {
	k, _, err := crypto.LoadKeys("", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestMethods(t *testing.T) {
	for _, c := range []struct {
		confirmed, override bool
		want                LoginMethods
	}{
		{false, false, LoginMethods{Local: true}},
		{false, true, LoginMethods{Local: true}},
		{true, false, LoginMethods{OIDC: true}},
		{true, true, LoginMethods{Local: true, OIDC: true}},
	} {
		if got := Methods(c.confirmed, c.override); got != c.want {
			t.Errorf("Methods(%v,%v) = %+v, want %+v", c.confirmed, c.override, got, c.want)
		}
	}
}

// Acceptance criteria 1 and 3 (§13): a new password on every boot until a
// person changes it, then none.
func TestBootstrapLifecycle(t *testing.T) {
	st := newStore(t)
	var out bytes.Buffer
	opts := BootstrapOptions{Out: &out, LocalLoginAvailable: true}

	p1, err := EnsureBootstrapAdmin(ctx, st, opts)
	if err != nil || len(p1) != BootstrapPasswordLength {
		t.Fatalf("first boot: %q %v", p1, err)
	}
	if !strings.Contains(out.String(), "password: "+p1) || !strings.Contains(out.String(), "username: admin") {
		t.Fatalf("banner:\n%s", out.String())
	}
	if _, err := VerifyLocal(ctx, st, "admin", p1); err != nil {
		t.Fatal("first password doesn't work")
	}
	// A session opened with the first password must not survive a restart.
	if err := st.CreateSession(ctx, store.Session{ID: "s1", Kind: store.SessionLocal, Subject: "admin", Data: []byte{0},
		CreatedAt: time.Now(), LastSeenAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}

	p2, err := EnsureBootstrapAdmin(ctx, st, opts)
	if err != nil || p2 == "" || p2 == p1 {
		t.Fatalf("second boot must generate a different password: %q %v", p2, err)
	}
	if _, err := VerifyLocal(ctx, st, "admin", p1); !errors.Is(err, ErrBadCredentials) {
		t.Fatal("old password still works after restart")
	}
	if _, err := st.GetSession(ctx, "s1"); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("session from the old password survived")
	}

	// A person changes the password: no more generated passwords.
	u, _ := st.GetLocalUser(ctx, "admin")
	hash, _ := crypto.HashPassword("my chosen pass phrase")
	if err := st.ChangeLocalPassword(ctx, store.PasswordChange{UserID: u.ID, PasswordHash: hash, At: time.Now(),
		Audit: store.AuditEntry{At: time.Now(), Actor: "local:admin", Action: "x"}, OldSessionID: "none",
		NewSession: store.Session{ID: "s2", Kind: store.SessionLocal, Subject: "admin", Data: []byte{0},
			CreatedAt: time.Now(), LastSeenAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour)}}); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if p, err := EnsureBootstrapAdmin(ctx, st, opts); err != nil || p != "" || out.Len() != 0 {
		t.Fatalf("user-managed password must not be replaced: %q %v %q", p, err, out.String())
	}
	if _, err := VerifyLocal(ctx, st, "admin", "my chosen pass phrase"); err != nil {
		t.Fatal("chosen password stopped working")
	}

	// Reset puts it back into the cycle.
	p3, err := EnsureBootstrapAdmin(ctx, st, BootstrapOptions{Reset: true, Out: &out})
	if err != nil || p3 == "" {
		t.Fatalf("reset: %v", err)
	}
	if !strings.Contains(out.String(), "local login is disabled") {
		t.Fatalf("banner should say local login is off:\n%s", out.String())
	}
	if u, _ := st.GetLocalUser(ctx, "admin"); !u.MustChange {
		t.Fatal("reset didn't set must_change")
	}
	entries, _ := st.ListAudit(ctx, 20)
	for _, e := range entries {
		for _, p := range []string{p1, p2, p3} {
			if strings.Contains(e.Detail, p) {
				t.Fatal("plaintext password in the audit log")
			}
		}
	}
}

func TestCheckKey(t *testing.T) {
	st := newStore(t)
	k := newKeys(t)
	if err := CheckKey(ctx, st, k); err != nil {
		t.Fatal(err)
	}
	if err := CheckKey(ctx, st, k); err != nil {
		t.Fatal("same key rejected on second start")
	}
	if err := CheckKey(ctx, st, newKeys(t)); !errors.Is(err, ErrWrongKey) {
		t.Fatalf("different key accepted: %v", err)
	}
}

func TestCheckNewPassword(t *testing.T) {
	cases := map[string]struct{ newPw, confirm, current string }{
		"mismatch": {"orbit lantern pickle", "orbit lantern pickles", "x"},
		"short":    {"Ab1!xyz", "Ab1!xyz", "x"},
		"same":     {"orbit lantern pickle vase", "orbit lantern pickle vase", "orbit lantern pickle vase"},
		"weak":     {"password1234", "password1234", "x"},
		"too long": {strings.Repeat("a", 300), strings.Repeat("a", 300), "x"},
	}
	for name, c := range cases {
		var pe *PasswordError
		if err := CheckNewPassword(c.newPw, c.confirm, c.current); !errors.As(err, &pe) {
			t.Errorf("%s: expected a PasswordError, got %v", name, err)
		}
	}
	if err := CheckNewPassword("orbit lantern pickle vase", "orbit lantern pickle vase", "7fQk2abcdefghijklmnopqrs"); err != nil {
		t.Errorf("good passphrase rejected: %v", err)
	}
}

func TestLimiter(t *testing.T) {
	now := time.Unix(1000, 0)
	l := NewLimiter()
	l.Now = func() time.Time { return now }
	for i := 0; i < 4; i++ {
		l.Fail("ip:1", "user:admin")
	}
	if ok, _ := l.Allow("ip:1"); !ok {
		t.Fatal("locked out before the free attempts were used")
	}
	l.Fail("ip:1", "user:admin")
	ok, wait := l.Allow("ip:2", "user:admin")
	if ok || wait != 30*time.Second {
		t.Fatalf("5th failure should lock the username for 30s: %v %v", ok, wait)
	}
	now = now.Add(31 * time.Second)
	l.Fail("ip:1")
	if _, wait := l.Allow("ip:1"); wait != time.Minute {
		t.Fatalf("lockout should double: %v", wait)
	}
	for i := 0; i < 30; i++ {
		l.Fail("ip:1")
	}
	if _, wait := l.Allow("ip:1"); wait != 15*time.Minute {
		t.Fatalf("lockout should cap at 15m: %v", wait)
	}
	l.Succeed("ip:1")
	if ok, _ := l.Allow("ip:1"); !ok {
		t.Fatal("success should clear the key")
	}
}

func sessions(t *testing.T, st store.Store, now *time.Time) *Sessions {
	return &Sessions{Store: st, Keys: newKeys(t), TTL: 12 * time.Hour, Idle: 2 * time.Hour, Now: func() time.Time { return *now }}
}

func requestWith(cookies []*http.Cookie) *http.Request {
	r := httptest.NewRequest("GET", "/", nil)
	for _, c := range cookies {
		r.AddCookie(c)
	}
	return r
}

func TestSessionLifecycle(t *testing.T) {
	st := newStore(t)
	now := time.Now()
	m := sessions(t, st, &now)
	w := httptest.NewRecorder()
	s, err := m.Start(ctx, w, "", store.SessionLocal, "admin", SessionData{Username: "admin", Role: RoleAdmin, PasswordChangeRequired: true})
	if err != nil {
		t.Fatal(err)
	}
	cookies := w.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteLaxMode {
		t.Fatalf("cookie: %+v", cookies)
	}
	if cookies[0].Value == s.ID || strings.Contains(s.ID, cookies[0].Value) {
		t.Fatal("the stored ID must be a hash, not the cookie value")
	}
	got, err := m.Load(httptest.NewRecorder(), requestWith(cookies))
	if err != nil || got == nil || !got.Data.PasswordChangeRequired || !got.IsAdmin() {
		t.Fatalf("load: %+v %v", got, err)
	}

	// Idle timeout.
	now = now.Add(2*time.Hour + time.Second)
	if got, _ := m.Load(httptest.NewRecorder(), requestWith(cookies)); got != nil {
		t.Fatal("idle session still valid")
	}
	if _, err := st.GetSession(ctx, s.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("idle session not deleted")
	}
}

func TestSessionAbsoluteExpiryAndTouch(t *testing.T) {
	st := newStore(t)
	now := time.Now()
	m := sessions(t, st, &now)
	w := httptest.NewRecorder()
	s, _ := m.Start(ctx, w, "", store.SessionLocal, "admin", SessionData{Username: "admin", Role: RoleAdmin})
	cookies := w.Result().Cookies()
	for i := 0; i < 11; i++ { // activity every hour keeps it alive until the 12h limit
		now = now.Add(time.Hour)
		if got, _ := m.Load(httptest.NewRecorder(), requestWith(cookies)); got == nil {
			t.Fatalf("active session expired after %dh", i+1)
		}
	}
	now = now.Add(time.Hour)
	if got, _ := m.Load(httptest.NewRecorder(), requestWith(cookies)); got != nil {
		t.Fatal("session outlived its absolute lifetime")
	}
	_ = s
}

func TestSessionRotationAndTampering(t *testing.T) {
	st := newStore(t)
	now := time.Now()
	m := sessions(t, st, &now)
	w := httptest.NewRecorder()
	old, _ := m.Start(ctx, w, "", store.SessionLocal, "admin", SessionData{Username: "admin", Role: RoleAdmin})
	oldCookies := w.Result().Cookies()
	w2 := httptest.NewRecorder()
	if _, err := m.Start(ctx, w2, old.ID, store.SessionLocal, "admin", SessionData{Username: "admin", Role: RoleAdmin}); err != nil {
		t.Fatal(err)
	}
	if got, _ := m.Load(httptest.NewRecorder(), requestWith(oldCookies)); got != nil {
		t.Fatal("old session ID still works after rotation")
	}
	if got, _ := m.Load(httptest.NewRecorder(), requestWith(w2.Result().Cookies())); got == nil {
		t.Fatal("rotated session doesn't load")
	}
	// A session row encrypted under another key is discarded, not trusted.
	other := sessions(t, st, &now)
	if got, _ := other.Load(httptest.NewRecorder(), requestWith(w2.Result().Cookies())); got != nil {
		t.Fatal("session readable with a different key")
	}
}

func TestCSRF(t *testing.T) {
	c := &CSRF{Keys: newKeys(t)}
	// Pre-session: the token is bound to a cookie set on the login page.
	w := httptest.NewRecorder()
	page := httptest.NewRequest("GET", "/login", nil)
	tok := c.Token(w, page, nil)
	pre := w.Result().Cookies()

	post := func(token string, cookies []*http.Cookie, s *Session, origin string) bool {
		r := httptest.NewRequest("POST", "http://portal.test/auth/local", strings.NewReader(url.Values{FieldName: {token}}.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		for _, ck := range cookies {
			r.AddCookie(ck)
		}
		return c.Valid(r, s, "")
	}
	if !post(tok, pre, nil, "http://portal.test") {
		t.Fatal("valid login form token rejected")
	}
	if post(tok, nil, nil, "") {
		t.Fatal("token accepted without its cookie")
	}
	if post("", pre, nil, "") {
		t.Fatal("missing token accepted")
	}
	if post(tok, pre, nil, "https://evil.test") {
		t.Fatal("cross-origin request accepted")
	}
	s := &Session{ID: "abc"}
	st := c.Token(httptest.NewRecorder(), page, s)
	if !post(st, nil, s, "") || post(st, nil, &Session{ID: "other"}, "") || post(tok, pre, s, "") {
		t.Fatal("session-bound token checks wrong")
	}
}
