package web

import (
	"bytes"
	"context"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/kahooli/hearthport/internal/auth"
	"github.com/kahooli/hearthport/internal/config"
	"github.com/kahooli/hearthport/internal/crypto"
	"github.com/kahooli/hearthport/internal/store"
	"github.com/kahooli/hearthport/internal/store/sqlite"
)

type harness struct {
	t      *testing.T
	st     store.Store
	srv    *httptest.Server
	client *http.Client
	cfg    *config.Config
	keys   *crypto.Keys
	oidc   *auth.OIDC
	// outbound is the client the server uses for Authentik; tests point it
	// at a fake provider.
	outbound *http.Client
}

func newHarness(t *testing.T, env map[string]string) *harness {
	t.Helper()
	dir := t.TempDir()
	if env == nil {
		env = map[string]string{}
	}
	env["HEARTHPORT_DATA_DIR"] = dir
	cfg, err := config.Load(func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	st, err := sqlite.Open(filepath.Join(dir, "hp.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	keys, _, err := crypto.LoadKeys("", dir)
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	outbound := &http.Client{}
	oidc := &auth.OIDC{Store: st, Keys: keys, HTTP: outbound, BaseURL: cfg.BaseURL, Secure: cfg.SecureCookies(), Log: log,
		CacheTTL: time.Nanosecond}
	s, err := New(Server{
		Config:   cfg,
		Store:    st,
		Sessions: &auth.Sessions{Store: st, Keys: keys, TTL: cfg.SessionTTL, Idle: cfg.SessionIdle, Log: log},
		CSRF:     &auth.CSRF{Keys: keys},
		Limiter:  auth.NewLimiter(),
		OIDC:     oidc,
		Log:      log,
	})
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{t: t, st: st, cfg: cfg, keys: keys, oidc: oidc, outbound: outbound, srv: httptest.NewServer(s.Handler())}
	t.Cleanup(h.srv.Close)
	h.client = h.newClient()
	return h
}

func (h *harness) newClient() *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func (h *harness) bootstrap(reset bool) string {
	h.t.Helper()
	pw, err := auth.EnsureBootstrapAdmin(context.Background(), h.st, auth.BootstrapOptions{
		Reset: reset, LocalLoginAvailable: true, Out: io.Discard, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		h.t.Fatal(err)
	}
	return pw
}

type resp struct {
	status   int
	location string
	body     string
	header   http.Header
}

func (h *harness) do(c *http.Client, method, path string, form url.Values) resp {
	h.t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, _ := http.NewRequest(method, h.srv.URL+path, body)
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	r, err := c.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(r.Body)
	return resp{status: r.StatusCode, location: r.Header.Get("Location"), body: string(b), header: r.Header}
}

var csrfRE = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

// csrf fetches a page and returns the token in its form.
func (h *harness) csrf(c *http.Client, path string) string {
	h.t.Helper()
	r := h.do(c, "GET", path, nil)
	m := csrfRE.FindStringSubmatch(r.body)
	if m == nil {
		h.t.Fatalf("no CSRF token on %s (status %d)", path, r.status)
	}
	return m[1]
}

func (h *harness) login(c *http.Client, user, pw string) resp {
	h.t.Helper()
	tok := h.csrf(c, "/login")
	return h.do(c, "POST", "/auth/local", url.Values{"csrf": {tok}, "username": {user}, "password": {pw}, "return_to": {"/"}})
}

func expect(t *testing.T, r resp, status int, location string) {
	t.Helper()
	if r.status != status || (location != "" && r.location != location) {
		t.Fatalf("got %d %q, want %d %q\n%s", r.status, r.location, status, location, r.body)
	}
}

// TestBootstrapFlow covers Phase 1 acceptance criteria 1–3: a fresh install
// signs in with the generated password, must change it before anything else,
// and the password stops regenerating once changed.
func TestBootstrapFlow(t *testing.T) {
	h := newHarness(t, nil)
	pw := h.bootstrap(false)
	if pw == "" {
		t.Fatal("no bootstrap password generated")
	}
	c := h.client

	expect(t, h.do(c, "GET", "/", nil), http.StatusSeeOther, "/login")
	expect(t, h.do(c, "GET", "/admin/account", nil), http.StatusSeeOther, "/login?return_to=%2Fadmin%2Faccount")

	expect(t, h.login(c, "admin", "wrong"), http.StatusUnauthorized, "")

	// A second boot before the password is changed invalidates the first one.
	stale := pw
	pw = h.bootstrap(false)
	if pw == stale {
		t.Fatal("password was not regenerated on boot")
	}
	expect(t, h.login(c, "admin", stale), http.StatusUnauthorized, "")

	expect(t, h.login(c, "admin", pw), http.StatusSeeOther, "/admin/account/password")

	// Every other page sends a must-change session back to the form.
	expect(t, h.do(c, "GET", "/", nil), http.StatusSeeOther, "/admin/account/password")
	expect(t, h.do(c, "GET", "/admin/account", nil), http.StatusSeeOther, "/admin/account/password")
	req, _ := http.NewRequest("GET", h.srv.URL+"/", nil)
	req.Header.Set("HX-Request", "true")
	if r, _ := c.Do(req); r.StatusCode != http.StatusForbidden {
		t.Fatalf("htmx request during forced change: got %d, want 403", r.StatusCode)
	}

	tok := h.csrf(c, "/admin/account/password")
	change := func(cur, nw, conf string) resp {
		return h.do(c, "POST", "/admin/account/password", url.Values{"csrf": {tok}, "current": {cur}, "new": {nw}, "confirm": {conf}})
	}
	expect(t, change("nope", "correct horse battery staple", "correct horse battery staple"), http.StatusUnauthorized, "")
	expect(t, change(pw, "password1234", "password1234"), http.StatusUnprocessableEntity, "")
	expect(t, change(pw, "correct horse battery staple", "different"), http.StatusUnprocessableEntity, "")
	expect(t, change(pw, pw, pw), http.StatusUnprocessableEntity, "")

	// Note the session cookie before the change, to check it is rotated.
	u, _ := url.Parse(h.srv.URL)
	before := cookieValue(c.Jar, u, "hearthport_session")
	newPw := "Lantern-Harbour-Tide-42"
	expect(t, change(pw, newPw, newPw), http.StatusSeeOther, "/?password=changed")
	if after := cookieValue(c.Jar, u, "hearthport_session"); after == "" || after == before {
		t.Fatal("session was not rotated on password change")
	}
	if r := h.do(c, "GET", "/?password=changed", nil); r.status != http.StatusOK || !strings.Contains(r.body, "password has been changed") {
		t.Fatalf("home after change: %d\n%s", r.status, r.body)
	}

	// The old session is gone.
	old := h.newClient()
	old.Jar.SetCookies(u, []*http.Cookie{{Name: "hearthport_session", Value: before}})
	expect(t, h.do(old, "GET", "/", nil), http.StatusSeeOther, "/login")

	// Restarting no longer regenerates the password.
	if got := h.bootstrap(false); got != "" {
		t.Fatal("password regenerated after the admin set one")
	}
	c2 := h.newClient()
	expect(t, h.login(c2, "admin", newPw), http.StatusSeeOther, "/")
	expect(t, h.login(h.newClient(), "admin", pw), http.StatusUnauthorized, "")

	// Audit trail.
	entries, err := h.st.ListAudit(context.Background(), 50)
	if err != nil {
		t.Fatal(err)
	}
	var actions []string
	for _, e := range entries {
		actions = append(actions, e.Action)
	}
	all := strings.Join(actions, ",")
	for _, want := range []string{"local.bootstrap_password_generated", "local.login_failed", "local.login", "local.password_changed"} {
		if !strings.Contains(all, want) {
			t.Errorf("audit log lacks %s: %s", want, all)
		}
	}

	// Logout ends the session.
	tok = h.csrf(c2, "/")
	r := h.do(c2, "POST", "/logout", url.Values{"csrf": {tok}})
	expect(t, r, http.StatusSeeOther, "/login?signed_out=1")
	expect(t, h.do(c2, "GET", "/", nil), http.StatusSeeOther, "/login")

	// Reset puts it back into the generated state.
	if got := h.bootstrap(true); got == "" {
		t.Fatal("reset did not generate a password")
	}
	expect(t, h.login(h.newClient(), "admin", newPw), http.StatusUnauthorized, "")
}

func cookieValue(jar http.CookieJar, u *url.URL, name string) string {
	for _, c := range jar.Cookies(u) {
		if c.Name == name {
			return c.Value
		}
	}
	return ""
}

func TestCSRFRequired(t *testing.T) {
	h := newHarness(t, nil)
	pw := h.bootstrap(false)
	c := h.client
	h.csrf(c, "/login")
	r := h.do(c, "POST", "/auth/local", url.Values{"username": {"admin"}, "password": {pw}})
	expect(t, r, http.StatusForbidden, "")
	r = h.do(c, "POST", "/auth/local", url.Values{"csrf": {"forged"}, "username": {"admin"}, "password": {pw}})
	expect(t, r, http.StatusForbidden, "")

	expect(t, h.login(c, "admin", pw), http.StatusSeeOther, "/admin/account/password")
	expect(t, h.do(c, "POST", "/logout", url.Values{}), http.StatusForbidden, "")

	// A login-form token doesn't work once signed in under another binding.
	other := h.newClient()
	foreign := h.csrf(other, "/login")
	expect(t, h.do(c, "POST", "/logout", url.Values{"csrf": {foreign}}), http.StatusForbidden, "")
}

func TestRateLimit(t *testing.T) {
	h := newHarness(t, nil)
	h.bootstrap(false)
	c := h.client
	var last resp
	for i := 0; i < 6; i++ {
		last = h.login(c, "admin", "wrong")
	}
	if last.status != http.StatusTooManyRequests || last.header.Get("Retry-After") == "" {
		t.Fatalf("6th failure: got %d, want 429 with Retry-After", last.status)
	}
}

func TestReturnTo(t *testing.T) {
	h := newHarness(t, nil)
	pw := h.bootstrap(false)
	c := h.client
	expect(t, h.login(c, "admin", pw), http.StatusSeeOther, "")
	tok := h.csrf(c, "/admin/account/password")
	h.do(c, "POST", "/admin/account/password", url.Values{"csrf": {tok}, "current": {pw}, "new": {"Lantern-Harbour-Tide-42"}, "confirm": {"Lantern-Harbour-Tide-42"}})

	c2 := h.newClient()
	tok = h.csrf(c2, "/login")
	r := h.do(c2, "POST", "/auth/local", url.Values{"csrf": {tok}, "username": {"admin"}, "password": {"Lantern-Harbour-Tide-42"}, "return_to": {"/admin/account"}})
	expect(t, r, http.StatusSeeOther, "/admin/account")

	for in, want := range map[string]string{
		"":                  "/",
		"/x?y=1":            "/x?y=1",
		"//evil.example":    "/",
		"/\\evil.example":   "/",
		"https://evil.test": "/",
		"/logout":           "/",
		"/a\r\nSet-Cookie:": "/",
	} {
		if got := safeReturnTo(in); got != want {
			t.Errorf("safeReturnTo(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestLocalLoginOffWhenOIDCConfirmed(t *testing.T) {
	// Phase 1 has no OIDC, so local login is always on; methods() is the
	// single place Phase 2 changes. Check the policy it relies on.
	if m := auth.Methods(true, false); m.Local {
		t.Fatal("local login offered with OIDC confirmed and no override")
	}
	if m := auth.Methods(true, true); !m.Local || !m.OIDC {
		t.Fatal("override should offer both")
	}
}

func TestHealthAndHeaders(t *testing.T) {
	h := newHarness(t, map[string]string{"HEARTHPORT_BASE_URL": "https://home.example"})
	c := h.client
	expect(t, h.do(c, "GET", "/healthz", nil), http.StatusOK, "")
	expect(t, h.do(c, "GET", "/readyz", nil), http.StatusOK, "")

	r := h.do(c, "GET", "/login", nil)
	for k, want := range map[string]string{
		"X-Frame-Options":           "DENY",
		"X-Content-Type-Options":    "nosniff",
		"Cache-Control":             "no-store",
		"Strict-Transport-Security": "max-age=31536000",
	} {
		if got := r.header.Get(k); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
	if csp := r.header.Get("Content-Security-Policy"); !strings.Contains(csp, "frame-ancestors 'none'") || strings.Contains(csp, "unsafe-inline") {
		t.Errorf("CSP = %q", csp)
	}
	expect(t, h.do(c, "GET", "/nope", nil), http.StatusNotFound, "")

	h.st.Close()
	expect(t, h.do(c, "GET", "/readyz", nil), http.StatusServiceUnavailable, "")
}

func TestStaticAssets(t *testing.T) {
	h := newHarness(t, nil)
	a := newAssets()
	u := a.url("css/app.css")
	r := h.do(h.client, "GET", u, nil)
	if r.status != 200 || !strings.Contains(r.header.Get("Cache-Control"), "immutable") {
		t.Fatalf("GET %s: %d %q", u, r.status, r.header.Get("Cache-Control"))
	}
	if r := h.do(h.client, "GET", "/static/css/app.css", nil); strings.Contains(r.header.Get("Cache-Control"), "immutable") {
		t.Fatal("unversioned asset cached as immutable")
	}
	expect(t, h.do(h.client, "GET", "/static/", nil), http.StatusNotFound, "")
	expect(t, h.do(h.client, "GET", "/static/css/", nil), http.StatusNotFound, "")
	expect(t, h.do(h.client, "GET", "/static/../web.go", nil), http.StatusNotFound, "")
}

// TestBrandCopies keeps the embedded brand files identical to assets/, the
// source of truth (the embed can't reach outside the package).
func TestBrandCopies(t *testing.T) {
	entries, err := fs.ReadDir(staticFS, "static/brand")
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) == 0 {
		t.Fatal("no brand files embedded")
	}
	for _, e := range entries {
		embedded, _ := fs.ReadFile(staticFS, "static/brand/"+e.Name())
		src, err := findAsset(e.Name())
		if err != nil {
			t.Errorf("%s: %v", e.Name(), err)
			continue
		}
		if !bytes.Equal(embedded, src) {
			t.Errorf("internal/web/static/brand/%s differs from assets/; copy it again", e.Name())
		}
	}
}

func findAsset(name string) ([]byte, error) {
	var found []byte
	err := filepath.WalkDir("../../assets", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || found != nil {
			return err
		}
		if d.Name() == name {
			found, err = os.ReadFile(p)
		}
		return err
	})
	if err == nil && found == nil {
		err = fs.ErrNotExist
	}
	return found, err
}

func TestClientIP(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	cases := []struct{ remote, xff, want string }{
		{"203.0.113.5:1234", "1.2.3.4", "203.0.113.5"},
		{"10.0.0.2:1234", "1.2.3.4", "1.2.3.4"},
		{"10.0.0.2:1234", "6.6.6.6, 1.2.3.4, 10.0.0.9", "1.2.3.4"},
		{"10.0.0.2:1234", "", "10.0.0.2"},
		{"10.0.0.2:1234", "garbage", "10.0.0.2"},
		{"[::ffff:203.0.113.5]:1", "", "203.0.113.5"},
	}
	for _, c := range cases {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = c.remote
		if c.xff != "" {
			r.Header.Set("X-Forwarded-For", c.xff)
		}
		if got := clientIP(r, trusted).String(); got != c.want {
			t.Errorf("clientIP(%s, %q) = %s, want %s", c.remote, c.xff, got, c.want)
		}
	}
}
