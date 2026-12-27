package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/kahooli/hearthport/internal/testidp"
)

// confirmedIdP sets up a fake Authentik, saves, tests and confirms it as
// the local admin, and returns both.
func confirmedIdP(t *testing.T, h *harness) (*testidp.IdP, *http.Client) {
	t.Helper()
	h.withBaseURL()
	idp := newIdP(t, h)
	admin := h.adminClient()
	tok := h.csrf(admin, "/admin/auth")
	expect(t, h.do(admin, "POST", "/admin/auth", authValues(idp, tok)), http.StatusSeeOther, "/admin/auth?done=saved")
	idp.SignInAs("alice")
	expect(t, h.follow(admin, h.do(admin, "POST", "/admin/auth/test", url.Values{"csrf": {tok}})), http.StatusSeeOther, "/admin/auth#test")
	expect(t, h.do(admin, "POST", "/admin/auth/confirm", url.Values{"csrf": {tok}}), http.StatusSeeOther, "/admin/auth?done=confirmed")
	return idp, admin
}

func (h *harness) oidcSignIn(idp *testidp.IdP, user string) *http.Client {
	h.t.Helper()
	c := h.newClient()
	idp.SignInAs(user)
	expect(h.t, h.follow(c, h.do(c, "GET", "/auth/oidc/start", nil)), http.StatusSeeOther, "/")
	return c
}

// TestAccessRevoked: removing a user's access in Authentik ends their
// session on the next page after the cache TTL (§4.5).
func TestAccessRevoked(t *testing.T) {
	h := newHarness(t, map[string]string{"HEARTHPORT_APP_CACHE_TTL": "1ns"})
	idp, _ := confirmedIdP(t, h)
	bob := h.oidcSignIn(idp, "bob")
	before := idp.HitCount("/api/v3/core/applications/@accessible/")
	expect(t, h.do(bob, "GET", "/", nil), http.StatusOK, "")
	if idp.HitCount("/api/v3/core/applications/@accessible/") == before {
		t.Fatal("the page didn't re-check access")
	}

	idp.SetApps("bob", "jellyfin")
	expect(t, h.do(bob, "GET", "/", nil), http.StatusSeeOther, "/login?revoked=1")
	expect(t, h.do(bob, "GET", "/", nil), http.StatusSeeOther, "/login")
	if p := h.do(bob, "GET", "/login?revoked=1", nil); !strings.Contains(p.body, "access to Hearthport was removed") {
		t.Fatalf("login page:\n%s", p.body)
	}
	if !hasAudit(h, "oidc.access_revoked") {
		t.Fatal("no oidc.access_revoked audit entry")
	}

	// An admin losing access loses the admin area too; htmx gets a 401.
	alice := h.oidcSignIn(idp, "alice")
	idp.SetApps("alice", "jellyfin")
	req, _ := http.NewRequest("GET", h.srv.URL+"/admin", nil)
	req.Header.Set("HX-Request", "true")
	res, err := alice.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("htmx request after revocation: %d", res.StatusCode)
	}
	expect(t, h.do(alice, "GET", "/admin", nil), http.StatusSeeOther, "/login?return_to=%2Fadmin")
}

// TestAccessStale: when Authentik can't be reached the cached list is used
// and nobody is signed out, even after the list changed.
func TestAccessStale(t *testing.T) {
	h := newHarness(t, map[string]string{"HEARTHPORT_APP_CACHE_TTL": "1ns"})
	idp, admin := confirmedIdP(t, h)
	bob := h.oidcSignIn(idp, "bob")
	idp.SetApps("bob", "jellyfin")
	idp.SetAppsDown(true)
	expect(t, h.do(bob, "GET", "/", nil), http.StatusOK, "")
	expect(t, h.do(bob, "GET", "/", nil), http.StatusOK, "")

	// Local admins aren't checked against Authentik at all.
	expect(t, h.do(admin, "GET", "/admin", nil), http.StatusOK, "")
}

func hasAudit(h *harness, action string) bool {
	h.t.Helper()
	entries, err := h.st.ListAudit(context.Background(), 200)
	if err != nil {
		h.t.Fatal(err)
	}
	for _, e := range entries {
		if e.Action == action {
			return true
		}
	}
	return false
}

// TestIconProxy: icons come only from the user's own app list, must be
// images and at most 1 MiB, and are served with a sandbox CSP.
func TestIconProxy(t *testing.T) {
	png := append([]byte("\x89PNG\r\n\x1a\n"), make([]byte, 64)...)
	var hits atomic.Int32
	icons := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch r.URL.Path {
		case "/ok.png":
			w.Header().Set("Content-Type", "image/png")
			w.Write(png)
		case "/big.png":
			w.Header().Set("Content-Type", "image/png")
			w.Write(make([]byte, maxIconBytes+1))
		case "/page.html":
			w.Header().Set("Content-Type", "text/html")
			w.Write([]byte("<script>alert(1)</script>"))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(icons.Close)
	h := newHarness(t, nil)
	idp, _ := confirmedIdP(t, h)
	idp.AddUser(testidp.User{Sub: "uuid-dan", Username: "dan", Groups: []string{"family"}, PK: 10,
		Apps: []string{"hearthport", "ok", "big", "html", "relative"}})
	idp.SetAppFields("ok", map[string]any{"meta_icon": icons.URL + "/ok.png"})
	idp.SetAppFields("big", map[string]any{"meta_icon": icons.URL + "/big.png"})
	idp.SetAppFields("html", map[string]any{"meta_icon": icons.URL + "/page.html"})
	idp.SetAppFields("relative", map[string]any{"meta_icon": "/media/missing.png"})
	idp.SetAppFields("jellyfin", map[string]any{"meta_icon": icons.URL + "/ok.png"})
	dan := h.oidcSignIn(idp, "dan")

	r := h.do(dan, "GET", "/img/app/ok", nil)
	if r.status != http.StatusOK || r.body != string(png) || r.header.Get("Content-Type") != "image/png" ||
		!strings.Contains(r.header.Get("Content-Security-Policy"), "sandbox") {
		t.Fatalf("ok icon: %d %v", r.status, r.header)
	}
	h.do(dan, "GET", "/img/app/ok", nil)
	if hits.Load() != 1 {
		t.Errorf("icon fetched %d times, want 1 (cached)", hits.Load())
	}
	for _, slug := range []string{"big", "html", "relative", "jellyfin", "nope"} {
		if r := h.do(dan, "GET", "/img/app/"+slug, nil); r.status != http.StatusNotFound {
			t.Errorf("%s: %d", slug, r.status)
		}
	}
	// Signed out: no icons.
	expect(t, h.do(h.newClient(), "GET", "/img/app/ok", nil), http.StatusSeeOther, "/login?return_to=%2Fimg%2Fapp%2Fok")
}
