package authentik

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestErrorsHideTokenAndBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusForbidden)
		w.Write([]byte("<html>secret internal page</html>"))
	}))
	defer srv.Close()
	_, err := New(srv.URL, "tok-123", srv.Client()).AppsForUser(context.Background(), 1)
	if err == nil || StatusOf(err) != http.StatusForbidden {
		t.Fatalf("err = %v", err)
	}
	if msg := err.Error(); strings.Contains(msg, "tok-123") || strings.Contains(msg, "secret internal") || !strings.Contains(msg, "text/html") {
		t.Fatalf("error message = %q", msg)
	}
}

func TestNonJSONAnswer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte("<html>login</html>"))
	}))
	defer srv.Close()
	if _, err := New(srv.URL, "t", srv.Client()).Me(context.Background()); err == nil || !strings.Contains(err.Error(), "not JSON") {
		t.Fatalf("err = %v", err)
	}
}

func TestListStopsOnNonAdvancingNext(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("Content-Type", "application/json")
		// A broken server that always says the next page is 1.
		w.Write([]byte(`{"pagination":{"next":1},"results":[{"slug":"a"}]}`))
	}))
	defer srv.Close()
	apps, err := New(srv.URL, "t", srv.Client()).AppsForUser(context.Background(), 1)
	if err != nil || len(apps) != 1 || calls != 1 {
		t.Fatalf("apps %v err %v calls %d", apps, err, calls)
	}
}

// fakeApps answers like Authentik: legacy (before 2026.11) serves the
// per-user list from the plain list and 404s @accessible; newer versions
// serve it from @accessible and 403 for_user on the plain list.
func fakeApps(t *testing.T, legacy *bool, legacyStatus int, hits map[string]int) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits[r.URL.Path]++
		w.Header().Set("Content-Type", "application/json")
		ok := `{"pagination":{"next":0},"results":[{"slug":"hearthport"}]}`
		switch {
		case r.URL.Path == "/api/v3"+appsAccessiblePath && *legacy:
			w.WriteHeader(legacyStatus)
			w.Write([]byte(`{"detail":"no"}`))
		case r.URL.Path == "/api/v3"+appsAccessiblePath:
			w.Write([]byte(ok))
		case r.URL.Path == "/api/v3"+appsLegacyPath && *legacy && r.URL.Query().Get("for_user") == "7":
			w.Write([]byte(ok))
		default:
			w.WriteHeader(http.StatusForbidden)
			w.Write([]byte(`{"detail":"You do not have permission to perform this action."}`))
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestAppsForUserVersions(t *testing.T) {
	// 2026.8 answers @accessible with 403 for the discovery account and 404
	// for a superuser; both must fall back.
	for _, st := range []int{http.StatusForbidden, http.StatusNotFound} {
		t.Run(http.StatusText(st), func(t *testing.T) { testAppsForUserVersions(t, st) })
	}
}

func testAppsForUserVersions(t *testing.T, legacyStatus int) {
	ctx := context.Background()
	legacy := false
	hits := map[string]int{}
	srv := fakeApps(t, &legacy, legacyStatus, hits)
	c := New(srv.URL, "t", srv.Client())
	acc, old := "/api/v3"+appsAccessiblePath, "/api/v3"+appsLegacyPath

	// 2026.11: @accessible, never the plain list.
	if apps, err := c.AppsForUser(ctx, 7); err != nil || !HasApp(apps, "hearthport") || hits[old] != 0 {
		t.Fatalf("new: apps %v err %v hits %v", apps, err, hits)
	}

	// Before 2026.11: one refusal, then the plain list, remembered.
	legacy = true
	for i := 0; i < 3; i++ {
		if apps, err := c.AppsForUser(ctx, 7); err != nil || !HasApp(apps, "hearthport") {
			t.Fatalf("legacy %d: apps %v err %v", i, apps, err)
		}
	}
	if hits[acc] != 2 || hits[old] != 3 {
		t.Fatalf("legacy should fail once then remember: hits %v", hits)
	}

	// Upgraded while running: the remembered legacy call is refused, so it
	// switches back to @accessible.
	legacy = false
	if apps, err := c.AppsForUser(ctx, 7); err != nil || !HasApp(apps, "hearthport") {
		t.Fatalf("upgraded: apps %v err %v", apps, err)
	}
	if _, ok := legacyApps.Load(c.BaseURL); ok {
		t.Fatal("legacy answer still remembered after upgrade")
	}
}

// On 2026.11 with no role, both lists refuse; the error is a 403, not a
// misleading 404.
func TestAppsForUserBothRefused(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		w.Write([]byte(`{"detail":"no"}`))
	}))
	defer srv.Close()
	c := New(srv.URL, "t", srv.Client())
	if _, err := c.AppsForUser(context.Background(), 7); StatusOf(err) != http.StatusForbidden {
		t.Fatalf("err = %v", err)
	}
	if _, ok := legacyApps.Load(c.BaseURL); ok {
		t.Fatal("a failed fallback must not be remembered")
	}
}
