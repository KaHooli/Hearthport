package web

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/kahooli/hearthport/internal/auth"
	"github.com/kahooli/hearthport/internal/store"
)

// TestSetupWithAuthentik: the one-time-token setup fills in a draft that
// passes the normal Test & confirm (§4.2.1).
func TestSetupWithAuthentik(t *testing.T) {
	h := newHarness(t, nil)
	h.withBaseURL()
	idp := newIdP(t, h)
	admin := h.adminClient()

	page := h.do(admin, "GET", "/admin/auth", nil)
	if !strings.Contains(page.body, `<details class="method" open>`) || strings.Index(page.body, " open>") > strings.Index(page.body, "Set up with Authentik <span") {
		t.Fatal("setup isn't the open method on a fresh install")
	}
	tok := csrfRE.FindStringSubmatch(page.body)[1]

	// A failing step stops the run and shows Authentik's status, not its body.
	idp.SetupState().Fail = "/core/applications/"
	r := h.do(admin, "POST", "/admin/auth/setup", url.Values{"csrf": {tok}, "ak_url": {idp.BaseURL()},
		"setup_token": {idp.SetupToken}, "admin_username": {"alice"}})
	if r.status != http.StatusFailedDependency || !strings.Contains(r.body, "Setup stopped at “Application”") ||
		!strings.Contains(r.body, "HTTP 500") || strings.Contains(r.body, "internal detail") || strings.Contains(r.body, idp.SetupToken) {
		t.Fatalf("failed setup: %d\n%s", r.status, r.body)
	}
	if _, err := h.st.GetOIDCConfig(context.Background(), store.OIDCDraft); err == nil {
		t.Fatal("a failed setup saved a draft")
	}

	idp.SetupState().Fail = ""
	r = h.do(admin, "POST", "/admin/auth/setup", url.Values{"csrf": {tok}, "ak_url": {idp.BaseURL() + "/"},
		"setup_token": {idp.SetupToken}, "admin_username": {"alice"}})
	if r.status != http.StatusOK || !strings.Contains(r.body, "saved as a draft; discovery works") || strings.Contains(r.body, idp.SetupToken) {
		t.Fatalf("setup: %d\n%s", r.status, r.body)
	}
	d, err := h.st.GetOIDCConfig(context.Background(), store.OIDCDraft)
	if err != nil || d.IssuerURL != idp.Issuer || d.ClientID != idp.ClientID || d.AKBaseURL != idp.BaseURL() || d.AKAppSlug != "hearthport" {
		t.Fatalf("draft = %+v, %v", d, err)
	}
	if idp.SetupState().RedirectURI != h.srv.URL+auth.CallbackPath {
		t.Fatalf("provider redirect URI = %s", idp.SetupState().RedirectURI)
	}
	if idp.SetupState().LogoutURI != h.srv.URL+auth.LogoutRedirectPath {
		t.Fatalf("provider logout redirect URI = %s", idp.SetupState().LogoutURI)
	}

	// The draft passes Test & confirm with the credentials setup created.
	idp.SignInAs("alice")
	expect(t, h.follow(admin, h.do(admin, "POST", "/admin/auth/test", url.Values{"csrf": {tok}})), http.StatusSeeOther, "/admin/auth#test")
	expect(t, h.do(admin, "POST", "/admin/auth/confirm", url.Values{"csrf": {tok}}), http.StatusSeeOther, "/admin/auth?done=confirmed")
	alice := h.newClient()
	expect(t, h.follow(alice, h.do(alice, "GET", "/auth/oidc/start", nil)), http.StatusSeeOther, "/")

	entries, _ := h.st.ListAudit(context.Background(), 100)
	var all []string
	for _, e := range entries {
		all = append(all, e.Action+" "+e.Detail)
	}
	joined := strings.Join(all, "\n")
	if !strings.Contains(joined, "oidc.setup_run") || !strings.Contains(joined, "oidc.setup_failed") || strings.Contains(joined, idp.SetupToken) {
		t.Fatalf("audit:\n%s", joined)
	}
}

func TestSetupNeedsBaseURL(t *testing.T) {
	h := newHarness(t, nil)
	admin := h.adminClient()
	tok := h.csrf(admin, "/admin/auth")
	r := h.do(admin, "POST", "/admin/auth/setup", url.Values{"csrf": {tok}, "ak_url": {"https://auth.example"}, "setup_token": {"x"}})
	if r.status != http.StatusConflict || !strings.Contains(r.body, "HEARTHPORT_BASE_URL") {
		t.Fatalf("%d\n%s", r.status, r.body)
	}
}

// TestBlueprintDownload: the file carries the same secrets as the draft (§4.2.2).
func TestBlueprintDownload(t *testing.T) {
	h := newHarness(t, nil)
	h.withBaseURL()
	admin := h.adminClient()
	tok := h.csrf(admin, "/admin/auth")
	r := h.do(admin, "POST", "/admin/auth/blueprint", url.Values{"csrf": {tok}, "ak_url": {"https://auth.example/"}})
	if r.status != http.StatusOK || r.header.Get("Cache-Control") != "no-store" ||
		!strings.Contains(r.header.Get("Content-Disposition"), "hearthport-authentik.yaml") {
		t.Fatalf("download: %d %v", r.status, r.header)
	}
	d, err := h.st.GetOIDCConfig(context.Background(), store.OIDCDraft)
	if err != nil {
		t.Fatal(err)
	}
	set, err := auth.DecryptSettings(h.keys, d)
	if err != nil {
		t.Fatal(err)
	}
	if set.Issuer != "https://auth.example/application/o/hearthport/" || set.AKBaseURL != "https://auth.example" || len(set.ClientSecret) != 96 || len(set.AKToken) != 64 {
		t.Fatalf("settings = %+v", set)
	}
	for _, want := range []string{"client_id: " + set.ClientID, "client_secret: " + set.ClientSecret, "key: " + set.AKToken,
		"url: " + h.srv.URL + "/auth/oidc/callback"} {
		if !strings.Contains(r.body, want) {
			t.Errorf("blueprint lacks %q", want)
		}
	}
	// The auth page never shows the generated secrets.
	if page := h.do(admin, "GET", "/admin/auth", nil); strings.Contains(page.body, set.ClientSecret) || strings.Contains(page.body, set.AKToken) {
		t.Fatal("auth page shows a generated secret")
	}
}

// Existing admin groups from the setup form end up as the draft's admin
// groups, and a warning shows when nobody can pass the test.
func TestSetupWithExistingAdminGroups(t *testing.T) {
	h := newHarness(t, nil)
	h.withBaseURL()
	idp := newIdP(t, h)
	admin := h.adminClient()
	tok := csrfRE.FindStringSubmatch(h.do(admin, "GET", "/admin/auth", nil).body)[1]

	idp.SetupState().AddGroup("family-admins")
	r := h.do(admin, "POST", "/admin/auth/setup", url.Values{"csrf": {tok}, "ak_url": {idp.BaseURL()},
		"setup_token": {idp.SetupToken}, "setup_admin_groups": {"family-admins"}})
	if r.status != http.StatusOK || !strings.Contains(r.body, "Nobody is in family-admins yet") {
		t.Fatalf("setup: %d\n%s", r.status, r.body)
	}
	d, err := h.st.GetOIDCConfig(context.Background(), store.OIDCDraft)
	if err != nil || d.AdminGroupsJSON != `["family-admins"]` {
		t.Fatalf("draft admin groups = %q, %v", d.AdminGroupsJSON, err)
	}
}
