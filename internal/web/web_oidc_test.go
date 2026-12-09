package web

import (
	"bytes"
	"context"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/kahooli/hearthport/internal/auth"
	"github.com/kahooli/hearthport/internal/store"
	"github.com/kahooli/hearthport/internal/testidp"
)

const adminPw = "Lantern-Harbour-Tide-42"

// withBaseURL points HEARTHPORT_BASE_URL at the test server, which only
// has an address once it is running.
func (h *harness) withBaseURL() {
	u, _ := url.Parse(h.srv.URL)
	h.cfg.BaseURL = u
	h.oidc.BaseURL = u
}

// adminClient signs in as the local admin with a user-set password.
func (h *harness) adminClient() *http.Client {
	h.t.Helper()
	pw := h.bootstrap(false)
	c := h.newClient()
	expect(h.t, h.login(c, "admin", pw), http.StatusSeeOther, "/admin/account/password")
	tok := h.csrf(c, "/admin/account/password")
	expect(h.t, h.do(c, "POST", "/admin/account/password", url.Values{"csrf": {tok}, "current": {pw}, "new": {adminPw}, "confirm": {adminPw}}),
		http.StatusSeeOther, "/?password=changed")
	return c
}

// get fetches an absolute URL.
func (h *harness) get(c *http.Client, u string) resp {
	h.t.Helper()
	r, err := c.Get(u)
	if err != nil {
		h.t.Fatal(err)
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(r.Body)
	return resp{status: r.StatusCode, location: r.Header.Get("Location"), body: string(b), header: r.Header}
}

// follow plays the browser through the provider and back to the callback,
// stopping at Hearthport's own answer to the callback.
func (h *harness) follow(c *http.Client, r resp) resp {
	h.t.Helper()
	for i := 0; i < 5; i++ {
		if r.status != http.StatusFound && r.status != http.StatusSeeOther {
			return r
		}
		loc := r.location
		if strings.HasPrefix(loc, "/") {
			return r
		}
		r = h.get(c, loc)
		if strings.HasPrefix(loc, h.srv.URL+auth.CallbackPath) {
			return r
		}
	}
	h.t.Fatal("too many redirects")
	return r
}

func newIdP(t *testing.T, h *harness) *testidp.IdP {
	idp := testidp.New(t)
	*h.outbound = *idp.Server.Client()
	idp.AddUser(testidp.User{Sub: "uuid-alice", Username: "alice", Name: "Alice", Email: "alice@example.com",
		Groups: []string{"hearthport-admins"}, PK: 7, Apps: []string{"hearthport", "jellyfin"}})
	idp.AddUser(testidp.User{Sub: "uuid-bob", Username: "bob", Name: "Bob", Groups: []string{"family"}, PK: 8,
		Apps: []string{"jellyfin", "hearthport"}})
	idp.AddUser(testidp.User{Sub: "uuid-eve", Username: "eve", Groups: []string{"family"}, PK: 9, Apps: []string{"jellyfin"}})
	return idp
}

func authValues(idp *testidp.IdP, tok string) url.Values {
	return url.Values{"csrf": {tok}, "issuer": {idp.Issuer}, "client_id": {idp.ClientID}, "client_secret": {idp.ClientSecret},
		"scopes": {"openid profile email hearthport"}, "admin_groups": {"hearthport-admins"},
		"claim_username": {"preferred_username"}, "claim_name": {"name"}, "claim_email": {"email"}, "claim_groups": {"groups"},
		"ak_base_url": {idp.BaseURL()}, "ak_token": {idp.APIToken}, "ak_app_slug": {"hearthport"}}
}

// TestOIDCLifecycle walks §4.2 and §4.3 end to end: save a draft, test it,
// confirm it, then sign in with Authentik while local login is off.
func TestOIDCLifecycle(t *testing.T) {
	h := newHarness(t, nil)
	h.withBaseURL()
	idp := newIdP(t, h)
	admin := h.adminClient()

	tok := h.csrf(admin, "/admin/auth")
	// Validation: no admin groups.
	bad := authValues(idp, tok)
	bad.Set("admin_groups", " , ")
	expect(t, h.do(admin, "POST", "/admin/auth", bad), http.StatusUnprocessableEntity, "")

	expect(t, h.do(admin, "POST", "/admin/auth", authValues(idp, tok)), http.StatusSeeOther, "/admin/auth?done=saved")
	page := h.do(admin, "GET", "/admin/auth", nil)
	if strings.Contains(page.body, idp.ClientSecret) || strings.Contains(page.body, idp.APIToken) {
		t.Fatal("the auth page shows a stored secret")
	}
	if !strings.Contains(page.body, h.srv.URL+"/auth/oidc/callback") {
		t.Fatal("the auth page doesn't show the redirect URI")
	}
	// The page that starts the test allows a form redirect to the provider.
	if csp := page.header.Get("Content-Security-Policy"); !strings.Contains(csp, "form-action 'self' "+idp.BaseURL()) {
		t.Fatalf("CSP = %s", csp)
	}

	// Confirming before a test is refused.
	expect(t, h.do(admin, "POST", "/admin/auth/confirm", url.Values{"csrf": {tok}}), http.StatusConflict, "")

	// A test signed in as someone outside the admin group fails.
	idp.SignInAs("bob")
	r := h.follow(admin, h.do(admin, "POST", "/admin/auth/test", url.Values{"csrf": {tok}}))
	expect(t, r, http.StatusSeeOther, "/admin/auth#test")
	page = h.do(admin, "GET", "/admin/auth", nil)
	if !strings.Contains(page.body, "The last test failed") || strings.Contains(page.body, "Confirm and switch") {
		t.Fatalf("failed test not shown:\n%s", page.body)
	}
	expect(t, h.do(admin, "POST", "/admin/auth/confirm", url.Values{"csrf": {tok}}), http.StatusConflict, "")

	// The test as an admin passes.
	idp.SignInAs("alice")
	r = h.follow(admin, h.do(admin, "POST", "/admin/auth/test", url.Values{"csrf": {tok}}))
	expect(t, r, http.StatusSeeOther, "/admin/auth#test")
	page = h.do(admin, "GET", "/admin/auth", nil)
	if !strings.Contains(page.body, "The last test passed") || !strings.Contains(page.body, "Confirm and switch") {
		t.Fatalf("passed test not shown:\n%s", page.body)
	}
	expect(t, h.do(admin, "POST", "/admin/auth/confirm", url.Values{"csrf": {tok}}), http.StatusSeeOther, "/admin/auth?done=confirmed")

	// Local login is now off, on the page and on the server.
	anon := h.newClient()
	login := h.do(anon, "GET", "/login", nil)
	if !strings.Contains(login.body, "Sign in with Authentik") || strings.Contains(login.body, `name="password"`) {
		t.Fatalf("login page after confirm:\n%s", login.body)
	}
	// No form on the page now, so derive the token from the pre-session cookie.
	su, _ := url.Parse(h.srv.URL)
	ltok := h.keys.Sign("csrf", "p:"+cookieValue(anon.Jar, su, "hearthport_csrf"))
	expect(t, h.do(anon, "POST", "/auth/local", url.Values{"csrf": {ltok}, "username": {"admin"}, "password": {adminPw}}), http.StatusNotFound, "")
	// The admin's existing local session stays valid until it expires.
	expect(t, h.do(admin, "GET", "/admin", nil), http.StatusOK, "")

	// Alice signs in and is an admin; return_to survives the round trip.
	alice := h.newClient()
	idp.SignInAs("alice")
	r = h.follow(alice, h.do(alice, "GET", "/auth/oidc/start?return_to=%2Fadmin", nil))
	expect(t, r, http.StatusSeeOther, "/admin")
	adminPage := h.do(alice, "GET", "/admin", nil)
	if adminPage.status != http.StatusOK || !strings.Contains(adminPage.body, "The Authentik API answers as hearthport-discovery") {
		t.Fatalf("alice's admin page: %d\n%s", adminPage.status, adminPage.body)
	}
	u, err := h.st.GetUser(context.Background(), "uuid-alice")
	if err != nil || u.Username != "alice" || u.AKPK == nil || *u.AKPK != 7 {
		t.Fatalf("user row = %+v, %v", u, err)
	}

	// Bob may use Hearthport but isn't an admin.
	bob := h.newClient()
	idp.SignInAs("bob")
	expect(t, h.follow(bob, h.do(bob, "GET", "/auth/oidc/start", nil)), http.StatusSeeOther, "/")
	expect(t, h.do(bob, "GET", "/admin", nil), http.StatusForbidden, "")
	// OIDC users have no local password page.
	expect(t, h.do(bob, "GET", "/admin/account", nil), http.StatusForbidden, "")

	// Eve passes Authentik but the Hearthport app isn't in her list (§4.5).
	eve := h.newClient()
	idp.SignInAs("eve")
	r = h.follow(eve, h.do(eve, "GET", "/auth/oidc/start", nil))
	if r.status != http.StatusForbidden || !strings.Contains(r.body, "have access") {
		t.Fatalf("eve: %d\n%s", r.status, r.body)
	}
	expect(t, h.do(eve, "GET", "/", nil), http.StatusSeeOther, "/login")

	// Signing out goes to Authentik's end-session endpoint (§4.4).
	atok := h.csrf(alice, "/")
	r = h.do(alice, "POST", "/logout", url.Values{"csrf": {atok}})
	lu, _ := url.Parse(r.location)
	if r.status != http.StatusSeeOther || !strings.HasPrefix(r.location, idp.Issuer+"end-session/") ||
		lu.Query().Get("id_token_hint") == "" || lu.Query().Get("post_logout_redirect_uri") != h.srv.URL+"/login?signed_out=1" {
		t.Fatalf("logout: %d %s", r.status, r.location)
	}
	expect(t, h.do(alice, "GET", "/", nil), http.StatusSeeOther, "/login")

	// Editing the confirmed config makes a draft; the confirmed one stays.
	f := authValues(idp, tok)
	f.Set("client_secret", "")
	f.Set("ak_token", "")
	f.Set("admin_groups", "hearthport-admins, staff")
	expect(t, h.do(admin, "POST", "/admin/auth", f), http.StatusSeeOther, "/admin/auth?done=saved")
	d, err := h.st.GetOIDCConfig(context.Background(), store.OIDCDraft)
	if err != nil || len(d.ClientSecretEnc) == 0 || len(d.AKTokenEnc) == 0 {
		t.Fatalf("draft lost the kept secrets: %+v %v", d, err)
	}
	carol := h.newClient()
	idp.SignInAs("alice")
	expect(t, h.follow(carol, h.do(carol, "GET", "/auth/oidc/start", nil)), http.StatusSeeOther, "/")
	expect(t, h.do(admin, "POST", "/admin/auth/discard", url.Values{"csrf": {tok}}), http.StatusSeeOther, "/admin/auth?done=discarded")

	// The audit log has the lifecycle.
	entries, _ := h.st.ListAudit(context.Background(), 100)
	var actions []string
	for _, e := range entries {
		actions = append(actions, e.Action)
	}
	all := strings.Join(actions, ",")
	for _, want := range []string{"oidc.draft_saved", "oidc.tested", "oidc.confirmed", "oidc.login", "oidc.login_denied", "oidc.draft_discarded", "logout"} {
		if !strings.Contains(all, want) {
			t.Errorf("audit log lacks %s: %s", want, all)
		}
	}
}

// TestOIDCTestBoundToSession: a test callback arriving in another session
// is refused, so a crafted link can't record a test for someone else.
func TestOIDCTestBoundToSession(t *testing.T) {
	h := newHarness(t, nil)
	h.withBaseURL()
	idp := newIdP(t, h)
	admin := h.adminClient()
	tok := h.csrf(admin, "/admin/auth")
	expect(t, h.do(admin, "POST", "/admin/auth", authValues(idp, tok)), http.StatusSeeOther, "/admin/auth?done=saved")

	start := h.do(admin, "POST", "/admin/auth/test", url.Values{"csrf": {tok}})
	idp.SignInAs("alice")
	atIdP := h.get(admin, start.location)
	// The admin signs out and in again (new session ID) before the callback arrives.
	expect(t, h.do(admin, "POST", "/logout", url.Values{"csrf": {h.csrf(admin, "/")}}), http.StatusSeeOther, "/login?signed_out=1")
	expect(t, h.login(admin, "admin", adminPw), http.StatusSeeOther, "/")
	r := h.get(admin, atIdP.location)
	expect(t, r, http.StatusForbidden, "")
	d, _ := h.st.GetOIDCConfig(context.Background(), store.OIDCDraft)
	if d.TestedAt != nil {
		t.Fatal("test recorded from another session")
	}
}

func TestOverrideOffersBoth(t *testing.T) {
	h := newHarness(t, map[string]string{"HEARTHPORT_ENABLE_LOCAL_LOGIN": "true"})
	h.withBaseURL()
	idp := newIdP(t, h)
	admin := h.adminClient()
	tok := h.csrf(admin, "/admin/auth")
	expect(t, h.do(admin, "POST", "/admin/auth", authValues(idp, tok)), http.StatusSeeOther, "/admin/auth?done=saved")
	idp.SignInAs("alice")
	h.follow(admin, h.do(admin, "POST", "/admin/auth/test", url.Values{"csrf": {tok}}))
	expect(t, h.do(admin, "POST", "/admin/auth/confirm", url.Values{"csrf": {tok}}), http.StatusSeeOther, "/admin/auth?done=confirmed")

	login := h.do(h.newClient(), "GET", "/login", nil)
	if !strings.Contains(login.body, "Sign in with Authentik") || !strings.Contains(login.body, `name="password"`) {
		t.Fatal("override should offer both sign-in methods")
	}
	if home := h.do(admin, "GET", "/", nil); !strings.Contains(home.body, "HEARTHPORT_ENABLE_LOCAL_LOGIN") {
		t.Fatal("no override banner for admins")
	}
	expect(t, h.login(h.newClient(), "admin", adminPw), http.StatusSeeOther, "/")
}

// The sign-in button can carry the household's own SSO name and icon.
func TestSSOButtonBranding(t *testing.T) {
	h := newHarness(t, map[string]string{"HEARTHPORT_ENABLE_LOCAL_LOGIN": "true"})
	h.withBaseURL()
	idp := newIdP(t, h)
	admin := h.adminClient()
	tok := h.csrf(admin, "/admin/auth")
	expect(t, h.do(admin, "POST", "/admin/auth", authValues(idp, tok)), http.StatusSeeOther, "/admin/auth?done=saved")
	idp.SignInAs("alice")
	h.follow(admin, h.do(admin, "POST", "/admin/auth/test", url.Values{"csrf": {tok}}))
	expect(t, h.do(admin, "POST", "/admin/auth/confirm", url.Values{"csrf": {tok}}), http.StatusSeeOther, "/admin/auth?done=confirmed")

	post := func(fields map[string]string, files map[string][]byte) resp {
		fields["csrf"] = h.csrf(admin, "/admin/branding")
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		for k, v := range fields {
			_ = mw.WriteField(k, v)
		}
		for field, b := range files {
			fw, _ := mw.CreateFormFile(field, field+".png")
			fw.Write(b)
		}
		mw.Close()
		return h.postMultipart(admin, "/admin/branding", &buf, mw.FormDataContentType())
	}

	expect(t, post(map[string]string{"sso_name": strings.Repeat("x", 41)}, nil), http.StatusUnprocessableEntity, "")
	// A bad icon is refused, and the logo sent with it isn't kept.
	r := post(map[string]string{"sso_name": "Cavanagh Family SSO"}, map[string][]byte{"logo": pngBytes, "sso_icon": []byte("<html>no</html>")})
	expect(t, r, http.StatusUnprocessableEntity, "")
	if !strings.Contains(r.body, "The icon must be") || strings.Contains(r.body, "/branding/logo/") {
		t.Fatalf("bad icon form:\n%s", r.body)
	}
	if b, _ := h.st.GetSetting(context.Background(), settingBranding); strings.Contains(b, "logo_id") {
		t.Fatalf("branding saved despite the error: %s", b)
	}

	expect(t, post(map[string]string{"sso_name": "Cavanagh Family SSO"}, map[string][]byte{"sso_icon": pngBytes}), http.StatusSeeOther, "/admin/branding?saved=1")
	login := h.do(h.newClient(), "GET", "/login", nil)
	if !strings.Contains(login.body, "Sign in with Cavanagh Family SSO") || strings.Contains(login.body, "Sign in with Authentik") {
		t.Fatalf("login page:\n%s", login.body)
	}
	icon := csrfLike(login.body, `<img class="sso-icon" src="(/branding/icon/\d+)" alt="">`)
	if icon == "" {
		t.Fatalf("no icon on the button:\n%s", login.body)
	}
	ir := h.do(h.newClient(), "GET", icon, nil)
	if ir.status != 200 || ir.header.Get("Content-Type") != "image/png" || !strings.Contains(ir.header.Get("Content-Security-Policy"), "sandbox") {
		t.Fatalf("icon: %d %v", ir.status, ir.header)
	}
	// Each route serves only its own kind.
	expect(t, h.do(h.newClient(), "GET", strings.Replace(icon, "/icon/", "/logo/", 1), nil), http.StatusNotFound, "")

	// Removing the icon and clearing the name restores the default button
	// and deletes the upload.
	expect(t, post(map[string]string{"sso_name": "", "remove_sso_icon": "1"}, nil), http.StatusSeeOther, "/admin/branding?saved=1")
	login = h.do(h.newClient(), "GET", "/login", nil)
	if !strings.Contains(login.body, "Sign in with Authentik") || strings.Contains(login.body, "sso-icon") {
		t.Fatalf("login page after reset:\n%s", login.body)
	}
	expect(t, h.do(h.newClient(), "GET", icon, nil), http.StatusNotFound, "")
}

func multipartForm(t *testing.T, fields map[string]string, file string, content []byte) (io.Reader, string) {
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for k, v := range fields {
		_ = mw.WriteField(k, v)
	}
	if file != "" {
		fw, err := mw.CreateFormFile("logo", file)
		if err != nil {
			t.Fatal(err)
		}
		fw.Write(content)
	}
	mw.Close()
	return &buf, mw.FormDataContentType()
}

func (h *harness) postMultipart(c *http.Client, path string, body io.Reader, ct string) resp {
	h.t.Helper()
	req, _ := http.NewRequest("POST", h.srv.URL+path, body)
	req.Header.Set("Content-Type", ct)
	r, err := c.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(r.Body)
	return resp{status: r.StatusCode, location: r.Header.Get("Location"), body: string(b), header: r.Header}
}

var pngBytes = []byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x06\x00\x00\x00\x1f\x15\xc4\x89")

func TestBranding(t *testing.T) {
	h := newHarness(t, nil)
	admin := h.adminClient()
	tok := h.csrf(admin, "/admin/branding")
	fields := map[string]string{"csrf": tok, "title": "Cavanagh Cloud",
		"message":      "Welcome **home**.\n\n<script>alert(1)</script>\n\n[help](javascript:alert(1)) [docs](https://example.com/docs)",
		"footer_links": "Help | https://example.com/help\n", "theme_color": "#336699"}

	bad := map[string]string{}
	for k, v := range fields {
		bad[k] = v
	}
	bad["footer_links"] = "Evil | javascript:alert(1)"
	body, ct := multipartForm(t, bad, "", nil)
	expect(t, h.postMultipart(admin, "/admin/branding", body, ct), http.StatusUnprocessableEntity, "")

	body, ct = multipartForm(t, fields, "evil.html", []byte("<html><script>alert(1)</script></html>"))
	expect(t, h.postMultipart(admin, "/admin/branding", body, ct), http.StatusUnprocessableEntity, "")

	body, ct = multipartForm(t, fields, "logo.png", pngBytes)
	expect(t, h.postMultipart(admin, "/admin/branding", body, ct), http.StatusSeeOther, "/admin/branding?saved=1")

	login := h.do(h.newClient(), "GET", "/login", nil)
	for _, want := range []string{"<title>Sign in · Cavanagh Cloud</title>", "<strong>home</strong>", `href="https://example.com/docs"`,
		`href="https://example.com/help"`, "/branding/logo/", "/branding/theme.css?v="} {
		if !strings.Contains(login.body, want) {
			t.Errorf("login page lacks %q", want)
		}
	}
	for _, bad := range []string{"<script>", "javascript:", "Your apps, all in one place"} {
		if strings.Contains(login.body, bad) {
			t.Errorf("login page contains %q", bad)
		}
	}

	logo := csrfLike(login.body, `src="(/branding/logo/\d+)"`)
	lr := h.do(h.newClient(), "GET", logo, nil)
	if lr.status != 200 || lr.header.Get("Content-Type") != "image/png" || !strings.Contains(lr.header.Get("Content-Security-Policy"), "sandbox") ||
		lr.header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("logo: %d %v", lr.status, lr.header)
	}
	css := h.do(h.newClient(), "GET", "/branding/theme.css", nil)
	if !strings.Contains(css.body, "--accent-fill: #336699") || !strings.Contains(css.body, "--on-accent: #ffffff") {
		t.Fatalf("theme.css = %q", css.body)
	}

	// Replacing the logo deletes the old upload; SVGs are accepted.
	tok = h.csrf(admin, "/admin/branding")
	fields["csrf"] = tok
	body, ct = multipartForm(t, fields, "logo.svg", []byte(`<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg"/>`))
	expect(t, h.postMultipart(admin, "/admin/branding", body, ct), http.StatusSeeOther, "/admin/branding?saved=1")
	h.do(admin, "GET", "/admin/branding", nil)
	expect(t, h.do(h.newClient(), "GET", logo, nil), http.StatusNotFound, "")

	// Non-admins can't reach the editor.
	expect(t, h.do(h.newClient(), "GET", "/admin/branding", nil), http.StatusSeeOther, "/login?return_to=%2Fadmin%2Fbranding")
}

func csrfLike(body, pattern string) string {
	m := regexpMust(pattern).FindStringSubmatch(body)
	if m == nil {
		return ""
	}
	return m[1]
}

func TestRenderMarkdown(t *testing.T) {
	got := string(renderMarkdown("Hi <img src=x onerror=alert(1)> [x](https://e.example) https://auto.example"))
	for _, bad := range []string{"onerror", "<img"} {
		if strings.Contains(got, bad) {
			t.Errorf("markdown kept %q: %s", bad, got)
		}
	}
	if !strings.Contains(got, `rel="nofollow noreferrer noopener"`) && !strings.Contains(got, "noreferrer") {
		t.Errorf("links lack rel: %s", got)
	}
	if renderMarkdown("  ") != "" {
		t.Error("blank message rendered")
	}
}

func TestParseFooterLinks(t *testing.T) {
	if _, err := parseFooterLinks("x | ftp://a"); err == nil {
		t.Error("ftp accepted")
	}
	if _, err := parseFooterLinks("no separator"); err == nil {
		t.Error("line without | accepted")
	}
	got, err := parseFooterLinks("\nA | https://a.example\n\nB|http://b.example\n")
	if err != nil || len(got) != 2 || got[1].Label != "B" {
		t.Fatalf("got %v %v", got, err)
	}
}

func regexpMust(p string) *regexp.Regexp { return regexp.MustCompile(p) }
