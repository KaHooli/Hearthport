//go:build authentik_e2e

// End-to-end test against a real Authentik (CI job "authentik"):
//
//	docker compose -f deploy/dev/compose.spike.yml up -d postgres authentik authentik-worker
//	HP_E2E_AUTHENTIK_URL=http://127.0.0.1:9000 HP_E2E_AUTHENTIK_TOKEN=dev-bootstrap-token-0123456789abcdef \
//	  go test -tags authentik_e2e -run TestAuthentikE2E -v ./internal/web/
package web

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/kahooli/hearthport/internal/authentik"
	"github.com/kahooli/hearthport/internal/store"
)

const e2ePassword = "E2e-Password-Lantern-42"

// akAdmin calls the Authentik API with the bootstrap (superuser) token.
type akAdmin struct {
	t     *testing.T
	base  string
	token string
	hc    *http.Client
}

func (a *akAdmin) call(method, path string, body any) (int, map[string]any) {
	a.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, a.base+"/api/v3"+path, rd)
	req.Header.Set("Authorization", "Bearer "+a.token)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := a.hc.Do(req)
	if err != nil {
		return 0, nil
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	out := map[string]any{}
	_ = json.Unmarshal(raw, &out)
	if resp.StatusCode >= 300 {
		out["_raw"] = string(raw)
	}
	return resp.StatusCode, out
}

func (a *akAdmin) must(method, path string, body any) map[string]any {
	a.t.Helper()
	st, out := a.call(method, path, body)
	if st < 200 || st >= 300 {
		a.t.Fatalf("%s %s: HTTP %d %v", method, path, st, out["_raw"])
	}
	return out
}

func (a *akAdmin) results(path string) []any {
	r, _ := a.must("GET", path, nil)["results"].([]any)
	return r
}

// waitReady waits until the bootstrap token works and the worker has applied
// the default flows and scope mappings that setup relies on.
func (a *akAdmin) waitReady() {
	deadline := time.Now().Add(5 * time.Minute)
	for time.Now().Before(deadline) {
		st, _ := a.call("GET", "/core/users/me/", nil)
		if st == 200 {
			_, flows := a.call("GET", "/flows/instances/?slug=default-provider-invalidation-flow", nil)
			_, auth := a.call("GET", "/flows/instances/?slug=default-authentication-flow", nil)
			_, maps := a.call("GET", "/propertymappings/provider/scope/?managed__startswith=goauthentik.io/providers/oauth2/scope-", nil)
			_, keys := a.call("GET", "/crypto/certificatekeypairs/?name="+url.QueryEscape(authentik.SelfSignedKey), nil)
			if n(flows) > 0 && n(auth) > 0 && n(maps) >= 3 && n(keys) > 0 {
				return
			}
		}
		time.Sleep(3 * time.Second)
	}
	a.t.Fatal("Authentik didn't become ready (token, default flows, scope mappings, self-signed key)")
}

func n(m map[string]any) int {
	r, _ := m["results"].([]any)
	return len(r)
}

// user creates (or finds) a user with the e2e password.
func (a *akAdmin) user(username string) float64 {
	a.t.Helper()
	var pk float64
	if r := a.results("/core/users/?username=" + username); len(r) > 0 {
		pk = r[0].(map[string]any)["pk"].(float64)
	} else {
		pk = a.must("POST", "/core/users/", map[string]any{"username": username, "name": username,
			"email": username + "@example.test", "is_active": true})["pk"].(float64)
	}
	a.must("POST", fmt.Sprintf("/core/users/%d/set_password/", int(pk)), map[string]any{"password": e2ePassword})
	return pk
}

func (a *akAdmin) addToGroup(group string, userPK float64) {
	a.t.Helper()
	r := a.results("/core/groups/?name=" + group)
	if len(r) == 0 {
		a.t.Fatalf("no group %s", group)
	}
	a.must("POST", "/core/groups/"+r[0].(map[string]any)["pk"].(string)+"/add_user/", map[string]any{"pk": userPK})
}

// group returns a group's pk, creating the group if needed.
func (a *akAdmin) group(name string) string {
	a.t.Helper()
	if r := a.results("/core/groups/?name=" + name); len(r) > 0 {
		return r[0].(map[string]any)["pk"].(string)
	}
	return a.must("POST", "/core/groups/", map[string]any{"name": name})["pk"].(string)
}

func (a *akAdmin) removeFromGroup(group string, userPK float64) {
	a.t.Helper()
	a.must("POST", "/core/groups/"+a.group(group)+"/remove_user/", map[string]any{"pk": userPK})
}

// appForGroup creates an application with a launch URL that only members
// of group may access.
func (a *akAdmin) appForGroup(slug, group string) {
	a.t.Helper()
	var pk string
	if r := a.results("/core/applications/?slug=" + slug); len(r) > 0 {
		pk = r[0].(map[string]any)["pk"].(string)
	} else {
		pk = a.must("POST", "/core/applications/", map[string]any{"name": "E2E " + slug, "slug": slug,
			"meta_launch_url": "https://" + slug + ".example.test/"})["pk"].(string)
	}
	if len(a.results("/policies/bindings/?target="+pk)) == 0 {
		a.must("POST", "/policies/bindings/", map[string]any{"target": pk, "group": a.group(group), "order": 0, "enabled": true})
	}
}

// akBrowser plays a browser through Authentik's flows using the flow
// executor API, the way Authentik's own web interface does.
type akBrowser struct {
	h      *harness
	ak     string
	c      *http.Client // shares its cookie jar with follow
	follow *http.Client
	user   string
	trace  []string
}

func newBrowser(h *harness, ak, user string) *akBrowser {
	c := h.newClient()
	return &akBrowser{h: h, ak: ak, c: c, follow: &http.Client{Jar: c.Jar}, user: user}
}

type outcome struct {
	resp   resp   // Hearthport's answer when the browser got back to it
	denied bool   // Authentik showed "access denied"
	final  string // the URL the browser ended on
}

func resolve(base, ref string) string {
	b, _ := url.Parse(base)
	r, err := url.Parse(ref)
	if err != nil {
		return ref
	}
	return b.ResolveReference(r).String()
}

// run follows u until it reaches Hearthport (stopping at Hearthport's own
// answer) or Authentik denies access. stopAt, if set, ends the run at the
// first URL with that prefix without fetching it.
func (b *akBrowser) run(u, stopAt string) outcome {
	t := b.h.t
	t.Helper()
	for i := 0; i < 25; i++ {
		b.trace = append(b.trace, u)
		if stopAt != "" && strings.HasPrefix(u, stopAt) {
			return outcome{final: u}
		}
		if strings.HasPrefix(u, b.h.srv.URL) {
			return outcome{resp: b.h.get(b.c, u), final: u}
		}
		r := b.h.get(b.c, u)
		switch r.status {
		case http.StatusFound, http.StatusSeeOther, http.StatusMovedPermanently, http.StatusTemporaryRedirect:
			loc := resolve(u, r.location)
			pu, _ := url.Parse(loc)
			if strings.HasPrefix(pu.Path, "/if/flow/") {
				slug := strings.Trim(strings.TrimPrefix(pu.Path, "/if/flow/"), "/")
				next, denied := b.flow(slug, pu.RawQuery)
				if denied {
					return outcome{denied: true, final: loc}
				}
				u = resolve(b.ak, next)
				continue
			}
			u = loc
		case http.StatusOK:
			// An application policy that fails after sign-in renders
			// Authentik's "Permission denied" page at the authorize URL
			// rather than an access-denied flow stage.
			pu, _ := url.Parse(u)
			if strings.HasPrefix(pu.Path, "/application/o/authorize/") && strings.Contains(r.body, "Permission denied - authentik") {
				return outcome{denied: true, final: u}
			}
			t.Fatalf("unexpected HTTP %d at %s\ntrace: %v\n%s", r.status, u, b.trace, truncate(r.body, 2000))
		default:
			t.Fatalf("unexpected HTTP %d at %s\ntrace: %v\n%s", r.status, u, b.trace, truncate(r.body, 2000))
		}
	}
	t.Fatalf("too many redirects: %v", b.trace)
	return outcome{}
}

// flow runs one flow through the executor and returns where it redirects.
func (b *akBrowser) flow(slug, query string) (string, bool) {
	t := b.h.t
	t.Helper()
	exec := b.ak + "/api/v3/flows/executor/" + slug + "/?query=" + url.QueryEscape(query)
	ch := b.exec("GET", exec, nil)
	for i := 0; i < 10; i++ {
		comp, _ := ch["component"].(string)
		b.trace = append(b.trace, "flow "+slug+": "+comp)
		switch comp {
		case "ak-stage-identification":
			body := map[string]any{"component": comp, "uid_field": b.user}
			if pf, _ := ch["password_fields"].(bool); pf {
				body["password"] = e2ePassword
			}
			ch = b.exec("POST", exec, body)
		case "ak-stage-password":
			ch = b.exec("POST", exec, map[string]any{"component": comp, "password": e2ePassword})
		case "ak-stage-consent":
			ch = b.exec("POST", exec, map[string]any{"component": comp, "token": ch["token"]})
		case "xak-flow-redirect":
			to, _ := ch["to"].(string)
			return to, false
		case "ak-stage-access-denied":
			return "", true
		default:
			t.Fatalf("flow %s: unhandled challenge %v\ntrace: %v", slug, ch, b.trace)
		}
	}
	t.Fatalf("flow %s didn't finish: %v", slug, b.trace)
	return "", false
}

func (b *akBrowser) exec(method, u string, body any) map[string]any {
	t := b.h.t
	t.Helper()
	var rd io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		rd = bytes.NewReader(raw)
	}
	req, _ := http.NewRequest(method, u, rd)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", b.ak)
	req.Header.Set("Referer", b.ak+"/")
	if pu, err := url.Parse(b.ak); err == nil {
		for _, ck := range b.follow.Jar.Cookies(pu) {
			if ck.Name == "authentik_csrf" || ck.Name == "csrftoken" {
				req.Header.Set("X-authentik-CSRF", ck.Value)
			}
		}
	}
	resp, err := b.follow.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	out := map[string]any{}
	if err := json.Unmarshal(raw, &out); err != nil || resp.StatusCode >= 300 {
		t.Fatalf("%s %s: HTTP %d\n%s\ntrace: %v", method, u, resp.StatusCode, truncate(string(raw), 2000), b.trace)
	}
	return out
}

// signIn starts at Hearthport URL start (which redirects to Authentik) and
// plays the browser back to Hearthport.
func (b *akBrowser) signIn(c *http.Client, start resp) outcome {
	b.h.t.Helper()
	if start.status != http.StatusSeeOther {
		b.h.t.Fatalf("start: %d %s\n%s", start.status, start.location, truncate(start.body, 2000))
	}
	return b.run(start.location, "")
}

func TestAuthentikE2E(t *testing.T) {
	akURL, token := os.Getenv("HP_E2E_AUTHENTIK_URL"), os.Getenv("HP_E2E_AUTHENTIK_TOKEN")
	if akURL == "" || token == "" {
		t.Skip("set HP_E2E_AUTHENTIK_URL and HP_E2E_AUTHENTIK_TOKEN")
	}
	ak := &akAdmin{t: t, base: akURL, token: token, hc: &http.Client{Timeout: 30 * time.Second}}
	ak.waitReady()

	ak.user("e2e-admin")
	userPK := ak.user("e2e-user")
	ak.user("e2e-outsider")

	// Re-check access on every page, so revocation shows at once.
	h := newHarness(t, map[string]string{"HEARTHPORT_APP_CACHE_TTL": "1ms"})
	h.withBaseURL()
	*h.outbound = http.Client{Timeout: 30 * time.Second}
	admin := h.adminClient()
	tok := h.csrf(admin, "/admin/auth")

	// Set up with Authentik, twice: the second run must change nothing.
	setup := func() *store.OIDCConfig {
		r := h.do(admin, "POST", "/admin/auth/setup", url.Values{"csrf": {tok}, "ak_url": {akURL},
			"setup_token": {token}, "admin_username": {"e2e-admin"}})
		if r.status != http.StatusOK || !strings.Contains(r.body, "discovery works") {
			t.Fatalf("setup: %d\n%s", r.status, truncate(r.body, 6000))
		}
		if strings.Contains(r.body, token) {
			t.Fatal("setup page shows the one-time token")
		}
		d, err := h.st.GetOIDCConfig(context.Background(), store.OIDCDraft)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	d1 := setup()
	d2 := setup()
	if d1.ClientID != d2.ClientID {
		t.Errorf("second setup run changed the client ID: %s → %s", d1.ClientID, d2.ClientID)
	}
	t.Logf("setup done: issuer %s", d2.IssuerURL)
	ak.addToGroup(authentik.GroupUsers, userPK)

	// Test & confirm as e2e-admin through a real sign-in.
	ab := newBrowser(h, akURL, "e2e-admin")
	ab.c.Jar = admin.Jar
	ab.follow.Jar = admin.Jar
	out := ab.signIn(admin, h.do(admin, "POST", "/admin/auth/test", url.Values{"csrf": {tok}}))
	if out.resp.status != http.StatusSeeOther || out.resp.location != "/admin/auth#test" {
		t.Fatalf("test callback: %d %s\n%s\ntrace: %v", out.resp.status, out.resp.location, truncate(out.resp.body, 3000), ab.trace)
	}
	page := h.do(admin, "GET", "/admin/auth", nil)
	if !strings.Contains(page.body, "The last test passed") {
		t.Fatalf("test didn't pass:\n%s", truncate(page.body, 8000))
	}
	expect(t, h.do(admin, "POST", "/admin/auth/confirm", url.Values{"csrf": {tok}}), http.StatusSeeOther, "/admin/auth?done=confirmed")

	// A normal user signs in and gets the user role.
	ub := newBrowser(h, akURL, "e2e-user")
	out = ub.signIn(ub.c, h.do(ub.c, "GET", "/auth/oidc/start", nil))
	expect(t, out.resp, http.StatusSeeOther, "/")
	expect(t, h.do(ub.c, "GET", "/", nil), http.StatusOK, "")
	expect(t, h.do(ub.c, "GET", "/admin", nil), http.StatusForbidden, "")

	// Someone outside the bound groups never reaches the callback.
	ob := newBrowser(h, akURL, "e2e-outsider")
	out = ob.signIn(ob.c, h.do(ob.c, "GET", "/auth/oidc/start", nil))
	if !out.denied {
		t.Fatalf("outsider wasn't denied by Authentik: %+v\ntrace: %v", out, ob.trace)
	}
	for _, step := range ob.trace {
		if strings.Contains(step, "/auth/oidc/callback") {
			t.Fatal("outsider reached Hearthport's callback")
		}
	}

	// RP-initiated logout: Authentik sends the user back to the registered
	// post_logout_redirect_uri.
	lr := h.do(ub.c, "POST", "/logout", url.Values{"csrf": {h.csrf(ub.c, "/")}})
	if lr.status != http.StatusSeeOther || !strings.Contains(lr.location, "end-session") {
		t.Fatalf("logout: %d %s", lr.status, lr.location)
	}
	out = ub.run(lr.location, h.srv.URL+"/login")
	if !strings.HasPrefix(out.final, h.srv.URL+"/login") {
		t.Fatalf("Authentik didn't send the user back to Hearthport after logout: ended at %s\ntrace: %v", out.final, ub.trace)
	}
	expect(t, h.do(ub.c, "GET", "/", nil), http.StatusSeeOther, "/login")

	// Blueprint: download it, import it, and the draft it filled in passes the test.
	br := h.do(admin, "POST", "/admin/auth/blueprint", url.Values{"csrf": {tok}, "ak_url": {akURL}})
	if br.status != http.StatusOK {
		t.Fatalf("blueprint download: %d\n%s", br.status, truncate(br.body, 3000))
	}
	var mp bytes.Buffer
	mw := multipart.NewWriter(&mp)
	fw, _ := mw.CreateFormFile("file", "hearthport-authentik.yaml")
	fw.Write([]byte(br.body))
	mw.Close()
	req, _ := http.NewRequest("POST", akURL+"/api/v3/managed/blueprints/import/", &mp)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	resp, err := ak.hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	var imp struct {
		Success bool `json:"success"`
	}
	_ = json.Unmarshal(raw, &imp)
	if resp.StatusCode != 200 || !imp.Success {
		t.Fatalf("blueprint import: %d\n%s", resp.StatusCode, truncate(string(raw), 4000))
	}
	out = ab.signIn(admin, h.do(admin, "POST", "/admin/auth/test", url.Values{"csrf": {tok}}))
	if out.resp.location != "/admin/auth#test" {
		t.Fatalf("blueprint test callback: %d %s\ntrace: %v", out.resp.status, out.resp.location, ab.trace)
	}
	if page := h.do(admin, "GET", "/admin/auth", nil); !strings.Contains(page.body, "The last test passed") {
		t.Fatalf("test with the blueprint's secrets didn't pass:\n%s", truncate(page.body, 8000))
	}
	expect(t, h.do(admin, "POST", "/admin/auth/confirm", url.Values{"csrf": {tok}}), http.StatusSeeOther, "/admin/auth?done=confirmed")
	ub2 := newBrowser(h, akURL, "e2e-user")
	expect(t, ub2.signIn(ub2.c, h.do(ub2.c, "GET", "/auth/oidc/start", nil)).resp, http.StatusSeeOther, "/")

	// Per-user app lists (§5): an app bound to a group shows only for its
	// members. e2e-user isn't in e2e-viewers, e2e-admin is.
	adminPK := ak.user("e2e-admin")
	ak.group("e2e-viewers")
	ak.addToGroup("e2e-viewers", adminPK)
	ak.appForGroup("e2e-viewers-app", "e2e-viewers")
	ub3 := newBrowser(h, akURL, "e2e-user")
	expect(t, ub3.signIn(ub3.c, h.do(ub3.c, "GET", "/auth/oidc/start", nil)).resp, http.StatusSeeOther, "/")
	if p := h.do(admin, "GET", "/admin/catalog/unplaced", nil); strings.Contains(p.body, "e2e-viewers-app") {
		t.Fatalf("an app e2e-user can't access came from their list:\n%s", truncate(p.body, 6000))
	}
	out = ab.signIn(admin, h.do(admin, "GET", "/auth/oidc/start?return_to=%2Fadmin%2Fcatalog%2Funplaced", nil))
	expect(t, out.resp, http.StatusSeeOther, "/admin/catalog/unplaced")
	if p := h.do(admin, "GET", "/admin/catalog/unplaced", nil); !strings.Contains(p.body, "e2e-viewers-app") {
		t.Fatalf("e2e-admin's app list lacks the app bound to their group:\n%s", truncate(p.body, 6000))
	}

	// Revocation (§4.5): removing e2e-user from hearthport-users ends their
	// session on the next page. Authentik may take a moment to drop its
	// policy cache, so allow a few tries.
	ak.removeFromGroup(authentik.GroupUsers, userPK)
	revoked := false
	for i := 0; i < 20 && !revoked; i++ {
		r := h.do(ub3.c, "GET", "/", nil)
		switch {
		case r.status == http.StatusSeeOther && r.location == "/login?revoked=1":
			revoked = true
		case r.status == http.StatusOK:
			time.Sleep(time.Second)
		default:
			t.Fatalf("after removing access: %d %s", r.status, r.location)
		}
	}
	if !revoked {
		t.Fatal("e2e-user kept their session after losing access")
	}
	expect(t, h.do(ub3.c, "GET", "/", nil), http.StatusSeeOther, "/login")
	// The admin, still in hearthport-admins, keeps theirs.
	expect(t, h.do(admin, "GET", "/admin", nil), http.StatusOK, "")
}
