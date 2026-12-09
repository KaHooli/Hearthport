package auth

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/kahooli/hearthport/internal/store"
	"github.com/kahooli/hearthport/internal/testidp"
)

type oidcFixture struct {
	t    *testing.T
	idp  *testidp.IdP
	st   store.Store
	o    *OIDC
	conf *store.OIDCConfig
}

func newOIDCFixture(t *testing.T, mutate func(*store.OIDCConfig)) *oidcFixture {
	t.Helper()
	idp := testidp.New(t)
	idp.AddUser(testidp.User{Sub: "uuid-alice", Username: "alice", Name: "Alice", Email: "alice@example.com",
		Groups: []string{"hearthport-admins", "family"}, PK: 7, Apps: []string{"jellyfin", "hearthport", "seerr"}})
	idp.AddUser(testidp.User{Sub: "uuid-bob", Username: "bob", Name: "Bob", Groups: []string{"family"}, PK: 8,
		Apps: []string{"jellyfin"}})
	st := newStore(t)
	keys := newKeys(t)
	base, _ := url.Parse("https://hp.example")
	o := &OIDC{Store: st, Keys: keys, HTTP: idp.Server.Client(), BaseURL: base, Secure: true}
	secret, _ := EncryptSecret(keys, idp.ClientSecret)
	tok, _ := EncryptAKToken(keys, idp.APIToken)
	c := store.OIDCConfig{IssuerURL: idp.Issuer, ClientID: idp.ClientID, ClientSecretEnc: secret,
		Scopes: DefaultScopes, AdminGroupsJSON: `["hearthport-admins"]`, AKBaseURL: idp.BaseURL(), AKTokenEnc: tok,
		AKAppSlug: "hearthport", CreatedBy: "local:admin"}
	if mutate != nil {
		mutate(&c)
	}
	saved, err := st.SaveOIDCDraft(ctx, c, store.AuditEntry{At: time.Now(), Actor: "t", Action: "x", Detail: "{}"})
	if err != nil {
		t.Fatal(err)
	}
	return &oidcFixture{t: t, idp: idp, st: st, o: o, conf: saved}
}

func (f *oidcFixture) confirm() {
	f.t.Helper()
	now := time.Now()
	if err := f.st.RecordOIDCTest(ctx, f.conf.ID, "{}", &now, "t"); err != nil {
		f.t.Fatal(err)
	}
	if err := f.st.ConfirmOIDC(ctx, f.conf.ID, "t", now, store.AuditEntry{At: now, Actor: "t", Action: "x", Detail: "{}"}); err != nil {
		f.t.Fatal(err)
	}
	f.o.Invalidate()
}

// run does a whole sign-in as user and returns Complete's result. tamper
// may change the callback URL.
func (f *oidcFixture) run(mode, user string, tamper func(url.Values)) (*Callback, error) {
	f.t.Helper()
	state := store.OIDCConfirmed
	if mode == ModeTest {
		state = store.OIDCDraft
	}
	s, err := f.o.Settings(ctx, state)
	if err != nil {
		f.t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	authURL, err := f.o.Begin(ctx, rec, s, mode, "/apps", "sid-1")
	if err != nil {
		f.t.Fatal(err)
	}
	au, _ := url.Parse(authURL)
	if au.Query().Get("code_challenge_method") != "S256" || au.Query().Get("nonce") == "" {
		f.t.Fatalf("auth URL lacks PKCE or nonce: %s", authURL)
	}
	if got := au.Query().Get("redirect_uri"); got != "https://hp.example/auth/oidc/callback" {
		f.t.Fatalf("redirect_uri = %q", got)
	}
	f.idp.SignInAs(user)
	c := f.idp.Server.Client()
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := c.Get(authURL)
	if err != nil {
		f.t.Fatal(err)
	}
	resp.Body.Close()
	cb, _ := url.Parse(resp.Header.Get("Location"))
	q := cb.Query()
	if tamper != nil {
		tamper(q)
	}
	req := httptest.NewRequest("GET", CallbackPath+"?"+q.Encode(), nil)
	for _, ck := range rec.Result().Cookies() {
		req.AddCookie(ck)
	}
	out := httptest.NewRecorder()
	res, err := f.o.Complete(ctx, out, req)
	// The pre-auth cookie is always cleared, so it can't be replayed.
	if cleared := out.Result().Cookies(); len(cleared) != 1 || cleared[0].MaxAge >= 0 {
		f.t.Errorf("pre-auth cookie not cleared: %v", cleared)
	}
	return res, err
}

func checkNames(c *Callback) map[string]bool {
	m := map[string]bool{}
	for _, ch := range c.Checks {
		m[ch.Name] = ch.OK
	}
	return m
}

func TestOIDCLoginAdmin(t *testing.T) {
	f := newOIDCFixture(t, nil)
	f.confirm()
	cb, err := f.run(ModeLogin, "alice", nil)
	if err != nil {
		t.Fatal(err)
	}
	if cb.Role != RoleAdmin || !cb.HasAccess || cb.AppCount != 3 || cb.ReturnTo != "/apps" {
		t.Fatalf("callback = %+v", cb)
	}
	id := cb.Identity
	if id.Sub != "uuid-alice" || id.Username != "alice" || id.DisplayName != "Alice" || id.Email != "alice@example.com" ||
		id.AKPK == nil || *id.AKPK != 7 || len(id.Groups) != 2 {
		t.Fatalf("identity = %+v", id)
	}
	if cb.IDToken == "" || !cb.Passed() {
		t.Fatalf("checks = %+v", cb.Checks)
	}
	if f.idp.HitCount("/api/v3/core/users/") != 0 {
		t.Error("looked the user up although the ak_pk claim was present")
	}
}

func TestOIDCLoginUserWithoutAccess(t *testing.T) {
	f := newOIDCFixture(t, nil)
	f.confirm()
	cb, err := f.run(ModeLogin, "bob", nil)
	if err != nil {
		t.Fatal(err)
	}
	if cb.Role != RoleUser || cb.HasAccess || cb.Passed() {
		t.Fatalf("bob: role %s access %v checks %+v", cb.Role, cb.HasAccess, cb.Checks)
	}
}

func TestOIDCLooksUpPKWithoutClaim(t *testing.T) {
	f := newOIDCFixture(t, nil)
	f.idp.AddUser(testidp.User{Sub: "uuid-carol", Username: "carol", Groups: []string{"hearthport-admins"}, PK: 9,
		Apps: []string{"hearthport"}, OmitPK: true})
	f.confirm()
	cb, err := f.run(ModeLogin, "carol", nil)
	if err != nil {
		t.Fatal(err)
	}
	if cb.Identity.AKPK == nil || *cb.Identity.AKPK != 9 || !cb.HasAccess {
		t.Fatalf("carol: %+v %+v", cb.Identity, cb.Checks)
	}
}

func TestOIDCFollowsPaginationPastEmptyPages(t *testing.T) {
	f := newOIDCFixture(t, nil)
	f.idp.PageSize = 1
	f.idp.EmptyFirstPage = true
	f.confirm()
	cb, err := f.run(ModeLogin, "alice", nil)
	if err != nil {
		t.Fatal(err)
	}
	if cb.AppCount != 3 || !cb.HasAccess {
		t.Fatalf("app count %d, access %v", cb.AppCount, cb.HasAccess)
	}
}

// Authentik before 2026.11 has no @accessible list; login still works.
func TestOIDCLegacyAuthentikAppList(t *testing.T) {
	f := newOIDCFixture(t, nil)
	f.idp.LegacyApps = true
	f.idp.EmptyFirstPage = true
	f.confirm()
	cb, err := f.run(ModeLogin, "alice", nil)
	if err != nil {
		t.Fatal(err)
	}
	if cb.AppCount != 3 || !cb.HasAccess {
		t.Fatalf("app count %d, access %v", cb.AppCount, cb.HasAccess)
	}
}

func TestOIDCRejectsBadState(t *testing.T) {
	f := newOIDCFixture(t, nil)
	f.confirm()
	_, err := f.run(ModeLogin, "alice", func(q url.Values) { q.Set("state", "forged") })
	var ce *CallbackError
	if !errors.As(err, &ce) || !strings.Contains(ce.Err.Error(), "state") {
		t.Fatalf("err = %v", err)
	}
}

func TestOIDCAccessDenied(t *testing.T) {
	f := newOIDCFixture(t, nil)
	f.confirm()
	_, err := f.run(ModeLogin, "nobody", nil)
	var ce *CallbackError
	if !errors.As(err, &ce) || !strings.Contains(ce.Message, "refused") {
		t.Fatalf("err = %v", err)
	}
}

func TestOIDCWrongSecret(t *testing.T) {
	f := newOIDCFixture(t, func(c *store.OIDCConfig) {
		c.ClientSecretEnc, _ = EncryptSecret(newKeys(t), "x")
	})
	// The secret was encrypted with other keys, so decrypting fails.
	if _, err := f.o.Settings(ctx, store.OIDCDraft); err == nil {
		t.Fatal("decrypted a secret encrypted under another key")
	}
	f2 := newOIDCFixture(t, nil)
	enc, _ := EncryptSecret(f2.o.Keys, "wrong")
	f2.conf.ClientSecretEnc = enc
	if _, err := f2.st.SaveOIDCDraft(ctx, *f2.conf, store.AuditEntry{At: time.Now(), Actor: "t", Action: "x", Detail: "{}"}); err != nil {
		t.Fatal(err)
	}
	f2.o.Invalidate()
	_, err := f2.run(ModeTest, "alice", nil)
	var ce *CallbackError
	if !errors.As(err, &ce) || !strings.Contains(ce.Message, "client ID and secret") {
		t.Fatalf("err = %v", err)
	}
}

func TestOIDCTestModeNeedsAdminGroup(t *testing.T) {
	f := newOIDCFixture(t, func(c *store.OIDCConfig) { c.AdminGroupsJSON = `["staff"]` })
	cb, err := f.run(ModeTest, "alice", nil)
	if err != nil {
		t.Fatal(err)
	}
	if cb.Passed() || checkNames(cb)["You are in an admin group"] {
		t.Fatalf("checks = %+v", cb.Checks)
	}
	if cb.Bind != "sid-1" || cb.Mode != ModeTest {
		t.Fatalf("bind %q mode %q", cb.Bind, cb.Mode)
	}
}

func TestOIDCSettingsChangedMidFlight(t *testing.T) {
	f := newOIDCFixture(t, nil)
	s, _ := f.o.Settings(ctx, store.OIDCDraft)
	rec := httptest.NewRecorder()
	authURL, err := f.o.Begin(ctx, rec, s, ModeTest, "", "sid")
	if err != nil {
		t.Fatal(err)
	}
	// The draft is discarded and a new one saved before the callback.
	if err := f.st.DeleteOIDCDraft(ctx, store.AuditEntry{At: time.Now(), Actor: "t", Action: "x", Detail: "{}"}); err != nil {
		t.Fatal(err)
	}
	c := *f.conf
	c.ID = 0
	if _, err := f.st.SaveOIDCDraft(ctx, c, store.AuditEntry{At: time.Now(), Actor: "t", Action: "x", Detail: "{}"}); err != nil {
		t.Fatal(err)
	}
	au, _ := url.Parse(authURL)
	req := httptest.NewRequest("GET", CallbackPath+"?code=x&state="+au.Query().Get("state"), nil)
	for _, ck := range rec.Result().Cookies() {
		req.AddCookie(ck)
	}
	_, err = f.o.Complete(ctx, httptest.NewRecorder(), req)
	var ce *CallbackError
	if !errors.As(err, &ce) || !strings.Contains(ce.Message, "changed") {
		t.Fatalf("err = %v", err)
	}
}

func TestEndSessionURL(t *testing.T) {
	f := newOIDCFixture(t, nil)
	if u := f.o.EndSessionURL(ctx, "tok"); u != "" {
		t.Fatalf("end-session URL without a confirmed config: %s", u)
	}
	f.confirm()
	u, err := url.Parse(f.o.EndSessionURL(ctx, "tok"))
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if !strings.HasPrefix(u.String(), f.idp.Issuer+"end-session/") || q.Get("id_token_hint") != "tok" ||
		q.Get("post_logout_redirect_uri") != "https://hp.example/login?signed_out=1" || q.Get("client_id") != f.idp.ClientID {
		t.Fatalf("end-session URL = %s", u)
	}
	if got := f.o.FormActionOrigins(ctx); len(got) != 1 || got[0] != f.idp.BaseURL() {
		t.Fatalf("form-action origins = %v", got)
	}
}

func TestDiscoveryIssuerHint(t *testing.T) {
	f := newOIDCFixture(t, nil)
	_, err := f.o.Provider(ctx, strings.TrimSuffix(f.idp.Issuer, "/"))
	if err == nil || !strings.Contains(err.Error(), "end with a slash") {
		t.Fatalf("err = %v", err)
	}
}

func TestClaimHelpers(t *testing.T) {
	var c map[string]any
	_ = json.Unmarshal([]byte(`{"g":["a","b",3],"s":"x, y","pk":12,"spk":"13","f":1.5}`), &c)
	if got := claimStrings(c, "g"); len(got) != 2 {
		t.Errorf("groups = %v", got)
	}
	if got := claimStrings(c, "s"); len(got) != 2 || got[1] != "y" {
		t.Errorf("comma groups = %v", got)
	}
	if n, ok := claimInt(c, "pk"); !ok || n != 12 {
		t.Errorf("pk = %d %v", n, ok)
	}
	if n, ok := claimInt(c, "spk"); !ok || n != 13 {
		t.Errorf("string pk = %d %v", n, ok)
	}
	if _, ok := claimInt(c, "f"); ok {
		t.Error("fractional pk accepted")
	}
	if got := truncateASCII("a\x00b\nc", 10); got != "abc" {
		t.Errorf("truncateASCII = %q", got)
	}
}
