package auth

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/kahooli/hearthport/internal/authentik"
	"github.com/kahooli/hearthport/internal/crypto"
	"github.com/kahooli/hearthport/internal/store"
)

// OIDC modes: a normal sign-in with the confirmed config, or an admin's test
// of the draft (§4.2 Test & confirm).
const (
	ModeLogin = "login"
	ModeTest  = "test"
)

// CallbackPath is where the provider sends the browser back.
const CallbackPath = authentik.CallbackPath

// LogoutRedirectPath is the post_logout_redirect_uri path.
const LogoutRedirectPath = authentik.LogoutPath

// Default settings for a new config (§4.2.3).
const (
	DefaultScopes  = "openid profile email hearthport"
	DefaultAppSlug = "hearthport"
)

// AADs for the encrypted config fields: an encrypted value can't be moved
// to another field.
const (
	aadClientSecret = "oidc:client_secret" // #nosec G101 -- an AAD label, not a secret
	aadAKToken      = "oidc:ak_token"      // #nosec G101 -- an AAD label, not a secret
	aadPreauth      = "oidc:preauth"
)

// ClaimMap names the ID-token claims Hearthport reads.
type ClaimMap struct {
	Username    string `json:"username"`
	DisplayName string `json:"display_name"`
	Email       string `json:"email"`
	Groups      string `json:"groups"`
}

// DefaultClaims are Authentik's claim names.
var DefaultClaims = ClaimMap{Username: "preferred_username", DisplayName: "name", Email: "email", Groups: "groups"}

func (m ClaimMap) withDefaults() ClaimMap {
	if m.Username == "" {
		m.Username = DefaultClaims.Username
	}
	if m.DisplayName == "" {
		m.DisplayName = DefaultClaims.DisplayName
	}
	if m.Email == "" {
		m.Email = DefaultClaims.Email
	}
	if m.Groups == "" {
		m.Groups = DefaultClaims.Groups
	}
	return m
}

// OIDCSettings is a config row with its secrets decrypted.
type OIDCSettings struct {
	ID           int64
	State        string
	Issuer       string
	ClientID     string
	ClientSecret string
	Scopes       []string
	Claims       ClaimMap
	AdminGroups  []string
	AKBaseURL    string
	AKToken      string
	AKAppSlug    string
}

// EncryptSecret encrypts a client secret for storage.
func EncryptSecret(k *crypto.Keys, secret string) ([]byte, error) {
	if secret == "" {
		return nil, nil
	}
	return k.Encrypt([]byte(secret), aadClientSecret)
}

// EncryptAKToken encrypts an Authentik API token for storage.
func EncryptAKToken(k *crypto.Keys, token string) ([]byte, error) {
	if token == "" {
		return nil, nil
	}
	return k.Encrypt([]byte(token), aadAKToken)
}

// DecryptSettings turns a stored row into usable settings.
func DecryptSettings(k *crypto.Keys, c *store.OIDCConfig) (*OIDCSettings, error) {
	s := &OIDCSettings{
		ID: c.ID, State: c.State, Issuer: c.IssuerURL, ClientID: c.ClientID,
		Scopes: strings.Fields(c.Scopes), AKBaseURL: c.AKBaseURL, AKAppSlug: c.AKAppSlug,
	}
	if len(c.ClientSecretEnc) > 0 {
		b, err := k.Decrypt(c.ClientSecretEnc, aadClientSecret)
		if err != nil {
			return nil, fmt.Errorf("decrypting the client secret: %w", err)
		}
		s.ClientSecret = string(b)
	}
	if len(c.AKTokenEnc) > 0 {
		b, err := k.Decrypt(c.AKTokenEnc, aadAKToken)
		if err != nil {
			return nil, fmt.Errorf("decrypting the Authentik API token: %w", err)
		}
		s.AKToken = string(b)
	}
	if c.ClaimMapJSON != "" {
		if err := json.Unmarshal([]byte(c.ClaimMapJSON), &s.Claims); err != nil {
			return nil, fmt.Errorf("reading the claim map: %w", err)
		}
	}
	s.Claims = s.Claims.withDefaults()
	if c.AdminGroupsJSON != "" {
		if err := json.Unmarshal([]byte(c.AdminGroupsJSON), &s.AdminGroups); err != nil {
			return nil, fmt.Errorf("reading the admin groups: %w", err)
		}
	}
	if len(s.Scopes) == 0 {
		s.Scopes = strings.Fields(DefaultScopes)
	}
	if !slices.Contains(s.Scopes, oidc.ScopeOpenID) {
		s.Scopes = append([]string{oidc.ScopeOpenID}, s.Scopes...)
	}
	if s.AKAppSlug == "" {
		s.AKAppSlug = DefaultAppSlug
	}
	if s.AKBaseURL == "" {
		s.AKBaseURL = Origin(s.Issuer)
	}
	return s, nil
}

// Origin returns scheme://host of u, or "" if u isn't an absolute URL.
func Origin(u string) string {
	p, err := url.Parse(u)
	if err != nil || p.Scheme == "" || p.Host == "" {
		return ""
	}
	return p.Scheme + "://" + p.Host
}

// ActiveConfigs are the current draft and confirmed rows (either may be nil).
type ActiveConfigs struct {
	Draft     *store.OIDCConfig
	Confirmed *store.OIDCConfig
}

// OIDC runs sign-in, the admin test and logout against the stored configs.
type OIDC struct {
	Store   store.Store
	Keys    *crypto.Keys
	HTTP    *http.Client
	BaseURL *url.URL // nil: OIDC can't be used (no redirect URI)
	Secure  bool
	Log     *slog.Logger
	Now     func() time.Time

	// CacheTTL is how long the active configs are cached; other instances
	// see a change within this time.
	CacheTTL time.Duration

	mu        sync.Mutex
	active    *ActiveConfigs
	activeAt  time.Time
	providers map[string]providerEntry
}

type providerEntry struct {
	p  *oidc.Provider
	at time.Time
}

const providerTTL = 10 * time.Minute

func (o *OIDC) now() time.Time {
	if o.Now != nil {
		return o.Now()
	}
	return time.Now()
}

func (o *OIDC) log() *slog.Logger {
	if o.Log != nil {
		return o.Log
	}
	return slog.Default()
}

// Active returns the cached draft and confirmed configs.
func (o *OIDC) Active(ctx context.Context) (*ActiveConfigs, error) {
	ttl := o.CacheTTL
	if ttl == 0 {
		ttl = 10 * time.Second
	}
	o.mu.Lock()
	if o.active != nil && o.now().Sub(o.activeAt) < ttl {
		a := o.active
		o.mu.Unlock()
		return a, nil
	}
	o.mu.Unlock()

	a := &ActiveConfigs{}
	var err error
	if a.Draft, err = o.Store.GetOIDCConfig(ctx, store.OIDCDraft); err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	if a.Confirmed, err = o.Store.GetOIDCConfig(ctx, store.OIDCConfirmed); err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	o.mu.Lock()
	o.active, o.activeAt = a, o.now()
	o.mu.Unlock()
	return a, nil
}

// Invalidate drops the cached configs after a change.
func (o *OIDC) Invalidate() {
	o.mu.Lock()
	o.active = nil
	o.mu.Unlock()
}

// Confirmed reports whether a confirmed config exists. Errors count as
// "not confirmed" for display only; callers that enforce use Active.
func (o *OIDC) Confirmed(ctx context.Context) (bool, error) {
	a, err := o.Active(ctx)
	if err != nil {
		return false, err
	}
	return a.Confirmed != nil, nil
}

// FormActionOrigins are the provider origins the CSP form-action directive
// must allow: browsers apply it to redirects after a form POST (sign out,
// start a test), not only to the form's own target.
func (o *OIDC) FormActionOrigins(ctx context.Context) []string {
	a, err := o.Active(ctx)
	if err != nil {
		return nil
	}
	var out []string
	for _, c := range []*store.OIDCConfig{a.Confirmed, a.Draft} {
		if c == nil {
			continue
		}
		if or := Origin(c.IssuerURL); or != "" && !slices.Contains(out, or) {
			out = append(out, or)
		}
	}
	return out
}

func (o *OIDC) ctx(ctx context.Context) context.Context {
	if o.HTTP != nil {
		return oidc.ClientContext(ctx, o.HTTP)
	}
	return ctx
}

// Provider runs (or reuses) discovery for issuer.
func (o *OIDC) Provider(ctx context.Context, issuer string) (*oidc.Provider, error) {
	o.mu.Lock()
	if e, ok := o.providers[issuer]; ok && o.now().Sub(e.at) < providerTTL {
		o.mu.Unlock()
		return e.p, nil
	}
	o.mu.Unlock()
	// go-oidc keeps only the HTTP client from this context for fetching
	// keys later, not its deadline.
	dctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	p, err := oidc.NewProvider(o.ctx(dctx), issuer)
	if err != nil {
		return nil, explainDiscovery(issuer, err)
	}
	o.mu.Lock()
	if o.providers == nil {
		o.providers = map[string]providerEntry{}
	}
	o.providers[issuer] = providerEntry{p: p, at: o.now()}
	o.mu.Unlock()
	return p, nil
}

// ForgetProvider drops a cached discovery result (after an admin edits the
// issuer, or to retry after a failure).
func (o *OIDC) ForgetProvider(issuer string) {
	o.mu.Lock()
	delete(o.providers, issuer)
	o.mu.Unlock()
}

func explainDiscovery(issuer string, err error) error {
	msg := err.Error()
	if strings.Contains(msg, "did not match the issuer") {
		hint := ""
		if !strings.HasSuffix(issuer, "/") {
			hint = " Authentik's issuer URLs end with a slash; try adding one."
		}
		return fmt.Errorf("the provider reports a different issuer URL than %q.%s (%v)", issuer, hint, err)
	}
	return fmt.Errorf("couldn't read %s.well-known/openid-configuration: %w", strings.TrimSuffix(issuer, "/")+"/", err)
}

// RedirectURI is the callback URL to register at the provider.
func (o *OIDC) RedirectURI() string {
	if o.BaseURL == nil {
		return ""
	}
	return strings.TrimRight(o.BaseURL.String(), "/") + CallbackPath
}

// LogoutRedirectURI is the post_logout_redirect_uri to register.
func (o *OIDC) LogoutRedirectURI() string {
	if o.BaseURL == nil {
		return ""
	}
	return strings.TrimRight(o.BaseURL.String(), "/") + LogoutRedirectPath
}

// Settings decrypts the active config in the given state, or returns
// store.ErrNotFound.
func (o *OIDC) Settings(ctx context.Context, state string) (*OIDCSettings, error) {
	a, err := o.Active(ctx)
	if err != nil {
		return nil, err
	}
	c := a.Confirmed
	if state == store.OIDCDraft {
		c = a.Draft
	}
	if c == nil {
		return nil, store.ErrNotFound
	}
	return DecryptSettings(o.Keys, c)
}

func (o *OIDC) oauth2Config(p *oidc.Provider, s *OIDCSettings) *oauth2.Config {
	return &oauth2.Config{
		ClientID: s.ClientID, ClientSecret: s.ClientSecret, Endpoint: p.Endpoint(),
		RedirectURL: o.RedirectURI(), Scopes: s.Scopes,
	}
}

// preauth is the short-lived, encrypted state of one sign-in attempt.
type preauth struct {
	State    string `json:"s"`
	Nonce    string `json:"n"`
	Verifier string `json:"v"`
	Mode     string `json:"m"`
	ConfigID int64  `json:"c"`
	ReturnTo string `json:"r,omitempty"`
	Bind     string `json:"b,omitempty"` // test mode: the admin's session ID
	Expires  int64  `json:"e"`
}

const preauthTTL = 10 * time.Minute

func (o *OIDC) cookieName() string {
	if o.Secure {
		return "__Host-hearthport_oidc"
	}
	return "hearthport_oidc"
}

// ErrNoBaseURL means HEARTHPORT_BASE_URL is unset, so there is no redirect URI.
var ErrNoBaseURL = errors.New("HEARTHPORT_BASE_URL must be set before signing in with Authentik")

// Begin starts a sign-in with s and returns the provider URL to redirect to.
// For a test, bind is the admin's session ID; the callback must come back
// in that session.
func (o *OIDC) Begin(ctx context.Context, w http.ResponseWriter, s *OIDCSettings, mode, returnTo, bind string) (string, error) {
	if o.BaseURL == nil {
		return "", ErrNoBaseURL
	}
	p, err := o.Provider(ctx, s.Issuer)
	if err != nil {
		return "", err
	}
	state, err := crypto.RandomToken(24)
	if err != nil {
		return "", err
	}
	nonce, err := crypto.RandomToken(24)
	if err != nil {
		return "", err
	}
	pa := preauth{State: state, Nonce: nonce, Verifier: oauth2.GenerateVerifier(), Mode: mode,
		ConfigID: s.ID, ReturnTo: returnTo, Bind: bind, Expires: o.now().Add(preauthTTL).Unix()}
	raw, err := json.Marshal(pa)
	if err != nil {
		return "", err
	}
	enc, err := o.Keys.Encrypt(raw, aadPreauth)
	if err != nil {
		return "", err
	}
	// SameSite=Lax: the provider's redirect back is a top-level GET, which
	// carries Lax cookies.
	http.SetCookie(w, &http.Cookie{Name: o.cookieName(), Value: base64.RawURLEncoding.EncodeToString(enc),
		Path: "/", MaxAge: int(preauthTTL.Seconds()), HttpOnly: true, Secure: o.Secure, SameSite: http.SameSiteLaxMode})
	return o.oauth2Config(p, s).AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(pa.Verifier)), nil
}

// Identity is what Hearthport learned about the user.
type Identity struct {
	Sub         string   `json:"sub"`
	Username    string   `json:"username"`
	DisplayName string   `json:"display_name,omitempty"`
	Email       string   `json:"email,omitempty"`
	Groups      []string `json:"groups"`
	AKPK        *int64   `json:"ak_pk,omitempty"`
}

// Check is one line of a test result.
type Check struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail,omitempty"`
}

// Callback is the outcome of a completed sign-in.
type Callback struct {
	Mode     string
	ReturnTo string
	Bind     string
	Settings *OIDCSettings
	Identity Identity
	Role     string
	IDToken  string
	// ClaimNames are the claims the ID token (and userinfo) carried.
	ClaimNames []string
	Checks     []Check
	AppCount   int
	// Apps is the user's app list from the access check, so the portal
	// can start from it instead of asking Authentik again.
	Apps []authentik.App
	// HasAccess is the §4.5 check: Hearthport's app is in the user's list.
	HasAccess bool
	// AccessError is set when the access check couldn't run at all (no
	// token, Authentik unreachable, missing permission).
	AccessError string
}

// Passed reports whether every check passed.
func (c *Callback) Passed() bool {
	for _, ch := range c.Checks {
		if !ch.OK {
			return false
		}
	}
	return true
}

// CallbackError is a failure the user should see. Message is safe to show.
type CallbackError struct {
	Mode    string
	Bind    string // test mode: the session the test was started in
	Message string
	Err     error
}

func (e *CallbackError) Error() string {
	if e.Err != nil {
		return e.Message + ": " + e.Err.Error()
	}
	return e.Message
}

func (e *CallbackError) Unwrap() error { return e.Err }

func (o *OIDC) readPreauth(w http.ResponseWriter, r *http.Request) (*preauth, error) {
	c, err := r.Cookie(o.cookieName())
	http.SetCookie(w, &http.Cookie{Name: o.cookieName(), Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: o.Secure, SameSite: http.SameSiteLaxMode})
	if err != nil || c.Value == "" {
		return nil, errors.New("no sign-in in progress")
	}
	enc, err := base64.RawURLEncoding.DecodeString(c.Value)
	if err != nil {
		return nil, err
	}
	raw, err := o.Keys.Decrypt(enc, aadPreauth)
	if err != nil {
		return nil, err
	}
	var pa preauth
	if err := json.Unmarshal(raw, &pa); err != nil {
		return nil, err
	}
	if o.now().Unix() > pa.Expires {
		return nil, errors.New("sign-in attempt expired")
	}
	return &pa, nil
}

// Complete finishes a sign-in at the callback: it checks state, exchanges
// the code (with the PKCE verifier), verifies the ID token and nonce, reads
// the claims, works out the role and runs the §4.5 access check.
func (o *OIDC) Complete(ctx context.Context, w http.ResponseWriter, r *http.Request) (*Callback, error) {
	pa, err := o.readPreauth(w, r)
	if err != nil {
		return nil, &CallbackError{Message: "This sign-in link has expired or was already used. Start again.", Err: err}
	}
	fail := func(msg string, err error) (*Callback, error) {
		return nil, &CallbackError{Mode: pa.Mode, Bind: pa.Bind, Message: msg, Err: err}
	}
	q := r.URL.Query()
	if subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(pa.State)) != 1 {
		return fail("This sign-in link has expired or was already used. Start again.", errors.New("state mismatch"))
	}
	if e := q.Get("error"); e != "" {
		desc := truncateASCII(q.Get("error_description"), 200)
		if e == "access_denied" {
			return fail("Authentik refused the sign-in. You may not have access to Hearthport.", fmt.Errorf("%s: %s", e, desc))
		}
		return fail(fmt.Sprintf("Authentik refused the sign-in (%s).", truncateASCII(e, 64)), fmt.Errorf("%s: %s", e, desc))
	}

	state := store.OIDCConfirmed
	if pa.Mode == ModeTest {
		state = store.OIDCDraft
	}
	o.Invalidate()
	s, err := o.Settings(ctx, state)
	if err != nil || s.ID != pa.ConfigID {
		return fail("The sign-in settings changed while you were signing in. Start again.", err)
	}
	p, err := o.Provider(ctx, s.Issuer)
	if err != nil {
		return fail("Hearthport couldn't reach the identity provider.", err)
	}
	tok, err := o.oauth2Config(p, s).Exchange(o.ctx(ctx), q.Get("code"), oauth2.VerifierOption(pa.Verifier))
	if err != nil {
		return fail("Hearthport couldn't complete the sign-in with the identity provider. Check the client ID and secret.", err)
	}
	rawID, _ := tok.Extra("id_token").(string)
	if rawID == "" {
		return fail("The identity provider didn't return an ID token. Check that the openid scope is requested.", nil)
	}
	idt, err := p.Verifier(&oidc.Config{ClientID: s.ClientID, Now: o.now}).Verify(o.ctx(ctx), rawID)
	if err != nil {
		return fail("The ID token from the identity provider failed verification.", err)
	}
	if subtle.ConstantTimeCompare([]byte(idt.Nonce), []byte(pa.Nonce)) != 1 {
		return fail("The ID token from the identity provider failed verification.", errors.New("nonce mismatch"))
	}
	claims := map[string]any{}
	if err := idt.Claims(&claims); err != nil {
		return fail("The ID token from the identity provider couldn't be read.", err)
	}
	// Authentik puts the claims in the ID token (include_claims_in_id_token);
	// other setups may only put them in userinfo.
	if _, ok := claims[s.Claims.Groups]; !ok && p.UserInfoEndpoint() != "" {
		if ui, err := p.UserInfo(o.ctx(ctx), oauth2.StaticTokenSource(tok)); err == nil && ui.Subject == idt.Subject {
			extra := map[string]any{}
			if ui.Claims(&extra) == nil {
				for k, v := range extra {
					if _, ok := claims[k]; !ok {
						claims[k] = v
					}
				}
			}
		} else if err != nil {
			o.log().Warn("fetching OIDC userinfo", "err", err)
		}
	}

	cb := &Callback{Mode: pa.Mode, ReturnTo: pa.ReturnTo, Bind: pa.Bind, Settings: s, IDToken: rawID}
	for k := range claims {
		cb.ClaimNames = append(cb.ClaimNames, k)
	}
	slices.Sort(cb.ClaimNames)
	id := Identity{
		Sub:         idt.Subject,
		Username:    claimString(claims, s.Claims.Username),
		DisplayName: claimString(claims, s.Claims.DisplayName),
		Email:       claimString(claims, s.Claims.Email),
		Groups:      claimStrings(claims, s.Claims.Groups),
	}
	if pk, ok := claimInt(claims, "ak_pk"); ok {
		id.AKPK = &pk
	}
	cb.add("ID token verified", true, "issuer "+idt.Issuer)
	if id.Username == "" {
		cb.add("Username claim", false, fmt.Sprintf("the %q claim is missing", s.Claims.Username))
		id.Username = id.Sub
	} else {
		cb.add("Username claim", true, fmt.Sprintf("%s = %s", s.Claims.Username, id.Username))
	}
	if _, ok := claims[s.Claims.Groups]; !ok {
		cb.add("Groups claim", false, fmt.Sprintf("the %q claim is missing; is the profile scope requested?", s.Claims.Groups))
	} else {
		cb.add("Groups claim", true, fmt.Sprintf("%d group(s)", len(id.Groups)))
	}
	cb.Role = RoleUser
	if isAdmin(id.Groups, s.AdminGroups) {
		cb.Role = RoleAdmin
	}
	if pa.Mode == ModeTest {
		switch {
		case len(s.AdminGroups) == 0:
			cb.add("You are in an admin group", false, "no admin groups are configured")
		case cb.Role == RoleAdmin:
			cb.add("You are in an admin group", true, "")
		default:
			cb.add("You are in an admin group", false, "you are in none of: "+strings.Join(s.AdminGroups, ", "))
		}
	}
	o.checkAccess(ctx, s, &id, cb)
	cb.Identity = id
	return cb, nil
}

// checkAccess finds the user's Authentik pk and checks that Hearthport's own
// application is in their app list (§4.5).
func (o *OIDC) checkAccess(ctx context.Context, s *OIDCSettings, id *Identity, cb *Callback) {
	if s.AKToken == "" || s.AKBaseURL == "" {
		cb.AccessError = "no Authentik API token is configured"
		cb.add("Authentik API", false, cb.AccessError)
		return
	}
	ak := authentik.New(s.AKBaseURL, s.AKToken, o.HTTP)
	if id.AKPK != nil {
		cb.add("Authentik user ID", true, fmt.Sprintf("ak_pk claim = %d", *id.AKPK))
	} else {
		pk, err := ak.UserPK(ctx, id.Username)
		if err != nil {
			o.logAK("looking up Authentik user", err)
			detail := "no ak_pk claim, and looking up the username failed: " + akErrText(err)
			if authentik.StatusOf(err) == http.StatusForbidden {
				detail += ". Add the Hearthport: ak_pk scope mapping, or give the service account authentik_core.view_user"
			}
			cb.AccessError = detail
			cb.add("Authentik user ID", false, detail)
			return
		}
		id.AKPK = &pk
		cb.add("Authentik user ID", true, fmt.Sprintf("looked up by username: %d", pk))
	}
	apps, err := ak.AppsForUser(ctx, *id.AKPK)
	if err != nil {
		o.logAK("listing Authentik applications", err)
		detail := akErrText(err)
		switch authentik.StatusOf(err) {
		case http.StatusBadRequest:
			detail += ". The service account needs authentik_core.view_user_applications"
		case http.StatusForbidden:
			detail += ". The discovery token isn't allowed to list applications: check that the hearthport-discovery account has the hearthport-discovery role (run \"Set up with Authentik\" again to repair it)"
		}
		cb.AccessError = detail
		cb.add("Discovery token lists your apps", false, detail)
		return
	}
	cb.AppCount, cb.Apps = len(apps), apps
	cb.add("Discovery token lists your apps", true, fmt.Sprintf("%d app(s)", len(apps)))
	cb.HasAccess = authentik.HasApp(apps, s.AKAppSlug)
	if cb.HasAccess {
		cb.add("Hearthport app is in your list", true, "slug "+s.AKAppSlug)
	} else {
		cb.add("Hearthport app is in your list", false, fmt.Sprintf("no application with slug %q; check the slug and its bindings in Authentik", s.AKAppSlug))
	}
}

func (o *OIDC) logAK(what string, err error) {
	var e *authentik.Error
	if errors.As(err, &e) {
		o.log().Warn(what, "status", e.Status, "path", e.Path, "body", e.Body)
		return
	}
	o.log().Warn(what, "err", err)
}

func akErrText(err error) string {
	var e *authentik.Error
	if errors.As(err, &e) {
		return e.Error()
	}
	if errors.Is(err, authentik.ErrUserNotFound) {
		return err.Error()
	}
	return "couldn't reach the Authentik API"
}

func (c *Callback) add(name string, ok bool, detail string) {
	c.Checks = append(c.Checks, Check{Name: name, OK: ok, Detail: detail})
}

// EndSessionURL is where to send the browser after signing out locally
// (RP-initiated logout), or "" if the provider has no end_session_endpoint.
func (o *OIDC) EndSessionURL(ctx context.Context, idToken string) string {
	s, err := o.Settings(ctx, store.OIDCConfirmed)
	if err != nil || o.BaseURL == nil {
		return ""
	}
	p, err := o.Provider(ctx, s.Issuer)
	if err != nil {
		o.log().Warn("OIDC discovery for logout", "err", err)
		return ""
	}
	var meta struct {
		EndSession string `json:"end_session_endpoint"`
	}
	if p.Claims(&meta) != nil || meta.EndSession == "" {
		return ""
	}
	u, err := url.Parse(meta.EndSession)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") {
		return ""
	}
	q := u.Query()
	if idToken != "" {
		q.Set("id_token_hint", idToken)
	}
	q.Set("client_id", s.ClientID)
	q.Set("post_logout_redirect_uri", o.LogoutRedirectURI())
	u.RawQuery = q.Encode()
	return u.String()
}

func isAdmin(groups, adminGroups []string) bool {
	for _, g := range groups {
		if slices.Contains(adminGroups, g) {
			return true
		}
	}
	return false
}

func claimString(c map[string]any, name string) string {
	switch v := c[name].(type) {
	case string:
		return v
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	}
	return ""
}

func claimStrings(c map[string]any, name string) []string {
	out := []string{}
	switch v := c[name].(type) {
	case []any:
		for _, e := range v {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
	case string:
		for _, s := range strings.Split(v, ",") {
			if s = strings.TrimSpace(s); s != "" {
				out = append(out, s)
			}
		}
	}
	return out
}

func claimInt(c map[string]any, name string) (int64, bool) {
	switch v := c[name].(type) {
	case float64:
		if v == float64(int64(v)) {
			return int64(v), true
		}
	case string:
		n, err := strconv.ParseInt(v, 10, 64)
		return n, err == nil
	}
	return 0, false
}

func truncateASCII(s string, n int) string {
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s) && len(b) < n; i++ {
		if c := s[i]; c >= 0x20 && c < 0x7f {
			b = append(b, c)
		}
	}
	return string(b)
}
