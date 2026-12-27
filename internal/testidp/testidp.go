// Package testidp is a fake Authentik for tests: an OIDC provider (discovery,
// authorize, token, userinfo, JWKS, end-session) and the two Authentik API
// endpoints Hearthport reads. It checks what a real provider would: client
// credentials, redirect URI, PKCE S256 and the API token.
package testidp

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

// User is a user the fake provider signs in.
type User struct {
	Sub      string
	Username string
	Name     string
	Email    string
	Groups   []string
	PK       int64
	// Apps are the application slugs this user may access.
	Apps []string
	// OmitPK leaves the ak_pk claim out (manual setup without the mapping).
	OmitPK bool
}

// IdP is a running fake provider.
type IdP struct {
	Server       *httptest.Server
	Issuer       string
	ClientID     string
	ClientSecret string
	APIToken     string
	// SetupToken is the admin's one-time token for "Set up with Authentik".
	SetupToken string
	setup      *setupState

	mu       sync.Mutex
	users    map[string]*User // by username
	next     string           // username the next /authorize signs in
	codes    map[string]codeInfo
	key      *rsa.PrivateKey
	signer   jose.Signer
	PageSize int // forced page size for the applications list (0: honour page_size)
	// EmptyFirstPage makes the first page of every app list empty while more
	// pages follow, as Authentik does when it filters after paging.
	EmptyFirstPage bool
	// LegacyApps makes it answer like Authentik before 2026.11: the per-user
	// list is the plain list with for_user, and @accessible is a 403.
	LegacyApps bool
	// AppFields adds or overrides fields of an app in per-user lists, by
	// slug (meta_hide, meta_icon, launch_url, name, ...).
	AppFields map[string]map[string]any
	// AppsDown makes per-user app lists answer 503, as when Authentik is
	// unreachable.
	AppsDown bool
	// Hits counts requests per path.
	Hits map[string]int
	// LastEndSession is the query of the last end-session request.
	LastEndSession url.Values
}

type codeInfo struct {
	user        string
	nonce       string
	challenge   string
	redirectURI string
}

// New starts a fake provider and stops it when the test ends.
func New(t testing.TB) *IdP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "k1"))
	if err != nil {
		t.Fatal(err)
	}
	idp := &IdP{ClientID: "hearthport-client", ClientSecret: "s3cret", APIToken: "ak-token",
		users: map[string]*User{}, codes: map[string]codeInfo{}, key: key, signer: signer, Hits: map[string]int{}}
	mux := http.NewServeMux()
	idp.Server = httptest.NewServer(idp.count(mux))
	idp.Issuer = idp.Server.URL + "/application/o/hearthport/"
	mux.HandleFunc("GET /application/o/hearthport/.well-known/openid-configuration", idp.discovery)
	mux.HandleFunc("GET /application/o/authorize/", idp.authorize)
	mux.HandleFunc("POST /application/o/token/", idp.token)
	mux.HandleFunc("GET /application/o/userinfo/", idp.userinfo)
	mux.HandleFunc("GET /application/o/hearthport/jwks/", idp.jwks)
	mux.HandleFunc("GET /application/o/hearthport/end-session/", idp.endSession)
	mux.HandleFunc("GET /api/v3/core/applications/", idp.apps)
	idp.registerSetup(mux)
	mux.HandleFunc("GET /api/v3/core/users/{$}", idp.usersAPI)
	mux.HandleFunc("GET /api/v3/core/users/me/", idp.me)
	t.Cleanup(idp.Server.Close)
	return idp
}

func (i *IdP) count(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		i.mu.Lock()
		i.Hits[r.URL.Path]++
		i.mu.Unlock()
		h.ServeHTTP(w, r)
	})
}

// HitCount returns how often path was requested.
func (i *IdP) HitCount(path string) int {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.Hits[path]
}

// AddUser registers a user.
func (i *IdP) AddUser(u User) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.users[u.Username] = &u
}

// SignInAs sets who the next authorize request signs in.
func (i *IdP) SignInAs(username string) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.next = username
}

// BaseURL is the Authentik base URL (for the API).
func (i *IdP) BaseURL() string { return i.Server.URL }

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (i *IdP) discovery(w http.ResponseWriter, r *http.Request) {
	base := i.Server.URL + "/application/o/"
	writeJSON(w, 200, map[string]any{
		"issuer":                                i.Issuer,
		"authorization_endpoint":                base + "authorize/",
		"token_endpoint":                        base + "token/",
		"userinfo_endpoint":                     base + "userinfo/",
		"end_session_endpoint":                  i.Issuer + "end-session/",
		"jwks_uri":                              i.Issuer + "jwks/",
		"response_types_supported":              []string{"code"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{"RS256"},
		"code_challenge_methods_supported":      []string{"S256"},
	})
}

func (i *IdP) jwks(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &i.key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}})
}

func (i *IdP) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if q.Get("client_id") != i.ClientID || q.Get("response_type") != "code" {
		http.Error(w, "invalid_request", http.StatusBadRequest)
		return
	}
	if q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" {
		http.Error(w, "PKCE S256 required", http.StatusBadRequest)
		return
	}
	i.mu.Lock()
	u, ok := i.users[i.next]
	i.mu.Unlock()
	redirect, err := url.Parse(q.Get("redirect_uri"))
	if err != nil || redirect.Scheme == "" {
		http.Error(w, "bad redirect_uri", http.StatusBadRequest)
		return
	}
	rq := redirect.Query()
	rq.Set("state", q.Get("state"))
	if !ok {
		rq.Set("error", "access_denied")
		rq.Set("error_description", "Permission denied")
	} else {
		code := strconv.FormatInt(time.Now().UnixNano(), 36)
		i.mu.Lock()
		i.codes[code] = codeInfo{user: u.Username, nonce: q.Get("nonce"), challenge: q.Get("code_challenge"), redirectURI: q.Get("redirect_uri")}
		i.mu.Unlock()
		rq.Set("code", code)
	}
	redirect.RawQuery = rq.Encode()
	http.Redirect(w, r, redirect.String(), http.StatusFound)
}

func (i *IdP) token(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		writeJSON(w, 400, map[string]string{"error": "invalid_request"})
		return
	}
	id, secret, ok := r.BasicAuth()
	if !ok {
		id, secret = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	}
	i.mu.Lock()
	wantID, wantSecret := i.ClientID, i.ClientSecret
	i.mu.Unlock()
	if id != wantID || secret != wantSecret {
		writeJSON(w, 401, map[string]string{"error": "invalid_client"})
		return
	}
	i.mu.Lock()
	ci, ok := i.codes[r.PostForm.Get("code")]
	delete(i.codes, r.PostForm.Get("code"))
	u := i.users[ci.user]
	i.mu.Unlock()
	if !ok || r.PostForm.Get("redirect_uri") != ci.redirectURI {
		writeJSON(w, 400, map[string]string{"error": "invalid_grant"})
		return
	}
	sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	if base64.RawURLEncoding.EncodeToString(sum[:]) != ci.challenge {
		writeJSON(w, 400, map[string]string{"error": "invalid_grant", "error_description": "PKCE verification failed"})
		return
	}
	now := time.Now()
	claims := i.claims(u)
	claims["iss"] = i.Issuer
	claims["aud"] = i.ClientID
	claims["iat"] = now.Unix()
	claims["exp"] = now.Add(5 * time.Minute).Unix()
	claims["nonce"] = ci.nonce
	b, _ := json.Marshal(claims)
	jws, err := i.signer.Sign(b)
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": "server_error"})
		return
	}
	idt, _ := jws.CompactSerialize()
	writeJSON(w, 200, map[string]any{"access_token": "at-" + u.Username, "token_type": "Bearer", "expires_in": 300, "id_token": idt})
}

func (i *IdP) claims(u *User) map[string]any {
	c := map[string]any{"sub": u.Sub, "preferred_username": u.Username, "name": u.Name, "email": u.Email,
		"email_verified": false, "groups": u.Groups}
	if !u.OmitPK {
		c["ak_pk"] = u.PK
	}
	return c
}

func (i *IdP) userinfo(w http.ResponseWriter, r *http.Request) {
	tok := r.Header.Get("Authorization")
	i.mu.Lock()
	defer i.mu.Unlock()
	for _, u := range i.users {
		if tok == "Bearer at-"+u.Username {
			writeJSON(w, 200, i.claims(u))
			return
		}
	}
	writeJSON(w, 401, map[string]string{"error": "invalid_token"})
}

func (i *IdP) endSession(w http.ResponseWriter, r *http.Request) {
	i.mu.Lock()
	i.LastEndSession = r.URL.Query()
	i.mu.Unlock()
	w.Write([]byte("signed out"))
}

func (i *IdP) apiAuth(w http.ResponseWriter, r *http.Request) bool {
	i.mu.Lock()
	ok := r.Header.Get("Authorization") == "Bearer "+i.APIToken ||
		(i.SetupToken != "" && r.Header.Get("Authorization") == "Bearer "+i.SetupToken)
	i.mu.Unlock()
	if !ok {
		writeJSON(w, 403, map[string]string{"detail": "Token invalid/expired"})
		return false
	}
	return true
}

type page struct {
	Pagination map[string]int `json:"pagination"`
	Results    []any          `json:"results"`
}

func paginate(all []any, pageNum, size int, emptyFirst bool) page {
	if emptyFirst {
		// Page 1 is empty; the real results start on page 2.
		if pageNum == 1 {
			next := 0
			if len(all) > 0 {
				next = 2
			}
			return page{Pagination: map[string]int{"next": next, "count": 99}, Results: []any{}}
		}
		pageNum--
	}
	start := (pageNum - 1) * size
	if start > len(all) {
		start = len(all)
	}
	end := min(start+size, len(all))
	next := 0
	if end < len(all) {
		next = pageNum + 1
		if emptyFirst {
			next++
		}
	}
	return page{Pagination: map[string]int{"next": next, "count": 99}, Results: all[start:end]}
}

func (i *IdP) apps(w http.ResponseWriter, r *http.Request) {
	if !i.apiAuth(w, r) {
		return
	}
	q := r.URL.Query()
	i.mu.Lock()
	legacy := i.LegacyApps
	i.mu.Unlock()
	accessible := strings.HasSuffix(r.URL.Path, "/@accessible/")
	i.mu.Lock()
	down := i.AppsDown
	i.mu.Unlock()
	if down && q.Get("for_user") != "" {
		writeJSON(w, 503, map[string]string{"detail": "unavailable"})
		return
	}
	switch {
	case accessible && legacy:
		// Authentik before 2026.11 reads @accessible as an app slug; the RBAC
		// check refuses the discovery account before the lookup can 404.
		writeJSON(w, 403, map[string]string{"detail": "You do not have permission to perform this action."})
		return
	case !accessible && q.Get("for_user") == "":
		i.list(w, r, "applications")
		return
	case !accessible && !legacy:
		// Authentik 2026.11 permission-filters the plain list.
		writeJSON(w, 403, map[string]string{"detail": "You do not have permission to perform this action."})
		return
	}
	pk, err := strconv.ParseInt(q.Get("for_user"), 10, 64)
	if err != nil {
		writeJSON(w, 400, map[string]string{"for_user": "User not found"})
		return
	}
	i.mu.Lock()
	var u *User
	for _, x := range i.users {
		if x.PK == pk {
			u = x
		}
	}
	size, empty := i.PageSize, i.EmptyFirstPage
	var all []any
	if u != nil {
		for _, s := range u.Apps {
			app := map[string]any{"pk": s, "slug": s, "name": s, "launch_url": "https://" + s + ".example"}
			for k, v := range i.AppFields[s] {
				app[k] = v
			}
			all = append(all, app)
		}
	}
	i.mu.Unlock()
	if u == nil {
		writeJSON(w, 400, map[string]string{"for_user": "User not found"})
		return
	}
	if size == 0 {
		size, _ = strconv.Atoi(q.Get("page_size"))
		if size == 0 {
			size = 20
		}
	}
	pageNum, _ := strconv.Atoi(q.Get("page"))
	if pageNum < 1 {
		pageNum = 1
	}
	writeJSON(w, 200, paginate(all, pageNum, size, empty))
}

// SetApps replaces a user's accessible apps.
func (i *IdP) SetApps(username string, apps ...string) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.users[username].Apps = apps
}

// SetAppsDown makes per-user app lists fail (true) or work again.
func (i *IdP) SetAppsDown(down bool) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.AppsDown = down
}

// SetAppFields sets extra fields for an app in per-user lists.
func (i *IdP) SetAppFields(slug string, fields map[string]any) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.AppFields == nil {
		i.AppFields = map[string]map[string]any{}
	}
	i.AppFields[slug] = fields
}

func (i *IdP) me(w http.ResponseWriter, r *http.Request) {
	if !i.apiAuth(w, r) {
		return
	}
	i.mu.Lock()
	setup := i.SetupToken != "" && r.Header.Get("Authorization") == "Bearer "+i.SetupToken
	i.mu.Unlock()
	if setup {
		writeJSON(w, 200, map[string]any{"user": map[string]any{"pk": 1, "username": "akadmin", "is_superuser": true}})
		return
	}
	writeJSON(w, 200, map[string]any{"user": map[string]any{"pk": 1000, "username": "hearthport-discovery", "is_superuser": false}})
}

func (i *IdP) usersAPI(w http.ResponseWriter, r *http.Request) {
	if !i.apiAuth(w, r) {
		return
	}
	name := r.URL.Query().Get("username")
	i.mu.Lock()
	var all []any
	if g := r.URL.Query().Get("groups_by_pk"); g != "" {
		for _, pk := range i.setup.GroupUsers[g] {
			all = append(all, map[string]any{"pk": pk})
		}
		i.mu.Unlock()
		writeJSON(w, 200, paginate(all, 1, 100, false))
		return
	}
	if u, ok := i.users[name]; ok {
		all = append(all, map[string]any{"pk": u.PK, "username": u.Username, "uid": u.Sub})
	}
	for _, o := range i.setup.objs["users"] {
		if o["username"] == name {
			all = append(all, o)
		}
	}
	i.mu.Unlock()
	writeJSON(w, 200, paginate(all, 1, 100, false))
}
