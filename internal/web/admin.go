package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/kahooli/hearthport/internal/auth"
	"github.com/kahooli/hearthport/internal/authentik"
	"github.com/kahooli/hearthport/internal/store"
)

// adminStatus is GET /admin (§6): OIDC state, the override flag and
// whether Authentik answers.
func (s *Server) adminStatus(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	a, err := s.OIDC.Active(ctx)
	if err != nil {
		s.dbError(w, r, err)
		return
	}
	data := map[string]any{"Title": "Admin", "Version": s.Version, "Database": s.Store.Kind(),
		"Override": s.Config.EnableLocalLogin, "Draft": a.Draft, "Confirmed": a.Confirmed,
		"BaseURL": s.Config.BaseURL}
	if a.Confirmed != nil {
		data["Reach"] = s.reachAuthentik(ctx, a.Confirmed)
	}
	s.render(w, r, http.StatusOK, "admin", data)
}

type reachResult struct {
	OK     bool
	Detail string
}

// reachAuthentik checks discovery and the API token, with a short timeout
// so the status page stays quick.
func (s *Server) reachAuthentik(ctx context.Context, c *store.OIDCConfig) []reachResult {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var out []reachResult
	set, err := auth.DecryptSettings(s.OIDC.Keys, c)
	if err != nil {
		return []reachResult{{Detail: "The stored settings can't be decrypted: " + err.Error()}}
	}
	if _, err := s.OIDC.Provider(ctx, set.Issuer); err != nil {
		out = append(out, reachResult{Detail: "OIDC discovery failed: " + err.Error()})
	} else {
		out = append(out, reachResult{OK: true, Detail: "OIDC discovery works"})
	}
	if set.AKToken == "" {
		return append(out, reachResult{Detail: "No Authentik API token is configured"})
	}
	me, err := authentik.New(set.AKBaseURL, set.AKToken, s.OIDC.HTTP).Me(ctx)
	if err != nil {
		var e *authentik.Error
		if errors.As(err, &e) {
			s.Log.Warn("Authentik API check", "status", e.Status, "body", e.Body)
			return append(out, reachResult{Detail: e.Error()})
		}
		s.Log.Warn("Authentik API check", "err", err)
		return append(out, reachResult{Detail: "The Authentik API at " + set.AKBaseURL + " isn't reachable"})
	}
	return append(out, reachResult{OK: true, Detail: "The Authentik API answers as " + me.Username})
}

// authForm is the manual setup form (§4.2.3). Secrets are write-only: the
// form says whether one is stored, and an empty field keeps it.
type authForm struct {
	Issuer        string
	ClientID      string
	HasSecret     bool
	Scopes        string
	ClaimUsername string
	ClaimName     string
	ClaimEmail    string
	ClaimGroups   string
	AdminGroups   string
	AKBaseURL     string
	HasAKToken    bool
	AKAppSlug     string
}

func formFrom(c *store.OIDCConfig) authForm {
	f := authForm{Scopes: auth.DefaultScopes, AKAppSlug: auth.DefaultAppSlug,
		ClaimUsername: auth.DefaultClaims.Username, ClaimName: auth.DefaultClaims.DisplayName,
		ClaimEmail: auth.DefaultClaims.Email, ClaimGroups: auth.DefaultClaims.Groups, AdminGroups: "hearthport-admins"}
	if c == nil {
		return f
	}
	f.Issuer, f.ClientID, f.Scopes, f.AKBaseURL, f.AKAppSlug = c.IssuerURL, c.ClientID, c.Scopes, c.AKBaseURL, c.AKAppSlug
	f.HasSecret, f.HasAKToken = len(c.ClientSecretEnc) > 0, len(c.AKTokenEnc) > 0
	var cm auth.ClaimMap
	if json.Unmarshal([]byte(c.ClaimMapJSON), &cm) == nil {
		if cm.Username != "" {
			f.ClaimUsername = cm.Username
		}
		if cm.DisplayName != "" {
			f.ClaimName = cm.DisplayName
		}
		if cm.Email != "" {
			f.ClaimEmail = cm.Email
		}
		if cm.Groups != "" {
			f.ClaimGroups = cm.Groups
		}
	}
	var groups []string
	if json.Unmarshal([]byte(c.AdminGroupsJSON), &groups) == nil {
		f.AdminGroups = strings.Join(groups, ", ")
	}
	return f
}

func (s *Server) authPage(w http.ResponseWriter, r *http.Request) {
	s.renderAuth(w, r, http.StatusOK, nil, "", "")
}

// renderAuth shows the auth page. form overrides the stored values (to
// redisplay a rejected submission).
func (s *Server) renderAuth(w http.ResponseWriter, r *http.Request, status int, form *authForm, errMsg, notice string) {
	s.renderAuthWith(w, r, status, form, errMsg, notice, nil)
}

func (s *Server) renderAuthWith(w http.ResponseWriter, r *http.Request, status int, form *authForm, errMsg, notice string, extra map[string]any) {
	ctx := r.Context()
	s.OIDC.Invalidate()
	a, err := s.OIDC.Active(ctx)
	if err != nil {
		s.dbError(w, r, err)
		return
	}
	data0 := map[string]any{"ManualOpen": form != nil}
	if form == nil {
		src := a.Draft
		if src == nil {
			src = a.Confirmed
		}
		f := formFrom(src)
		form = &f
	}
	data := map[string]any{"Title": "Authentication", "Form": form, "Draft": a.Draft, "Confirmed": a.Confirmed,
		"RedirectURI": s.OIDC.RedirectURI(), "LogoutURI": s.OIDC.LogoutRedirectURI(), "HasBaseURL": s.Config.BaseURL != nil,
		"Override": s.Config.EnableLocalLogin, "Error": errMsg, "Notice": notice}
	if a.Draft != nil && a.Draft.TestResultJSON != "" {
		var tr testResult
		if json.Unmarshal([]byte(a.Draft.TestResultJSON), &tr) == nil {
			data["Test"] = &tr
		}
	}
	switch r.URL.Query().Get("done") {
	case "saved":
		data["Notice"] = "Draft saved. Test it before confirming."
	case "confirmed":
		data["Notice"] = "Sign-in with Authentik is now on. Local sign-in is off unless HEARTHPORT_ENABLE_LOCAL_LOGIN is set."
	case "discarded":
		data["Notice"] = "Draft discarded."
	}
	for k, v := range data0 {
		data[k] = v
	}
	if a.Draft == nil && a.Confirmed == nil && data0["ManualOpen"] == false {
		data["SetupOpen"] = true
	}
	for k, v := range extra {
		data[k] = v
	}
	if _, ok := data["Setup"]; !ok {
		data["Setup"] = setupForm{AKURL: defaultAKURL(a)}
	}
	s.render(w, r, status, "admin_auth", data)
}

func splitList(v string) []string {
	out := []string{}
	for _, p := range strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == '\n' }) {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func validHTTPURL(v string) bool {
	u, err := url.Parse(v)
	return err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != "" && u.User == nil
}

// saveAuth saves the manual form as the draft (§4.2: editing a confirmed
// config makes a new draft; the confirmed one stays active).
func (s *Server) saveAuth(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	sess := sessionFrom(r)
	f := authForm{
		Issuer: strings.TrimSpace(r.PostFormValue("issuer")), ClientID: strings.TrimSpace(r.PostFormValue("client_id")),
		Scopes:        strings.Join(strings.Fields(r.PostFormValue("scopes")), " "),
		ClaimUsername: strings.TrimSpace(r.PostFormValue("claim_username")), ClaimName: strings.TrimSpace(r.PostFormValue("claim_name")),
		ClaimEmail: strings.TrimSpace(r.PostFormValue("claim_email")), ClaimGroups: strings.TrimSpace(r.PostFormValue("claim_groups")),
		AdminGroups: r.PostFormValue("admin_groups"), AKBaseURL: strings.TrimRight(strings.TrimSpace(r.PostFormValue("ak_base_url")), "/"),
		AKAppSlug: strings.TrimSpace(r.PostFormValue("ak_app_slug")),
	}
	secret, akToken := strings.TrimSpace(r.PostFormValue("client_secret")), strings.TrimSpace(r.PostFormValue("ak_token"))

	a, err := s.OIDC.Active(ctx)
	if err != nil {
		s.dbError(w, r, err)
		return
	}
	// Secrets left empty are kept from the draft, else from the confirmed config.
	prev := a.Draft
	if prev == nil {
		prev = a.Confirmed
	}
	c := store.OIDCConfig{IssuerURL: f.Issuer, ClientID: f.ClientID, Scopes: f.Scopes, AKBaseURL: f.AKBaseURL,
		AKAppSlug: f.AKAppSlug, CreatedBy: actor(sess)}
	if prev != nil {
		c.ClientSecretEnc, c.AKTokenEnc = prev.ClientSecretEnc, prev.AKTokenEnc
	}
	f.HasSecret, f.HasAKToken = len(c.ClientSecretEnc) > 0 || secret != "", len(c.AKTokenEnc) > 0 || akToken != ""
	fail := func(msg string) { s.renderAuth(w, r, http.StatusUnprocessableEntity, &f, msg, "") }

	adminGroups := splitList(f.AdminGroups)
	switch {
	case !validHTTPURL(f.Issuer):
		fail("The issuer URL must be an absolute https:// (or http://) address.")
		return
	case f.ClientID == "":
		fail("Enter the client ID.")
		return
	case !f.HasSecret:
		fail("Enter the client secret.")
		return
	case len(adminGroups) == 0:
		fail("Enter at least one admin group, or nobody could pass the test.")
		return
	case f.AKBaseURL != "" && !validHTTPURL(f.AKBaseURL):
		fail("The Authentik address must be an absolute https:// (or http://) address.")
		return
	case !f.HasAKToken:
		fail("Enter the Authentik API token for app discovery.")
		return
	case f.AKAppSlug == "":
		fail("Enter Hearthport's application slug in Authentik.")
		return
	}
	if f.Scopes == "" {
		f.Scopes, c.Scopes = auth.DefaultScopes, auth.DefaultScopes
	}
	if secret != "" {
		if c.ClientSecretEnc, err = auth.EncryptSecret(s.OIDC.Keys, secret); err != nil {
			s.Log.Error("encrypting client secret", "err", err)
			fail("Couldn't save because of a server error.")
			return
		}
	}
	if akToken != "" {
		if c.AKTokenEnc, err = auth.EncryptAKToken(s.OIDC.Keys, akToken); err != nil {
			s.Log.Error("encrypting Authentik token", "err", err)
			fail("Couldn't save because of a server error.")
			return
		}
	}
	cm, _ := json.Marshal(auth.ClaimMap{Username: f.ClaimUsername, DisplayName: f.ClaimName, Email: f.ClaimEmail, Groups: f.ClaimGroups})
	ag, _ := json.Marshal(adminGroups)
	c.ClaimMapJSON, c.AdminGroupsJSON = string(cm), string(ag)

	now := time.Now()
	detail, _ := json.Marshal(map[string]any{"issuer": f.Issuer, "client_id": f.ClientID,
		"secret_changed": secret != "", "ak_token_changed": akToken != "",
		"ip": clientIP(r, s.Config.TrustedProxies).String()})
	if _, err := s.Store.SaveOIDCDraft(ctx, c, store.AuditEntry{At: now, Actor: actor(sess), Action: "oidc.draft_saved", Detail: string(detail)}); err != nil {
		s.Log.Error("saving OIDC draft", "err", err)
		fail("Couldn't save because of a server error.")
		return
	}
	s.OIDC.Invalidate()
	s.OIDC.ForgetProvider(f.Issuer)
	http.Redirect(w, r, "/admin/auth?done=saved", http.StatusSeeOther)
}

// startTest sends the admin through a real sign-in with the draft.
func (s *Server) startTest(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	set, err := s.OIDC.Settings(ctx, store.OIDCDraft)
	if errors.Is(err, store.ErrNotFound) {
		s.renderAuth(w, r, http.StatusConflict, nil, "There is no draft to test. Save the settings first.", "")
		return
	}
	if err != nil {
		s.Log.Error("loading OIDC draft", "err", err)
		s.renderAuth(w, r, http.StatusInternalServerError, nil, "Couldn't load the draft: "+err.Error(), "")
		return
	}
	s.OIDC.ForgetProvider(set.Issuer)
	u, err := s.OIDC.Begin(ctx, w, set, auth.ModeTest, "", sessionFrom(r).ID)
	if err != nil {
		s.Log.Warn("starting OIDC test", "err", err)
		// 424, not 502, so a proxy like Cloudflare doesn't hide the message.
		s.renderAuth(w, r, http.StatusFailedDependency, nil, "The test couldn't start: "+err.Error(), "")
		return
	}
	http.Redirect(w, r, u, http.StatusSeeOther)
}

func (s *Server) confirmAuth(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	sess := sessionFrom(r)
	draft, err := s.Store.GetOIDCConfig(ctx, store.OIDCDraft)
	if err != nil {
		s.renderAuth(w, r, http.StatusConflict, nil, "There is no draft to confirm.", "")
		return
	}
	now := time.Now()
	detail, _ := json.Marshal(map[string]any{"config_id": draft.ID, "issuer": draft.IssuerURL,
		"ip": clientIP(r, s.Config.TrustedProxies).String()})
	err = s.Store.ConfirmOIDC(ctx, draft.ID, actor(sess), now, store.AuditEntry{At: now, Actor: actor(sess), Action: "oidc.confirmed", Detail: string(detail)})
	if errors.Is(err, store.ErrNotTested) {
		s.renderAuth(w, r, http.StatusConflict, nil, "The draft hasn't passed a test since it was last saved. Run the test first.", "")
		return
	}
	if err != nil {
		s.Log.Error("confirming OIDC", "err", err)
		s.renderAuth(w, r, http.StatusInternalServerError, nil, "Couldn't confirm because of a server error.", "")
		return
	}
	s.OIDC.Invalidate()
	s.Log.Info("OIDC configuration confirmed", "by", actor(sess), "issuer", draft.IssuerURL)
	http.Redirect(w, r, "/admin/auth?done=confirmed", http.StatusSeeOther)
}

func (s *Server) discardAuth(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	detail := fmt.Sprintf(`{"ip":%q}`, clientIP(r, s.Config.TrustedProxies).String())
	err := s.Store.DeleteOIDCDraft(r.Context(), store.AuditEntry{At: time.Now(), Actor: actor(sess), Action: "oidc.draft_discarded", Detail: detail})
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		s.Log.Error("discarding OIDC draft", "err", err)
		s.renderAuth(w, r, http.StatusInternalServerError, nil, "Couldn't discard because of a server error.", "")
		return
	}
	s.OIDC.Invalidate()
	http.Redirect(w, r, "/admin/auth?done=discarded", http.StatusSeeOther)
}
