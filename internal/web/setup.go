package web

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/kahooli/hearthport/internal/auth"
	"github.com/kahooli/hearthport/internal/authentik"
	"github.com/kahooli/hearthport/internal/catalog"
	"github.com/kahooli/hearthport/internal/crypto"
	"github.com/kahooli/hearthport/internal/store"
)

// setupForm is the "Set up with Authentik" and blueprint input. The
// one-time token is never part of it, so it is never rendered back.
type setupForm struct {
	AKURL         string
	AdminUsername string
	UserGroups    string
	AdminGroups   string
	Steps         []authentik.Step
}

// defaultAKURL suggests the Authentik address from an existing config.
func defaultAKURL(a *auth.ActiveConfigs) string {
	for _, c := range []*store.OIDCConfig{a.Draft, a.Confirmed} {
		if c == nil {
			continue
		}
		if c.AKBaseURL != "" {
			return c.AKBaseURL
		}
		return auth.Origin(c.IssuerURL)
	}
	return ""
}

// saveGeneratedDraft stores a draft filled in by setup or the blueprint.
func (s *Server) saveGeneratedDraft(r *http.Request, akURL, issuer, clientID, secret, akToken string, adminGroups []string, action string, detail map[string]any) error {
	secretEnc, err := auth.EncryptSecret(s.OIDC.Keys, secret)
	if err != nil {
		return err
	}
	tokenEnc, err := auth.EncryptAKToken(s.OIDC.Keys, akToken)
	if err != nil {
		return err
	}
	cm, _ := json.Marshal(auth.DefaultClaims)
	if len(adminGroups) == 0 {
		adminGroups = []string{authentik.GroupAdmins}
	}
	ag, _ := json.Marshal(adminGroups)
	sess := sessionFrom(r)
	detail["ip"] = clientIP(r, s.Config.TrustedProxies).String()
	d, _ := json.Marshal(detail)
	now := time.Now()
	_, err = s.Store.SaveOIDCDraft(r.Context(), store.OIDCConfig{
		IssuerURL: issuer, ClientID: clientID, ClientSecretEnc: secretEnc, Scopes: auth.DefaultScopes,
		ClaimMapJSON: string(cm), AdminGroupsJSON: string(ag), AKBaseURL: akURL, AKTokenEnc: tokenEnc,
		AKAppSlug: authentik.AppSlug, CreatedBy: actor(sess),
	}, store.AuditEntry{At: now, Actor: actor(sess), Action: action, Detail: string(d)})
	if err != nil {
		return err
	}
	s.OIDC.Invalidate()
	s.OIDC.ForgetProvider(issuer)
	return nil
}

// runSetup is POST /admin/auth/setup: "Set up with Authentik" (§4.2.1).
func (s *Server) runSetup(w http.ResponseWriter, r *http.Request) {
	f := setupForm{
		AKURL:         strings.TrimRight(strings.TrimSpace(r.PostFormValue("ak_url")), "/"),
		AdminUsername: strings.TrimSpace(r.PostFormValue("admin_username")),
		UserGroups:    r.PostFormValue("user_groups"),
		AdminGroups:   r.PostFormValue("setup_admin_groups"),
	}
	token := strings.TrimSpace(r.PostFormValue("setup_token"))
	// Setup changes objects in Authentik one after another, so finish the
	// run even if the browser goes away (a second click or a reload drops
	// the first request) instead of stopping halfway.
	r = r.WithContext(context.WithoutCancel(r.Context()))
	fail := func(status int, msg string) {
		s.renderAuthWith(w, r, status, nil, msg, "", map[string]any{"Setup": f, "SetupOpen": true})
	}
	switch {
	case s.Config.BaseURL == nil:
		fail(http.StatusConflict, "Set HEARTHPORT_BASE_URL first; the provider's redirect URI depends on it.")
		return
	case !catalog.ValidURL(f.AKURL):
		fail(http.StatusUnprocessableEntity, "Enter Authentik's address, starting with https:// (or http://).")
		return
	case token == "":
		fail(http.StatusUnprocessableEntity, "Enter a one-time API token from an Authentik superuser.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	c := authentik.New(f.AKURL, token, s.OIDC.HTTP)
	steps, res, err := c.RunSetup(ctx, authentik.SetupInput{
		BaseURL: s.Config.BaseURL.String(), AdminUsername: f.AdminUsername,
		UserGroups: splitList(f.UserGroups), AdminGroups: splitList(f.AdminGroups),
	})
	f.Steps = steps
	if err != nil {
		var ae *authentik.Error
		if errors.As(err, &ae) {
			s.Log.Warn("Authentik setup step failed", "status", ae.Status, "path", ae.Path, "body", ae.Body)
		} else {
			s.Log.Warn("Authentik setup step failed", "err", err)
		}
		s.auditLog(r, actor(sessionFrom(r)), "oidc.setup_failed", map[string]any{"authentik": f.AKURL, "step": steps[len(steps)-1].Name})
		// 424, not 502: Cloudflare and some proxies replace a 502 page with
		// their own, which would hide the step list from the admin.
		fail(http.StatusFailedDependency, "Setup stopped at “"+steps[len(steps)-1].Name+"”. What it did so far stays in Authentik; fix the problem and run it again.")
		return
	}
	if err := s.saveGeneratedDraft(r, f.AKURL, res.Issuer, res.ClientID, res.ClientSecret, res.DiscoveryToken, res.AdminGroups, "oidc.setup_run",
		map[string]any{"authentik": f.AKURL, "version": res.Version}); err != nil {
		s.Log.Error("saving OIDC draft from setup", "err", err)
		fail(http.StatusInternalServerError, "Authentik is set up, but the draft couldn't be saved because of a server error. Run setup again.")
		return
	}
	// Confirm the issuer with one discovery call (step 8).
	fill := authentik.Step{Name: "Fill in", OK: true, Detail: "saved as a draft; discovery works at " + res.Issuer}
	if _, err := s.OIDC.Provider(ctx, res.Issuer); err != nil {
		fill = authentik.Step{Name: "Fill in", Detail: "saved as a draft, but discovery failed: " + err.Error()}
	}
	f.Steps = append(f.Steps, fill)
	f.AdminUsername, f.UserGroups, f.AdminGroups = "", "", ""
	s.Log.Info("Authentik setup completed", "authentik", f.AKURL, "version", res.Version, "steps", len(f.Steps), "warning", res.Warning)
	msg := "Authentik is set up and the settings are saved as a draft. Run the test next."
	var warn string
	if res.Warning != "" {
		warn = res.Warning
	}
	s.renderAuthWith(w, r, http.StatusOK, nil, warn, msg, map[string]any{"Setup": f, "SetupOpen": true})
}

// downloadBlueprint is POST /admin/auth/blueprint (§4.2.2). Hearthport
// generates the secrets, saves them in the draft and writes them into the
// file; the file itself is never kept.
func (s *Server) downloadBlueprint(w http.ResponseWriter, r *http.Request) {
	f := setupForm{AKURL: strings.TrimRight(strings.TrimSpace(r.PostFormValue("ak_url")), "/")}
	fail := func(status int, msg string) {
		s.renderAuthWith(w, r, status, nil, msg, "", map[string]any{"Setup": f, "BlueprintOpen": true})
	}
	if s.Config.BaseURL == nil {
		fail(http.StatusConflict, "Set HEARTHPORT_BASE_URL first; the provider's redirect URI depends on it.")
		return
	}
	if !catalog.ValidURL(f.AKURL) {
		fail(http.StatusUnprocessableEntity, "Enter Authentik's address, starting with https:// (or http://).")
		return
	}
	var secrets [3]string
	for i, n := range []int{40, 96, 64} {
		v, err := crypto.RandomPassword(n)
		if err != nil {
			s.Log.Error("generating secrets", "err", err)
			fail(http.StatusInternalServerError, "Couldn't generate the secrets because of a server error.")
			return
		}
		secrets[i] = v
	}
	clientID, clientSecret, tokenKey := secrets[0], secrets[1], secrets[2]
	b, err := authentik.Blueprint(authentik.BlueprintInput{BaseURL: s.Config.BaseURL.String(),
		ClientID: clientID, ClientSecret: clientSecret, TokenKey: tokenKey})
	if err != nil {
		s.Log.Error("building blueprint", "err", err)
		fail(http.StatusInternalServerError, "Couldn't build the blueprint because of a server error.")
		return
	}
	issuer := f.AKURL + "/application/o/" + authentik.AppSlug + "/"
	if err := s.saveGeneratedDraft(r, f.AKURL, issuer, clientID, clientSecret, tokenKey, nil, "oidc.blueprint_generated",
		map[string]any{"authentik": f.AKURL}); err != nil {
		s.Log.Error("saving OIDC draft for blueprint", "err", err)
		fail(http.StatusInternalServerError, "Couldn't save the draft because of a server error.")
		return
	}
	s.Log.Info("Authentik blueprint generated", "authentik", f.AKURL)
	h := w.Header()
	h.Set("Content-Type", "application/yaml; charset=utf-8")
	h.Set("Content-Disposition", `attachment; filename="hearthport-authentik.yaml"`)
	h.Set("Cache-Control", "no-store")
	w.Write(b)
}
