package web

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/kahooli/hearthport/internal/auth"
	"github.com/kahooli/hearthport/internal/crypto"
	"github.com/kahooli/hearthport/internal/store"
)

func urlQueryEscape(s string) string { return url.QueryEscape(s) }

// safeReturnTo only allows a local path, never another site (§9 open
// redirect protection).
func safeReturnTo(p string) string {
	if p == "" || !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || strings.HasPrefix(p, "/\\") ||
		strings.ContainsAny(p, "\r\n") || strings.HasPrefix(p, "/logout") {
		return "/"
	}
	return p
}

// methods are the login methods on offer (§4.3), from the confirmed config.
func (s *Server) methods(r *http.Request) (auth.LoginMethods, error) {
	ok, err := s.OIDC.Confirmed(r.Context())
	if err != nil {
		return auth.LoginMethods{}, err
	}
	return auth.Methods(ok, s.Config.EnableLocalLogin), nil
}

func (s *Server) loginPage(w http.ResponseWriter, r *http.Request) {
	if sessionFrom(r) != nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	m, err := s.methods(r)
	if err != nil {
		s.dbError(w, r, err)
		return
	}
	data := map[string]any{"Title": "Sign in", "Methods": m, "ReturnTo": safeReturnTo(r.URL.Query().Get("return_to"))}
	switch {
	case r.URL.Query().Get("signed_out") == "1":
		data["Notice"] = "You have signed out."
	case r.URL.Query().Get("revoked") == "1":
		data["Notice"] = "You were signed out because your access to Hearthport was removed."
	}
	s.render(w, r, http.StatusOK, "login", data)
}

func (s *Server) auditLog(r *http.Request, actor, action string, detail map[string]any) {
	if detail == nil {
		detail = map[string]any{}
	}
	detail["ip"] = clientIP(r, s.Config.TrustedProxies).String()
	b, _ := json.Marshal(detail)
	if err := s.Store.AddAudit(r.Context(), store.AuditEntry{At: time.Now(), Actor: actor, Action: action, Detail: string(b)}); err != nil {
		s.Log.Error("writing audit log", "action", action, "err", err)
	}
}

// localLogin handles POST /auth/local. It is a 404 whenever local login is
// off, so the server enforces §4.3 rather than just hiding the form.
func (s *Server) localLogin(w http.ResponseWriter, r *http.Request) {
	m, err := s.methods(r)
	if err != nil {
		s.dbError(w, r, err)
		return
	}
	if !m.Local {
		s.errorPage(w, r, http.StatusNotFound, "")
		return
	}
	username := strings.TrimSpace(r.PostFormValue("username"))
	password := r.PostFormValue("password")
	returnTo := safeReturnTo(r.PostFormValue("return_to"))
	ip := clientIP(r, s.Config.TrustedProxies).String()
	keys := []string{"ip:" + ip, "user:" + strings.ToLower(username)}
	fail := func(status int, msg string) {
		s.render(w, r, status, "login", map[string]any{"Title": "Sign in", "Methods": m,
			"Error": msg, "Username": username, "ReturnTo": returnTo})
	}

	if ok, wait := s.Limiter.Allow(keys...); !ok {
		w.Header().Set("Retry-After", fmt.Sprint(int(wait.Seconds()+1)))
		fail(http.StatusTooManyRequests, fmt.Sprintf("Too many failed sign-in attempts. Try again in %s.", roundUp(wait)))
		return
	}
	u, err := auth.VerifyLocal(r.Context(), s.Store, username, password)
	if errors.Is(err, auth.ErrBadCredentials) {
		s.Limiter.Fail(keys...)
		s.auditLog(r, "anonymous", "local.login_failed", map[string]any{"username": truncate(username, 64)})
		s.Log.Warn("failed local login", "username", truncate(username, 64), "ip", ip)
		fail(http.StatusUnauthorized, "Wrong username or password.")
		return
	}
	if err != nil {
		s.Log.Error("local login", "err", err)
		fail(http.StatusInternalServerError, "Sign-in failed because of a server error. Try again.")
		return
	}
	s.Limiter.Succeed(keys...)

	oldID := ""
	if prev := sessionFrom(r); prev != nil {
		oldID = prev.ID
	}
	_, err = s.Sessions.Start(r.Context(), w, oldID, store.SessionLocal, u.Username, auth.SessionData{
		Username: u.Username, DisplayName: u.Username, Role: auth.RoleAdmin, PasswordChangeRequired: u.MustChange,
	})
	if err != nil {
		s.Log.Error("starting session", "err", err)
		fail(http.StatusInternalServerError, "Sign-in failed because of a server error. Try again.")
		return
	}
	s.auditLog(r, "local:"+u.Username, "local.login", map[string]any{"password_change_required": u.MustChange})
	if u.MustChange {
		returnTo = "/admin/account/password"
	}
	http.Redirect(w, r, returnTo, http.StatusSeeOther)
}

// logout ends the local session, then for OIDC sessions sends the browser
// to Authentik's end_session_endpoint (RP-initiated logout, §4.4).
func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	target := "/login?signed_out=1"
	if sess != nil && sess.Kind == store.SessionOIDC {
		if u := s.OIDC.EndSessionURL(r.Context(), sess.Data.IDToken); u != "" {
			target = u
		}
	}
	if err := s.Sessions.Destroy(r.Context(), w, sess); err != nil {
		s.Log.Error("deleting session", "err", err)
	}
	if sess != nil {
		s.Discovery.Forget(sess.Subject)
		s.auditLog(r, actor(sess), "logout", nil)
	}
	// Clear-Site-Data keeps nothing personal on a shared device (§5.4).
	w.Header().Set("Clear-Site-Data", `"cache", "storage"`)
	http.Redirect(w, r, target, http.StatusSeeOther)
}

func (s *Server) home(w http.ResponseWriter, r *http.Request) {
	data := map[string]any{"Title": "Home"}
	if r.URL.Query().Get("password") == "changed" {
		data["Notice"] = "Your password has been changed."
	}
	s.render(w, r, http.StatusOK, "home", data)
}

// localUser returns the signed-in local admin, or writes an error page.
func (s *Server) localUser(w http.ResponseWriter, r *http.Request) (*store.LocalUser, bool) {
	sess := sessionFrom(r)
	if sess.Kind != store.SessionLocal {
		s.errorPage(w, r, http.StatusNotFound, "Only the local admin account has a password here. Manage your password in Authentik.")
		return nil, false
	}
	u, err := s.Store.GetLocalUser(r.Context(), sess.Subject)
	if err != nil {
		s.Log.Error("loading local user", "err", err)
		s.errorPage(w, r, http.StatusInternalServerError, "")
		return nil, false
	}
	return u, true
}

func (s *Server) accountPage(w http.ResponseWriter, r *http.Request) {
	u, ok := s.localUser(w, r)
	if !ok {
		return
	}
	s.render(w, r, http.StatusOK, "account", map[string]any{"Title": "Account", "User": u})
}

func (s *Server) passwordPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.localUser(w, r); !ok {
		return
	}
	s.render(w, r, http.StatusOK, "password", map[string]any{"Title": "Change password",
		"Required": sessionFrom(r).Data.PasswordChangeRequired})
}

// changePassword implements the §4.1 change: verify the current password,
// apply the rules, then in one transaction store the hash, clear must_change,
// audit, and rotate the session.
func (s *Server) changePassword(w http.ResponseWriter, r *http.Request) {
	u, ok := s.localUser(w, r)
	if !ok {
		return
	}
	sess := sessionFrom(r)
	current, newPw, confirm := r.PostFormValue("current"), r.PostFormValue("new"), r.PostFormValue("confirm")
	ip := clientIP(r, s.Config.TrustedProxies).String()
	keys := []string{"ip:" + ip, "user:" + u.Username}
	fail := func(status int, msg string) {
		s.render(w, r, status, "password", map[string]any{"Title": "Change password",
			"Required": sess.Data.PasswordChangeRequired, "Error": msg})
	}
	if ok, wait := s.Limiter.Allow(keys...); !ok {
		fail(http.StatusTooManyRequests, fmt.Sprintf("Too many failed attempts. Try again in %s.", roundUp(wait)))
		return
	}
	if _, err := auth.VerifyLocal(r.Context(), s.Store, u.Username, current); err != nil {
		if errors.Is(err, auth.ErrBadCredentials) {
			s.Limiter.Fail(keys...)
			fail(http.StatusUnauthorized, "The current password is wrong.")
			return
		}
		s.Log.Error("verifying password", "err", err)
		fail(http.StatusInternalServerError, "Couldn't change the password because of a server error.")
		return
	}
	s.Limiter.Succeed(keys...)
	var pe *auth.PasswordError
	if err := auth.CheckNewPassword(newPw, confirm, current); errors.As(err, &pe) {
		fail(http.StatusUnprocessableEntity, pe.Msg)
		return
	}
	hash, err := crypto.HashPassword(newPw)
	if err != nil {
		s.Log.Error("hashing password", "err", err)
		fail(http.StatusInternalServerError, "Couldn't change the password because of a server error.")
		return
	}
	data := sess.Data
	data.PasswordChangeRequired = false
	newSess, commit, err := s.Sessions.Prepare(sess.Kind, sess.Subject, data)
	if err != nil {
		s.Log.Error("preparing session", "err", err)
		fail(http.StatusInternalServerError, "Couldn't change the password because of a server error.")
		return
	}
	now := time.Now()
	detail, _ := json.Marshal(map[string]any{"ip": ip, "was_generated": u.MustChange})
	err = s.Store.ChangeLocalPassword(r.Context(), store.PasswordChange{
		UserID: u.ID, PasswordHash: hash, At: now,
		Audit:        store.AuditEntry{At: now, Actor: "local:" + u.Username, Action: "local.password_changed", Detail: string(detail)},
		OldSessionID: sess.ID, NewSession: newSess,
	})
	if err != nil {
		s.Log.Error("changing password", "err", err)
		fail(http.StatusInternalServerError, "Couldn't change the password because of a server error.")
		return
	}
	commit(w)
	s.Log.Info("local admin password changed by user")
	http.Redirect(w, r, "/?password=changed", http.StatusSeeOther)
}

func roundUp(d time.Duration) string {
	if d < time.Minute {
		return fmt.Sprintf("%d seconds", int(d.Seconds())+1)
	}
	m := int(d.Minutes() + 0.999)
	if m == 1 {
		return "1 minute"
	}
	return fmt.Sprintf("%d minutes", m)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
