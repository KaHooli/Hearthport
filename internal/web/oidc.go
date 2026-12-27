package web

import (
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/kahooli/hearthport/internal/auth"
	"github.com/kahooli/hearthport/internal/store"
)

// actor names a session's user in the audit log.
func actor(s *auth.Session) string {
	if s == nil {
		return "anonymous"
	}
	if s.Kind == store.SessionOIDC {
		return "oidc:" + s.Data.Username
	}
	return s.Kind + ":" + s.Subject
}

// oidcStart begins a normal sign-in with the confirmed config.
func (s *Server) oidcStart(w http.ResponseWriter, r *http.Request) {
	m, err := s.methods(r)
	if err != nil {
		s.dbError(w, r, err)
		return
	}
	if !m.OIDC {
		s.errorPage(w, r, http.StatusNotFound, "")
		return
	}
	set, err := s.OIDC.Settings(r.Context(), store.OIDCConfirmed)
	if err != nil {
		s.Log.Error("loading OIDC settings", "err", err)
		s.errorPage(w, r, http.StatusInternalServerError, "")
		return
	}
	u, err := s.OIDC.Begin(r.Context(), w, set, auth.ModeLogin, safeReturnTo(r.URL.Query().Get("return_to")), "")
	if err != nil {
		s.Log.Error("starting OIDC sign-in", "err", err)
		s.errorPage(w, r, http.StatusServiceUnavailable, "Hearthport couldn't reach Authentik. Try again in a moment.")
		return
	}
	http.Redirect(w, r, u, http.StatusSeeOther)
}

// testResult is what a test stores in oidc_configs.test_result_json and the
// auth page shows (§4.2 step 4).
type testResult struct {
	Passed     bool          `json:"passed"`
	Checks     []auth.Check  `json:"checks"`
	Identity   auth.Identity `json:"identity"`
	Role       string        `json:"role"`
	AppCount   int           `json:"app_count"`
	ClaimNames []string      `json:"claim_names"`
	Error      string        `json:"error,omitempty"`
	At         time.Time     `json:"at"`
	By         string        `json:"by"`
}

// oidcCallback completes a sign-in or an admin's test.
func (s *Server) oidcCallback(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	cb, err := s.OIDC.Complete(ctx, w, r)
	if err != nil {
		var ce *auth.CallbackError
		if !errors.As(err, &ce) {
			s.Log.Error("OIDC callback", "err", err)
			s.errorPage(w, r, http.StatusInternalServerError, "")
			return
		}
		s.Log.Warn("OIDC sign-in failed", "mode", ce.Mode, "err", err)
		if ce.Mode == auth.ModeTest {
			if sess := sessionFrom(r); sess.IsAdmin() && sess.ID == ce.Bind {
				s.recordTest(w, r, sess, &testResult{Error: ce.Message})
				return
			}
		}
		s.errorPage(w, r, http.StatusBadRequest, ce.Message)
		return
	}
	if cb.Mode == auth.ModeTest {
		sess := sessionFrom(r)
		if !sess.IsAdmin() || sess.ID != cb.Bind {
			s.errorPage(w, r, http.StatusForbidden, "This test was started in another session. Start it again from Admin → Authentication.")
			return
		}
		s.recordTest(w, r, sess, &testResult{Passed: cb.Passed(), Checks: cb.Checks, Identity: cb.Identity,
			Role: cb.Role, AppCount: cb.AppCount, ClaimNames: cb.ClaimNames})
		return
	}

	m, err := s.methods(r)
	if err != nil {
		s.dbError(w, r, err)
		return
	}
	if !m.OIDC {
		s.errorPage(w, r, http.StatusNotFound, "")
		return
	}
	id := cb.Identity
	if !cb.HasAccess {
		if cb.AccessError != "" {
			s.Log.Error("OIDC access check couldn't run", "user", id.Username, "reason", cb.AccessError)
			s.errorPage(w, r, http.StatusServiceUnavailable, "Hearthport couldn't check your access with Authentik. Try again later, or tell your admin.")
			return
		}
		s.auditLog(r, "oidc:"+id.Username, "oidc.login_denied", map[string]any{"sub": id.Sub})
		s.Log.Warn("OIDC user has no access to the Hearthport application", "user", id.Username)
		s.errorPage(w, r, http.StatusForbidden, "You don't have access to Hearthport. Ask whoever runs it to give you access in Authentik.")
		return
	}
	groups, _ := json.Marshal(id.Groups)
	now := time.Now()
	if err := s.Store.UpsertUser(ctx, store.User{Sub: id.Sub, Username: id.Username, DisplayName: id.DisplayName,
		Email: id.Email, AKPK: id.AKPK, GroupsJSON: string(groups), LastLoginAt: now, CreatedAt: now}); err != nil {
		s.Log.Error("saving user", "err", err)
		s.errorPage(w, r, http.StatusInternalServerError, "Sign-in failed because of a server error. Try again.")
		return
	}
	oldID := ""
	if prev := sessionFrom(r); prev != nil {
		oldID = prev.ID
	}
	display := id.DisplayName
	if display == "" {
		display = id.Username
	}
	_, err = s.Sessions.Start(ctx, w, oldID, store.SessionOIDC, id.Sub, auth.SessionData{
		Username: id.Username, DisplayName: display, Role: cb.Role,
		Email: id.Email, Groups: id.Groups, AKPK: id.AKPK, IDToken: cb.IDToken,
	})
	if err != nil {
		s.Log.Error("starting session", "err", err)
		s.errorPage(w, r, http.StatusInternalServerError, "Sign-in failed because of a server error. Try again.")
		return
	}
	s.Discovery.Seed(id.Sub, cb.Apps, cb.Settings)
	s.auditLog(r, "oidc:"+id.Username, "oidc.login", map[string]any{"sub": id.Sub, "role": cb.Role})
	http.Redirect(w, r, safeReturnTo(cb.ReturnTo), http.StatusSeeOther)
}

func (s *Server) recordTest(w http.ResponseWriter, r *http.Request, sess *auth.Session, res *testResult) {
	ctx := r.Context()
	draft, err := s.Store.GetOIDCConfig(ctx, store.OIDCDraft)
	if err != nil {
		s.errorPage(w, r, http.StatusConflict, "There is no draft to test any more.")
		return
	}
	res.At, res.By = time.Now(), actor(sess)
	raw, _ := json.Marshal(res)
	var testedAt *time.Time
	if res.Passed {
		testedAt = &res.At
	}
	if err := s.Store.RecordOIDCTest(ctx, draft.ID, string(raw), testedAt, res.By); err != nil {
		s.Log.Error("recording OIDC test", "err", err)
		s.errorPage(w, r, http.StatusInternalServerError, "")
		return
	}
	s.OIDC.Invalidate()
	s.auditLog(r, res.By, "oidc.tested", map[string]any{"passed": res.Passed, "config_id": draft.ID})
	http.Redirect(w, r, "/admin/auth#test", http.StatusSeeOther)
}

func (s *Server) dbError(w http.ResponseWriter, r *http.Request, err error) {
	s.Log.Error("reading OIDC config", "err", err)
	s.errorPage(w, r, http.StatusServiceUnavailable, "Hearthport can't reach its database right now.")
}
