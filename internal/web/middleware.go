package web

import (
	"context"
	"net/http"
	"runtime/debug"
	"strings"
	"time"

	"github.com/kahooli/hearthport/internal/auth"
	"github.com/kahooli/hearthport/internal/discovery"
	"github.com/kahooli/hearthport/internal/store"
)

type ctxKey int

const sessionKey ctxKey = iota

func sessionFrom(r *http.Request) *auth.Session {
	s, _ := r.Context().Value(sessionKey).(*auth.Session)
	return s
}

func (s *Server) recoverer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if v := recover(); v != nil {
				if v == http.ErrAbortHandler {
					panic(v)
				}
				s.Log.Error("panic serving request", "path", r.URL.Path, "panic", v, "stack", string(debug.Stack()))
				http.Error(w, "internal error", http.StatusInternalServerError)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// securityHeaders sets the §9 headers. The CSP allows no inline scripts or
// styles, and nothing from other origins.
func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		// Browsers apply form-action to the redirect after a form POST too,
		// so signing out (to Authentik's end-session page) and starting a
		// test need the provider's origin.
		formAction := "'self'"
		if s.OIDC != nil {
			for _, o := range s.OIDC.FormActionOrigins(r.Context()) {
				formAction += " " + o
			}
		}
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "+
			"object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action "+formAction)
		h.Set("X-Frame-Options", "DENY")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), interest-cohort=()")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		if s.Config.SecureCookies() {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		next.ServeHTTP(w, r)
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

func (s *Server) logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" || r.URL.Path == "/readyz" {
			next.ServeHTTP(w, r)
			return
		}
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		s.Log.Debug("request", "method", r.Method, "path", r.URL.Path, "status", rec.status,
			"duration", time.Since(start).Round(time.Millisecond), "ip", clientIP(r, s.Config.TrustedProxies).String())
	})
}

func (s *Server) loadSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sess, err := s.Sessions.Load(w, r)
		if err != nil {
			s.Log.Error("loading session", "err", err)
			s.errorPage(w, r, http.StatusServiceUnavailable, "Hearthport can't reach its database right now.")
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), sessionKey, sess)))
	})
}

func isUnsafe(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return false
	}
	return true
}

// checkCSRF rejects state-changing requests without a valid token (§9).
func (s *Server) checkCSRF(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isUnsafe(r.Method) {
			limit := int64(64 << 10)
			if r.URL.Path == "/admin/branding" || strings.HasPrefix(r.URL.Path, "/admin/catalog/services") {
				limit = 2*maxLogoBytes + 64<<10 // the logo or icon uploads
			}
			r.Body = http.MaxBytesReader(w, r.Body, limit)
			host := ""
			if s.Config.BaseURL != nil {
				host = s.Config.BaseURL.Host
			}
			if !s.CSRF.Valid(r, sessionFrom(r), host) {
				s.Log.Warn("rejected request with a missing or invalid CSRF token", "path", r.URL.Path,
					"ip", clientIP(r, s.Config.TrustedProxies).String())
				s.errorPage(w, r, http.StatusForbidden, "This form expired or came from another site. Go back, reload the page and try again.")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// passwordChangeAllowed are the only routes a session signed in with a
// generated password may use (§4.1).
func passwordChangeAllowed(p string) bool {
	return p == "/admin/account/password" || p == "/logout" || p == "/login"
}

func wantsFragment(r *http.Request) bool {
	return r.Header.Get("HX-Request") == "true" || strings.Contains(r.Header.Get("Accept"), "application/json")
}

func (s *Server) passwordChangeGate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if sess := sessionFrom(r); sess != nil && sess.Data.PasswordChangeRequired && !passwordChangeAllowed(r.URL.Path) {
			if wantsFragment(r) {
				http.Error(w, "password change required", http.StatusForbidden)
				return
			}
			http.Redirect(w, r, "/admin/account/password", http.StatusSeeOther)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) requireSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if sessionFrom(r) == nil {
			if wantsFragment(r) || isUnsafe(r.Method) {
				http.Error(w, "sign in required", http.StatusUnauthorized)
				return
			}
			target := "/login"
			if p := r.URL.RequestURI(); p != "/" {
				target += "?return_to=" + urlQueryEscape(p)
			}
			http.Redirect(w, r, target, http.StatusSeeOther)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) requireAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !sessionFrom(r).IsAdmin() {
			s.errorPage(w, r, http.StatusForbidden, "This page is for Hearthport admins.")
			return
		}
		next.ServeHTTP(w, r)
	})
}

type appsKey struct{}

// appsState is the signed-in user's Authentik app list, as requireAccess
// found it. Err is set when there was no list at all (local sessions,
// Authentik unreachable with nothing cached).
type appsState struct {
	Result discovery.Result
	Err    error
	Local  bool
}

func appsFrom(r *http.Request) *appsState {
	if a, ok := r.Context().Value(appsKey{}).(*appsState); ok {
		return a
	}
	return &appsState{Err: discovery.ErrNotConfigured}
}

// requireAccess re-checks an OIDC user's access on each page (§4.5): when a
// fresh app list from Authentik no longer has Hearthport's own app, the
// session ends. A stale list, or no list because Authentik is down, never
// ends a session.
func (s *Server) requireAccess(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sess := sessionFrom(r)
		st := &appsState{}
		switch {
		case sess.Kind != store.SessionOIDC:
			st.Local, st.Err = true, discovery.ErrNotConfigured
		case sess.Data.AKPK == nil:
			st.Err = discovery.ErrNotConfigured
		default:
			refresh := r.Method == http.MethodGet && r.URL.Query().Get("refresh") == "1"
			st.Result, st.Err = s.Discovery.Apps(r.Context(), sess.Subject, *sess.Data.AKPK, refresh)
			if st.Err == nil && !st.Result.Stale && !st.Result.HasAccess {
				s.revoke(w, r, sess)
				return
			}
			if st.Err != nil {
				s.Log.Warn("couldn't list the user's Authentik apps", "user", sess.Data.Username, "err", st.Err)
			}
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), appsKey{}, st)))
	})
}

// revoke ends a session whose user lost access in Authentik.
func (s *Server) revoke(w http.ResponseWriter, r *http.Request, sess *auth.Session) {
	if err := s.Sessions.Destroy(r.Context(), w, sess); err != nil {
		s.Log.Error("deleting session", "err", err)
	}
	s.Discovery.Forget(sess.Subject)
	s.auditLog(r, actor(sess), "oidc.access_revoked", map[string]any{"sub": sess.Subject})
	s.Log.Warn("user no longer has access to Hearthport in Authentik; session ended", "user", sess.Data.Username)
	if wantsFragment(r) || isUnsafe(r.Method) {
		http.Error(w, "your access to Hearthport has been removed", http.StatusUnauthorized)
		return
	}
	http.Redirect(w, r, "/login?revoked=1", http.StatusSeeOther)
}
