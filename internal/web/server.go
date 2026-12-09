// Package web is Hearthport's HTTP layer: routing, middleware, templates and
// handlers. Every page is rendered on the server (PLAN.md §2).
package web

import (
	"bytes"
	"context"
	"html/template"
	"log/slog"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/kahooli/hearthport/internal/auth"
	"github.com/kahooli/hearthport/internal/config"
	"github.com/kahooli/hearthport/internal/store"
)

// Server holds the handlers' dependencies.
type Server struct {
	Config   *config.Config
	Store    store.Store
	Sessions *auth.Sessions
	CSRF     *auth.CSRF
	Limiter  *auth.Limiter
	OIDC     *auth.OIDC
	Log      *slog.Logger
	Version  string

	assets     *assets
	templates  map[string]*template.Template
	brandCache *brandCache
}

// pages are the templates rendered on their own; each includes layout.html.
var pages = []string{"login", "password", "home", "account", "error", "admin", "admin_auth", "admin_branding"}

// New builds a Server and parses its templates.
func New(s Server) (*Server, error) {
	srv := &s
	if srv.Log == nil {
		srv.Log = slog.Default()
	}
	srv.assets = newAssets()
	srv.brandCache = &brandCache{}
	funcs := template.FuncMap{"asset": srv.assets.url, "fmtTime": fmtTime}
	srv.templates = map[string]*template.Template{}
	for _, p := range pages {
		t, err := template.New(p+".html").Funcs(funcs).ParseFS(templateFS, "templates/layout.html", "templates/"+p+".html")
		if err != nil {
			return nil, err
		}
		srv.templates[p] = t
	}
	return srv, nil
}

// Handler returns the router.
func (s *Server) Handler() http.Handler {
	r := chi.NewRouter()
	r.Use(s.recoverer, s.securityHeaders, s.logRequests)
	r.NotFound(func(w http.ResponseWriter, r *http.Request) { s.errorPage(w, r, http.StatusNotFound, "") })
	r.MethodNotAllowed(func(w http.ResponseWriter, r *http.Request) {
		s.errorPage(w, r, http.StatusMethodNotAllowed, "")
	})

	r.Get("/healthz", s.healthz)
	r.Get("/readyz", s.readyz)
	r.Handle("/static/*", s.assets.handler())
	r.Get("/favicon.ico", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, s.assets.url("brand/favicon.ico"), http.StatusMovedPermanently)
	})
	r.Get("/branding/logo/{id}", s.serveUpload(uploadLogo))
	r.Get("/branding/icon/{id}", s.serveUpload(uploadSSOIcon))
	r.Get("/branding/theme.css", s.serveTheme)

	r.Group(func(r chi.Router) {
		r.Use(s.loadSession, s.checkCSRF, s.passwordChangeGate)
		r.Get("/login", s.loginPage)
		r.Post("/auth/local", s.localLogin)
		r.Get("/auth/oidc/start", s.oidcStart)
		r.Get(auth.CallbackPath, s.oidcCallback)
		r.Post("/logout", s.logout)

		r.Group(func(r chi.Router) {
			r.Use(s.requireSession)
			r.Get("/", s.home)
		})
		r.Route("/admin", func(r chi.Router) {
			r.Use(s.requireSession, s.requireAdmin)
			r.Get("/", s.adminStatus)
			r.Get("/branding", s.brandingPage)
			r.Post("/branding", s.saveBranding)
			r.Get("/auth", s.authPage)
			r.Post("/auth", s.saveAuth)
			r.Post("/auth/setup", s.runSetup)
			r.Post("/auth/blueprint", s.downloadBlueprint)
			r.Post("/auth/test", s.startTest)
			r.Post("/auth/confirm", s.confirmAuth)
			r.Post("/auth/discard", s.discardAuth)
			r.Get("/account", s.accountPage)
			r.Get("/account/password", s.passwordPage)
			r.Post("/account/password", s.changePassword)
		})
	})
	return r
}

func (s *Server) healthz(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Write([]byte("ok\n"))
}

// readyz checks the database is reachable (§6).
func (s *Server) readyz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if err := s.Store.Ping(ctx); err != nil {
		s.Log.Warn("readiness check failed", "err", err)
		w.WriteHeader(http.StatusServiceUnavailable)
		w.Write([]byte("database unreachable\n"))
		return
	}
	w.Write([]byte("ok\n"))
}

// render executes a page into a buffer first, so a template error becomes a
// clean 500 instead of half a page.
func (s *Server) render(w http.ResponseWriter, r *http.Request, status int, page string, data map[string]any) {
	if data == nil {
		data = map[string]any{}
	}
	sess := sessionFrom(r)
	data["Session"] = sess
	data["Brand"] = s.brand(r.Context())
	if sess.IsAdmin() && s.Config.EnableLocalLogin {
		if ok, err := s.OIDC.Confirmed(r.Context()); err == nil && ok {
			data["OverrideBanner"] = true
		}
	}
	if _, ok := data["CSRF"]; !ok {
		data["CSRF"] = s.CSRF.Token(w, r, sess)
	}
	var buf bytes.Buffer
	if err := s.templates[page].Execute(&buf, data); err != nil {
		s.Log.Error("rendering template", "page", page, "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	w.Write(buf.Bytes())
}

func fmtTime(t any) string {
	switch v := t.(type) {
	case time.Time:
		return v.Local().Format("2 Jan 2006 15:04 MST")
	case *time.Time:
		if v != nil {
			return v.Local().Format("2 Jan 2006 15:04 MST")
		}
	}
	return ""
}

func (s *Server) errorPage(w http.ResponseWriter, r *http.Request, status int, msg string) {
	s.render(w, r, status, "error", map[string]any{
		"Title": http.StatusText(status), "Status": status, "StatusText": http.StatusText(status), "Error": msg,
	})
}
