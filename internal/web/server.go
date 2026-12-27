// Package web is Hearthport's HTTP layer: routing, middleware, templates and
// handlers. Every page is rendered on the server (PLAN.md §2).
package web

import (
	"bytes"
	"context"
	"errors"
	"html/template"
	"log/slog"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/kahooli/hearthport/internal/auth"
	"github.com/kahooli/hearthport/internal/catalog"
	"github.com/kahooli/hearthport/internal/config"
	"github.com/kahooli/hearthport/internal/discovery"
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
	// Discovery lists each user's Authentik apps (§5). New builds one from
	// OIDC and Config when it is nil.
	Discovery *discovery.Service
	Log       *slog.Logger
	Version   string

	assets     *assets
	templates  map[string]*template.Template
	brandCache *brandCache
	icons      *iconCache
	catCache   *catalogCache
}

// pages are the templates rendered on their own; each includes layout.html.
var pages = []string{"login", "password", "home", "account", "error", "admin", "admin_auth", "admin_branding",
	"admin_catalog", "admin_service"}

// New builds a Server and parses its templates.
func New(s Server) (*Server, error) {
	srv := &s
	if srv.Log == nil {
		srv.Log = slog.Default()
	}
	if srv.Discovery == nil {
		srv.Discovery = &discovery.Service{OIDC: srv.OIDC, TTL: srv.Config.AppCacheTTL, MaxAge: srv.Config.SessionTTL, Log: srv.Log}
	}
	srv.assets = newAssets()
	srv.brandCache = &brandCache{}
	srv.icons = &iconCache{}
	srv.catCache = &catalogCache{}
	funcs := template.FuncMap{"asset": srv.assets.url, "fmtTime": fmtTime, "icon": builtinIcon, "md": renderMarkdown,
		"kindIcon": catalog.KindIcon, "platform": catalog.PlatformLabel, "newServiceURL": newServiceURL,
		"dict": dict}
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
			r.Use(s.requireSession, s.requireAccess)
			r.Get("/", s.home)
			r.Get("/img/app/{slug}", s.appIcon)
			r.Get("/img/service/{id}", s.serviceIcon)
		})
		r.Route("/admin", func(r chi.Router) {
			r.Use(s.requireSession, s.requireAccess, s.requireAdmin)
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
			r.Get("/catalog", s.catalogServices)
			r.Get("/catalog/services/new", s.newService)
			r.Post("/catalog/services", s.saveService)
			r.Get("/catalog/services/{id}", s.editService)
			r.Post("/catalog/services/{id}", s.saveService)
			r.Post("/catalog/services/{id}/delete", s.deleteService)
			r.Get("/catalog/categories", s.catalogCategories)
			r.Post("/catalog/categories", s.saveCategory)
			r.Post("/catalog/categories/{id}", s.saveCategory)
			r.Post("/catalog/categories/{id}/delete", s.deleteCategory)
			r.Post("/catalog/categories/{id}/move", s.moveCategory)
			r.Post("/catalog/sections", s.saveSection)
			r.Post("/catalog/sections/{id}", s.saveSection)
			r.Post("/catalog/sections/{id}/delete", s.deleteSection)
			r.Post("/catalog/sections/{id}/move", s.moveSection)
			r.Post("/catalog/placements/move", s.movePlacement)
			r.Post("/catalog/template", s.applyTemplate)
			r.Get("/catalog/unplaced", s.catalogUnplaced)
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

// dict builds a map for passing several values to a sub-template.
func dict(kv ...any) (map[string]any, error) {
	if len(kv)%2 != 0 {
		return nil, errors.New("dict needs key/value pairs")
	}
	m := make(map[string]any, len(kv)/2)
	for i := 0; i < len(kv); i += 2 {
		k, ok := kv[i].(string)
		if !ok {
			return nil, errors.New("dict keys must be strings")
		}
		m[k] = kv[i+1]
	}
	return m, nil
}
