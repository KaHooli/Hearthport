package web

import (
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/kahooli/hearthport/internal/store"
)

// The icon proxy (§5) lets pages show Authentik and admin-set icons while
// the CSP keeps img-src to 'self'. It only fetches URLs that came from
// server-side data (the user's own app list, a saved service), never from
// the request.

const (
	maxIconBytes  = 1 << 20
	iconCacheTTL  = time.Hour
	iconCacheSize = 512
	uploadService = "service_icon"
)

var errIconFetch = errors.New("icon unavailable")

type icon struct {
	body    []byte
	ctype   string
	fetched time.Time
	failed  bool
}

type iconCache struct {
	mu      sync.Mutex
	entries map[string]*icon
}

// iconAt returns the image at u, from the cache when it is younger than an
// hour. Failures are cached too, so a broken URL isn't fetched each time.
func (s *Server) iconAt(ctx context.Context, u string) (*icon, error) {
	now := time.Now()
	c := s.icons
	c.mu.Lock()
	if e, ok := c.entries[u]; ok && now.Sub(e.fetched) < iconCacheTTL {
		c.mu.Unlock()
		if e.failed {
			return nil, errIconFetch
		}
		return e, nil
	}
	c.mu.Unlock()

	e, err := s.fetchIcon(ctx, u)
	if err != nil {
		s.Log.Debug("fetching icon", "url", u, "err", err)
		e = &icon{failed: true}
	}
	e.fetched = now
	c.mu.Lock()
	if c.entries == nil || len(c.entries) >= iconCacheSize {
		c.entries = map[string]*icon{}
	}
	c.entries[u] = e
	c.mu.Unlock()
	if e.failed {
		return nil, errIconFetch
	}
	return e, nil
}

func (s *Server) fetchIcon(ctx context.Context, u string) (*icon, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil) // #nosec G704 -- u comes from server-side data, never the request
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "image/*")
	res, err := s.OIDC.HTTP.Do(req) // #nosec G704 -- see above
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", res.StatusCode)
	}
	if res.ContentLength > maxIconBytes {
		return nil, errors.New("too large")
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, maxIconBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxIconBytes {
		return nil, errors.New("too large")
	}
	ct, _, _ := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if ct == "" || ct == "application/octet-stream" {
		ct, _, _ = mime.ParseMediaType(http.DetectContentType(body))
	}
	if !strings.HasPrefix(ct, "image/") {
		return nil, fmt.Errorf("not an image: %s", ct)
	}
	return &icon{body: body, ctype: ct}, nil
}

func writeIcon(w http.ResponseWriter, e *icon) {
	h := w.Header()
	h.Set("Content-Type", e.ctype)
	h.Set("Cache-Control", "private, max-age=3600")
	// An SVG opened directly can't run script or reach anything.
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; sandbox")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("X-Content-Type-Options", "nosniff")
	w.Write(e.body)
}

// appIcon serves the icon of an app in the signed-in user's own list.
func (s *Server) appIcon(w http.ResponseWriter, r *http.Request) {
	slug := chi.URLParam(r, "slug")
	for _, a := range appsFrom(r).Result.Apps {
		if a.Slug == slug && a.IconURL != "" {
			if e, err := s.iconAt(r.Context(), a.IconURL); err == nil {
				writeIcon(w, e)
				return
			}
			break
		}
	}
	http.NotFound(w, r)
}

// serviceIcon serves a catalog service's uploaded or linked icon.
func (s *Server) serviceIcon(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	cat, err := s.catalog(r.Context())
	if err != nil {
		s.dbError(w, r, err)
		return
	}
	svc := cat.Service(id)
	switch {
	case svc == nil:
	case svc.IconUploadID != nil:
		r = r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, routeWithID(*svc.IconUploadID)))
		s.serveUploadKind(w, r, uploadService)
		return
	case isHTTPURL(svc.Icon):
		if e, err := s.iconAt(r.Context(), svc.Icon); err == nil {
			writeIcon(w, e)
			return
		}
	}
	http.NotFound(w, r)
}

func routeWithID(id int64) *chi.Context {
	rc := chi.NewRouteContext()
	rc.URLParams.Add("id", strconv.FormatInt(id, 10))
	return rc
}

func isHTTPURL(s string) bool {
	return strings.HasPrefix(s, "https://") || strings.HasPrefix(s, "http://")
}

// catalogCache keeps the catalog in memory. Writes through this instance's
// admin pages clear it; the short lifetime covers writes made through
// another instance sharing the database.
type catalogCache struct {
	mu  sync.Mutex
	cat *store.Catalog
	at  time.Time
}

const catalogCacheTTL = 30 * time.Second

func (s *Server) catalog(ctx context.Context) (*store.Catalog, error) {
	s.catCache.mu.Lock()
	c := s.catCache.cat
	fresh := time.Since(s.catCache.at) < catalogCacheTTL
	s.catCache.mu.Unlock()
	if c != nil && fresh {
		return c, nil
	}
	c, err := s.Store.GetCatalog(ctx)
	if err != nil {
		return nil, err
	}
	s.catCache.mu.Lock()
	s.catCache.cat, s.catCache.at = c, time.Now()
	s.catCache.mu.Unlock()
	return c, nil
}

func (s *Server) invalidateCatalog() {
	s.catCache.mu.Lock()
	s.catCache.cat = nil
	s.catCache.mu.Unlock()
}
