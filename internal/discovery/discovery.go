// Package discovery finds the Authentik applications each user may open
// (PLAN.md §5) and keeps a short per-user cache of them, with a stale
// fallback when Authentik can't be reached. It never shows a user apps
// Authentik didn't list for them.
package discovery

import (
	"context"
	"errors"
	"log/slog"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/kahooli/hearthport/internal/auth"
	"github.com/kahooli/hearthport/internal/authentik"
	"github.com/kahooli/hearthport/internal/store"
)

// ErrNotConfigured means there is no confirmed OIDC config with an Authentik
// API token, so no app list can be fetched.
var ErrNotConfigured = errors.New("app discovery isn't set up: no confirmed Authentik config with an API token")

// App is an Authentik application as the portal shows it.
type App struct {
	Slug        string
	Name        string
	Group       string
	Description string
	Publisher   string
	LaunchURL   string
	// IconURL is an absolute http(s) URL, or empty. Browsers never load it
	// directly: the portal serves it through its icon proxy.
	IconURL string
	NewTab  bool
}

// Result is one user's app list.
type Result struct {
	// Apps are the apps to show: Hearthport itself, hidden apps and apps
	// without a launch URL are left out.
	Apps []App
	// HasAccess is false when Hearthport's own app was missing (§4.5).
	HasAccess bool
	FetchedAt time.Time
	// Stale is set when Authentik couldn't be reached and this is the last
	// list it gave.
	Stale bool
}

// Service fetches and caches app lists.
type Service struct {
	OIDC *auth.OIDC
	// TTL is how long a list is used before asking Authentik again.
	TTL time.Duration
	// MaxAge is how long an unused entry is kept (normally the session
	// lifetime); older entries are dropped.
	MaxAge time.Duration
	// RetryAfter is how long to wait before asking a failing Authentik
	// again, serving the stale list meanwhile. Defaults to 10s.
	RetryAfter time.Duration
	Now        func() time.Time
	Log        *slog.Logger

	// fetch replaces the Authentik call in tests.
	fetch func(ctx context.Context, pk int64) ([]authentik.App, *auth.OIDCSettings, error)

	mu    sync.Mutex
	cache map[string]*entry
	sf    singleflight.Group
}

type entry struct {
	res      Result
	failedAt time.Time
	usedAt   time.Time
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Service) log() *slog.Logger {
	if s.Log != nil {
		return s.Log
	}
	return slog.Default()
}

func (s *Service) retryAfter() time.Duration {
	if s.RetryAfter > 0 {
		return s.RetryAfter
	}
	return 10 * time.Second
}

// Apps returns the user's app list, from the cache when it is younger than
// the TTL (or always when refresh is set, the "refresh" button). When
// Authentik fails it returns the cached list marked Stale; with no cached
// list it returns the error.
func (s *Service) Apps(ctx context.Context, sub string, pk int64, refresh bool) (Result, error) {
	now := s.now()
	s.mu.Lock()
	e := s.cache[sub]
	if e != nil {
		e.usedAt = now
		fresh := now.Sub(e.res.FetchedAt) < s.TTL
		backingOff := !e.failedAt.IsZero() && now.Sub(e.failedAt) < s.retryAfter()
		if (fresh && !refresh) || backingOff {
			res := e.res
			res.Stale = !e.failedAt.IsZero()
			s.mu.Unlock()
			return res, nil
		}
	}
	s.mu.Unlock()

	v, err, _ := s.sf.Do(sub, func() (any, error) {
		// Detached from the request, so one cancelled request doesn't fail
		// the others waiting on this fetch.
		fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer cancel()
		return s.load(fctx, pk)
	})
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cache == nil {
		s.cache = map[string]*entry{}
	}
	e = s.cache[sub]
	if err != nil {
		if e == nil {
			return Result{}, err
		}
		if e.failedAt.IsZero() {
			s.log().Warn("Authentik app list failed; showing the cached list", "err", err)
		}
		e.failedAt, e.usedAt = now, now
		res := e.res
		res.Stale = true
		return res, nil
	}
	res := v.(Result)
	s.cache[sub] = &entry{res: res, usedAt: now}
	s.sweepLocked(now)
	return res, nil
}

// Seed stores the list the OIDC callback already fetched (§4.5), so the
// first page after sign-in doesn't ask Authentik again.
func (s *Service) Seed(sub string, apps []authentik.App, settings *auth.OIDCSettings) {
	now := s.now()
	res := normalise(apps, settings, now)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cache == nil {
		s.cache = map[string]*entry{}
	}
	s.cache[sub] = &entry{res: res, usedAt: now}
}

// Forget drops a user's cached list (sign-out, revoked access).
func (s *Service) Forget(sub string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.cache, sub)
}

// Known returns every app in any cached list, by name. The catalog admin
// uses it to offer Authentik apps that aren't in the catalog yet.
func (s *Service) Known() []App {
	s.mu.Lock()
	seen := map[string]App{}
	for _, e := range s.cache {
		for _, a := range e.res.Apps {
			seen[a.Slug] = a
		}
	}
	s.mu.Unlock()
	out := make([]App, 0, len(seen))
	for _, a := range seen {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool {
		if !strings.EqualFold(out[i].Name, out[j].Name) {
			return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
		}
		return out[i].Slug < out[j].Slug
	})
	return out
}

// sweepLocked drops entries nobody has used for MaxAge.
func (s *Service) sweepLocked(now time.Time) {
	if s.MaxAge <= 0 {
		return
	}
	for sub, e := range s.cache {
		if now.Sub(e.usedAt) > s.MaxAge {
			delete(s.cache, sub)
		}
	}
}

func (s *Service) load(ctx context.Context, pk int64) (Result, error) {
	fetch := s.fetch
	if fetch == nil {
		fetch = s.fetchAuthentik
	}
	apps, settings, err := fetch(ctx, pk)
	if err != nil {
		return Result{}, err
	}
	return normalise(apps, settings, s.now()), nil
}

func (s *Service) fetchAuthentik(ctx context.Context, pk int64) ([]authentik.App, *auth.OIDCSettings, error) {
	settings, err := s.OIDC.Settings(ctx, store.OIDCConfirmed)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil, ErrNotConfigured
	}
	if err != nil {
		return nil, nil, err
	}
	if settings.AKBaseURL == "" || settings.AKToken == "" {
		return nil, nil, ErrNotConfigured
	}
	apps, err := authentik.New(settings.AKBaseURL, settings.AKToken, s.OIDC.HTTP).AppsForUser(ctx, pk)
	if err != nil {
		return nil, nil, err
	}
	return apps, settings, nil
}

// normalise applies §5's rules: Hearthport's own app only decides access;
// hidden apps and apps without a launch URL aren't shown; icons become
// absolute http(s) URLs.
func normalise(apps []authentik.App, settings *auth.OIDCSettings, now time.Time) Result {
	res := Result{FetchedAt: now}
	var base *url.URL
	slug := ""
	if settings != nil {
		slug = settings.AKAppSlug
		base, _ = url.Parse(strings.TrimRight(settings.AKBaseURL, "/") + "/")
	}
	for _, a := range apps {
		if a.Slug == slug && slug != "" {
			res.HasAccess = true
			continue
		}
		launch := httpURL(nil, a.LaunchURL)
		if a.MetaHide || launch == "" {
			continue
		}
		icon := a.MetaIconURL
		if icon == "" {
			icon = a.MetaIcon
		}
		res.Apps = append(res.Apps, App{
			Slug: a.Slug, Name: a.Name, Group: a.Group, Description: a.MetaDesc, Publisher: a.MetaPub,
			LaunchURL: launch, IconURL: httpURL(base, icon), NewTab: a.OpenInNewTab,
		})
	}
	sort.SliceStable(res.Apps, func(i, j int) bool {
		return strings.ToLower(res.Apps[i].Name) < strings.ToLower(res.Apps[j].Name)
	})
	return res
}

// httpURL resolves ref against base (if given) and returns it only when the
// result is an absolute http(s) URL.
func httpURL(base *url.URL, ref string) string {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return ""
	}
	u, err := url.Parse(ref)
	if err != nil {
		return ""
	}
	if base != nil && !u.IsAbs() {
		u = base.ResolveReference(u)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return ""
	}
	return u.String()
}
