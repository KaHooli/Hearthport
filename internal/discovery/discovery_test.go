package discovery

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kahooli/hearthport/internal/auth"
	"github.com/kahooli/hearthport/internal/authentik"
)

var settings = &auth.OIDCSettings{AKBaseURL: "https://auth.example", AKAppSlug: "hearthport"}

type fake struct {
	mu    sync.Mutex
	apps  []authentik.App
	err   error
	calls atomic.Int32
}

func (f *fake) fetch(_ context.Context, _ int64) ([]authentik.App, *auth.OIDCSettings, error) {
	f.calls.Add(1)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return nil, nil, f.err
	}
	return append([]authentik.App(nil), f.apps...), settings, nil
}

func (f *fake) set(apps []authentik.App, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.apps, f.err = apps, err
}

type clock struct{ t time.Time }

func (c *clock) now() time.Time      { return c.t }
func (c *clock) add(d time.Duration) { c.t = c.t.Add(d) }
func newService(f *fake, c *clock) *Service {
	return &Service{TTL: time.Minute, MaxAge: time.Hour, RetryAfter: 10 * time.Second, Now: c.now, fetch: f.fetch}
}

var base = []authentik.App{
	{Slug: "hearthport", Name: "Hearthport", LaunchURL: "https://portal.example/"},
	{Slug: "plex", Name: "Plex", LaunchURL: "https://plex.example/", MetaIcon: "/media/plex.png", MetaDesc: "Watch", OpenInNewTab: true},
	{Slug: "seerr", Name: "seerr", LaunchURL: "https://seerr.example/", MetaIconURL: "https://cdn.example/seerr.svg"},
	{Slug: "hidden", Name: "Hidden", LaunchURL: "https://hidden.example/", MetaHide: true},
	{Slug: "nolaunch", Name: "No launch"},
	{Slug: "js", Name: "Script", LaunchURL: "javascript:alert(1)"},
	{Slug: "fa", Name: "Font icon", LaunchURL: "https://fa.example/", MetaIcon: "fa://fa-book"},
}

func TestNormalise(t *testing.T) {
	f := &fake{apps: base}
	res, err := newService(f, &clock{t: time.Unix(1000, 0)}).Apps(context.Background(), "u1", 1, false)
	if err != nil {
		t.Fatal(err)
	}
	if !res.HasAccess || res.Stale {
		t.Fatalf("access=%v stale=%v", res.HasAccess, res.Stale)
	}
	var slugs []string
	for _, a := range res.Apps {
		slugs = append(slugs, a.Slug)
	}
	if want := []string{"fa", "plex", "seerr"}; len(slugs) != 3 || slugs[0] != want[0] || slugs[1] != want[1] || slugs[2] != want[2] {
		t.Fatalf("apps = %v, want %v (by name; own, hidden, launch-less and javascript: apps left out)", slugs, want)
	}
	if p := res.Apps[1]; p.IconURL != "https://auth.example/media/plex.png" || p.Description != "Watch" || !p.NewTab {
		t.Errorf("plex = %+v", p)
	}
	if res.Apps[2].IconURL != "https://cdn.example/seerr.svg" {
		t.Errorf("seerr icon = %q", res.Apps[2].IconURL)
	}
	if res.Apps[0].IconURL != "" {
		t.Errorf("fa:// icon kept: %q", res.Apps[0].IconURL)
	}
}

func TestCacheTTLAndRefresh(t *testing.T) {
	f := &fake{apps: base}
	c := &clock{t: time.Unix(1000, 0)}
	s := newService(f, c)
	ctx := context.Background()
	for range 3 {
		if _, err := s.Apps(ctx, "u1", 1, false); err != nil {
			t.Fatal(err)
		}
	}
	if f.calls.Load() != 1 {
		t.Fatalf("calls = %d within the TTL", f.calls.Load())
	}
	if _, err := s.Apps(ctx, "u1", 1, true); err != nil || f.calls.Load() != 2 {
		t.Fatalf("refresh didn't bypass the cache: %v %d", err, f.calls.Load())
	}
	// Access removed in Authentik shows up after the TTL.
	f.set(base[1:], nil)
	c.add(61 * time.Second)
	res, err := s.Apps(ctx, "u1", 1, false)
	if err != nil || res.HasAccess || res.Stale {
		t.Fatalf("after TTL: access=%v stale=%v err=%v", res.HasAccess, res.Stale, err)
	}
	// Users are cached separately.
	if _, err := s.Apps(ctx, "u2", 2, false); err != nil || f.calls.Load() != 4 {
		t.Fatalf("second user: %v calls=%d", err, f.calls.Load())
	}
}

func TestStaleFallback(t *testing.T) {
	f := &fake{apps: base}
	c := &clock{t: time.Unix(1000, 0)}
	s := newService(f, c)
	ctx := context.Background()

	// No cached list: the error comes through, never an app list.
	f.set(nil, errors.New("down"))
	if res, err := s.Apps(ctx, "u1", 1, false); err == nil || len(res.Apps) != 0 {
		t.Fatalf("no cache: %+v %v", res, err)
	}

	f.set(base, nil)
	if _, err := s.Apps(ctx, "u1", 1, false); err != nil {
		t.Fatal(err)
	}
	f.set(nil, errors.New("down"))
	c.add(2 * time.Minute)
	res, err := s.Apps(ctx, "u1", 1, false)
	if err != nil || !res.Stale || !res.HasAccess || len(res.Apps) != 3 {
		t.Fatalf("stale: %+v %v", res, err)
	}
	calls := f.calls.Load()
	// While backing off, Authentik isn't asked again.
	c.add(5 * time.Second)
	if res, _ := s.Apps(ctx, "u1", 1, false); !res.Stale || f.calls.Load() != calls {
		t.Fatalf("asked Authentik while backing off: stale=%v calls=%d→%d", res.Stale, calls, f.calls.Load())
	}
	// Authentik back: fresh again.
	f.set(base, nil)
	c.add(10 * time.Second)
	if res, err := s.Apps(ctx, "u1", 1, false); err != nil || res.Stale {
		t.Fatalf("recovered: stale=%v err=%v", res.Stale, err)
	}
}

func TestSeedForgetKnownSweep(t *testing.T) {
	f := &fake{apps: base}
	c := &clock{t: time.Unix(1000, 0)}
	s := newService(f, c)
	ctx := context.Background()
	s.Seed("u1", base, settings)
	if res, err := s.Apps(ctx, "u1", 1, false); err != nil || !res.HasAccess || f.calls.Load() != 0 {
		t.Fatalf("seeded list not used: %v calls=%d", err, f.calls.Load())
	}
	s.Seed("u2", []authentik.App{{Slug: "wiki", Name: "Wiki", LaunchURL: "https://wiki.example/"}}, settings)
	if k := s.Known(); len(k) != 4 || k[3].Slug != "wiki" {
		t.Fatalf("known = %+v", k)
	}
	s.Forget("u1")
	if _, err := s.Apps(ctx, "u1", 1, false); err != nil || f.calls.Load() != 1 {
		t.Fatalf("forget didn't drop the cache: calls=%d", f.calls.Load())
	}
	// u2 unused for longer than MaxAge is dropped on the next write.
	c.add(2 * time.Hour)
	if _, err := s.Apps(ctx, "u1", 1, false); err != nil {
		t.Fatal(err)
	}
	for _, a := range s.Known() {
		if a.Slug == "wiki" {
			t.Fatal("unused entry not swept")
		}
	}
}

func TestSingleFlight(t *testing.T) {
	release := make(chan struct{})
	f := &fake{apps: base}
	s := newService(f, &clock{t: time.Unix(1000, 0)})
	s.fetch = func(ctx context.Context, pk int64) ([]authentik.App, *auth.OIDCSettings, error) {
		<-release
		return f.fetch(ctx, pk)
	}
	var wg sync.WaitGroup
	for range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := s.Apps(context.Background(), "u1", 1, false); err != nil {
				t.Error(err)
			}
		}()
	}
	time.Sleep(50 * time.Millisecond)
	close(release)
	wg.Wait()
	if n := f.calls.Load(); n > 2 {
		t.Fatalf("%d concurrent fetches for one user", n)
	}
}
