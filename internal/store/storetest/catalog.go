package storetest

import (
	"errors"
	"reflect"
	"testing"

	"github.com/kahooli/hearthport/internal/store"
)

func catalog(t *testing.T, s store.Store) *store.Catalog {
	t.Helper()
	c, err := s.GetCatalog(ctx)
	must(t, err)
	return c
}

func testCatalog(t *testing.T, s store.Store) {
	if c := catalog(t, s); len(c.Services) != 0 || len(c.Categories) != 0 {
		t.Fatalf("new catalog isn't empty: %+v", c)
	}
	tv, err := s.SaveCategory(ctx, store.Category{Slug: "tv", Name: "TV", Icon: "tv", IntroMD: "Shows"}, audit("catalog.category_saved"))
	must(t, err)
	movies, err := s.SaveCategory(ctx, store.Category{Slug: "movies", Name: "Movies"}, audit("catalog.category_saved"))
	must(t, err)
	req, err := s.SaveSection(ctx, store.Section{CategoryID: tv, Title: "Request", Kind: store.KindRequest}, audit("a"))
	must(t, err)
	watch, err := s.SaveSection(ctx, store.Section{CategoryID: tv, Title: "Watch", Kind: store.KindConsume}, audit("a"))
	must(t, err)
	mwatch, err := s.SaveSection(ctx, store.Section{CategoryID: movies, Title: "Watch", Kind: store.KindConsume}, audit("a"))
	must(t, err)

	icon, err := s.CreateUpload(ctx, store.Upload{Kind: "service_icon", ContentType: "image/png", Bytes: []byte{1}, SHA256: "x"})
	must(t, err)
	plex := store.Service{
		Source: store.SourceAuthentik, AKSlug: "plex", Name: "Plex", Icon: "film", IconUploadID: &icon,
		Description: "Watch", InstructionsMD: "Accept the invite", NewTab: true, Visibility: store.VisibleAll, Enabled: true,
		AppLinks: []store.AppLink{{Platform: "ios", URL: "https://apps.apple.com/plex"}, {Platform: "android", URL: "https://play.google.com/plex"}},
	}
	plexID, err := s.SaveService(ctx, plex, []store.Placement{{SectionID: watch, NoteMD: "TV libraries", SortOrder: 1}, {SectionID: mwatch, SortOrder: 1}}, audit("catalog.service_saved"))
	must(t, err)
	wiki := store.Service{Source: store.SourceLink, Name: "Wiki", URL: "https://wiki.example", Visibility: store.VisibleGroups,
		Groups: []string{"family", "admins"}, Enabled: true}
	wikiID, err := s.SaveService(ctx, wiki, []store.Placement{{SectionID: watch, SortOrder: 2}}, audit("catalog.service_saved"))
	must(t, err)
	seerr, err := s.SaveService(ctx, store.Service{Source: store.SourceAuthentik, AKSlug: "seerr", Name: "Seerr", Visibility: store.VisibleAll, Enabled: true},
		[]store.Placement{{SectionID: req, SortOrder: 1}}, audit("catalog.service_saved"))
	must(t, err)

	c := catalog(t, s)
	if len(c.Services) != 3 || c.Services[0].Name != "Plex" || c.Services[2].Name != "Wiki" {
		t.Fatalf("services not by name: %+v", c.Services)
	}
	got := c.Service(plexID)
	if got.AKSlug != "plex" || got.IconUploadID == nil || *got.IconUploadID != icon || !got.NewTab || !got.Enabled ||
		!reflect.DeepEqual(got.AppLinks, plex.AppLinks) || got.CreatedAt.IsZero() {
		t.Fatalf("plex = %+v", got)
	}
	if w := c.Service(wikiID); w.AKSlug != "" || w.Visibility != store.VisibleGroups || !reflect.DeepEqual(w.Groups, []string{"admins", "family"}) {
		t.Fatalf("wiki = %+v", w)
	}
	if len(c.Categories) != 2 || c.Categories[0].Slug != "tv" || c.Categories[0].IntroMD != "Shows" || c.Categories[1].Slug != "movies" {
		t.Fatalf("categories = %+v", c.Categories)
	}
	secs := c.Categories[0].Sections
	if len(secs) != 2 || secs[0].ID != req || secs[1].ID != watch || secs[1].Kind != store.KindConsume {
		t.Fatalf("tv sections = %+v", secs)
	}
	if p := secs[1].Placements; len(p) != 2 || p[0].ServiceID != plexID || p[0].NoteMD != "TV libraries" || p[1].ServiceID != wikiID {
		t.Fatalf("watch placements = %+v", p)
	}
	if p := c.PlacementsOf(plexID); len(p) != 2 {
		t.Fatalf("plex placed %d times", len(p))
	}

	// Reorder: categories, sections, placements.
	must(t, s.ReorderCategories(ctx, []int64{movies, tv}, audit("a")))
	must(t, s.ReorderSections(ctx, []int64{watch, req}, audit("a")))
	must(t, s.ReorderPlacements(ctx, watch, []int64{wikiID, plexID}, audit("a")))
	c = catalog(t, s)
	if c.Categories[0].ID != movies || c.Categories[1].Sections[0].ID != watch ||
		c.Categories[1].Sections[0].Placements[0].ServiceID != wikiID {
		t.Fatalf("reorder didn't stick: %+v", c.Categories)
	}

	// Updating a service replaces groups, links and placements.
	wiki.ID, wiki.Name, wiki.Groups, wiki.Visibility = wikiID, "Family wiki", nil, store.VisibleAll
	if _, err := s.SaveService(ctx, wiki, nil, audit("catalog.service_saved")); err != nil {
		t.Fatal(err)
	}
	c = catalog(t, s)
	if w := c.Service(wikiID); w.Name != "Family wiki" || len(w.Groups) != 0 || len(c.PlacementsOf(wikiID)) != 0 {
		t.Fatalf("updated wiki = %+v, placements %v", w, c.PlacementsOf(wikiID))
	}
	if _, err := s.SaveService(ctx, store.Service{ID: 9999, Source: store.SourceLink, Name: "x", URL: "https://x", Visibility: store.VisibleAll}, nil, audit("a")); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("update of a missing service: %v", err)
	}

	// Renames and edits.
	_, err = s.SaveCategory(ctx, store.Category{ID: tv, Slug: "television", Name: "Television"}, audit("a"))
	must(t, err)
	_, err = s.SaveSection(ctx, store.Section{ID: req, Title: "Ask for it", Kind: store.KindRequest}, audit("a"))
	must(t, err)
	c = catalog(t, s)
	if cat := c.Category(tv); cat.Slug != "television" || c.Section(req).Title != "Ask for it" {
		t.Fatalf("rename: %+v %+v", cat, c.Section(req))
	}

	// Deletes cascade: a section takes its placements, a category its sections.
	must(t, s.DeleteSection(ctx, mwatch, audit("a")))
	if len(catalog(t, s).PlacementsOf(plexID)) != 1 {
		t.Fatal("deleting a section kept its placements")
	}
	must(t, s.DeleteCategory(ctx, tv, audit("a")))
	c = catalog(t, s)
	if len(c.Categories) != 1 || c.Section(req) != nil || len(c.PlacementsOf(seerr)) != 0 {
		t.Fatalf("deleting a category left sections or placements: %+v", c.Categories)
	}
	must(t, s.DeleteService(ctx, plexID, audit("a")))
	if catalog(t, s).Service(plexID) != nil {
		t.Fatal("service not deleted")
	}
	for _, err := range []error{
		s.DeleteService(ctx, plexID, audit("a")), s.DeleteCategory(ctx, tv, audit("a")), s.DeleteSection(ctx, req, audit("a")),
	} {
		if !errors.Is(err, store.ErrNotFound) {
			t.Errorf("second delete: %v", err)
		}
	}
	// Deleting the upload clears the service's icon instead of failing.
	must(t, s.DeleteUpload(ctx, icon))

	entries, err := s.ListAudit(ctx, 100)
	must(t, err)
	if len(entries) < 15 {
		t.Errorf("only %d audit entries for the catalog writes", len(entries))
	}
}

func testCatalogConflicts(t *testing.T, s store.Store) {
	_, err := s.SaveCategory(ctx, store.Category{Slug: "tv", Name: "TV"}, audit("a"))
	must(t, err)
	if _, err := s.SaveCategory(ctx, store.Category{Slug: "tv", Name: "TV again"}, audit("a")); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("duplicate slug: %v", err)
	}
	svc := store.Service{Source: store.SourceAuthentik, AKSlug: "plex", Name: "Plex", Visibility: store.VisibleAll, Enabled: true}
	_, err = s.SaveService(ctx, svc, nil, audit("a"))
	must(t, err)
	if _, err := s.SaveService(ctx, svc, nil, audit("a")); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("duplicate Authentik app: %v", err)
	}
	// A failed write leaves no audit entry behind.
	entries, err := s.ListAudit(ctx, 100)
	must(t, err)
	if len(entries) != 2 {
		t.Errorf("audit entries = %d, want 2", len(entries))
	}
}

func testStarterTemplate(t *testing.T, s store.Store) {
	tmpl := []store.Category{
		{Slug: "tv", Name: "TV", Sections: []store.Section{{Title: "Request", Kind: store.KindRequest}, {Title: "Watch", Kind: store.KindConsume}}},
		{Slug: "books", Name: "Books", Sections: []store.Section{{Title: "Request", Kind: store.KindRequest},
			{Title: "Read eBooks", Kind: store.KindConsume}, {Title: "Listen to Audiobooks", Kind: store.KindConsume}}},
	}
	must(t, s.ApplyStarterTemplate(ctx, tmpl, audit("catalog.template_applied")))
	c := catalog(t, s)
	if len(c.Categories) != 2 || c.Categories[1].Slug != "books" || len(c.Categories[1].Sections) != 3 ||
		c.Categories[1].Sections[2].Title != "Listen to Audiobooks" {
		t.Fatalf("template = %+v", c.Categories)
	}
	if err := s.ApplyStarterTemplate(ctx, tmpl, audit("a")); !errors.Is(err, store.ErrNotEmpty) {
		t.Fatalf("second apply: %v", err)
	}
	// New categories go last.
	id, err := s.SaveCategory(ctx, store.Category{Slug: "comics", Name: "Comics"}, audit("a"))
	must(t, err)
	if c := catalog(t, s); c.Categories[2].ID != id {
		t.Fatalf("new category isn't last: %+v", c.Categories)
	}
}
