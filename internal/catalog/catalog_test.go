package catalog

import (
	"slices"
	"strings"
	"testing"

	"github.com/kahooli/hearthport/internal/discovery"
	"github.com/kahooli/hearthport/internal/store"
)

func id(n int64) *int64 { return &n }

// fixture: Books (Request: Seerr; Read eBooks: Kavita; Listen: ABS), TV
// (Request: Seerr; Watch: Plex), Family (Wiki for family, Docs for all).
func fixture() *store.Catalog {
	svcs := []store.Service{
		{ID: 1, Source: store.SourceAuthentik, AKSlug: "seerr", Name: "Seerr", Enabled: true},
		{ID: 2, Source: store.SourceAuthentik, AKSlug: "kavita", Name: "Kavita", Icon: "book-open", Enabled: true},
		{ID: 3, Source: store.SourceAuthentik, AKSlug: "abs", Name: "Audiobookshelf", URL: "https://abs.override/", Enabled: true},
		{ID: 4, Source: store.SourceAuthentik, AKSlug: "plex", Name: "Plex", IconUploadID: id(9), Enabled: true},
		{ID: 5, Source: store.SourceLink, Name: "Wiki", URL: "https://wiki.example/", Visibility: store.VisibleGroups, Groups: []string{"family"}, Enabled: true},
		{ID: 6, Source: store.SourceLink, Name: "Docs", URL: "https://docs.example/", Visibility: store.VisibleAll, Enabled: true},
		{ID: 7, Source: store.SourceAuthentik, AKSlug: "unplaced", Name: "Unplaced service", Enabled: true},
		{ID: 8, Source: store.SourceAuthentik, AKSlug: "off", Name: "Disabled", Enabled: false},
	}
	return store.BuildCatalog(svcs, map[int64][]string{5: {"family"}}, nil,
		[]store.Category{{ID: 10, Slug: "books", Name: "Books"}, {ID: 11, Slug: "tv", Name: "TV"}, {ID: 12, Slug: "family", Name: "Family"}},
		[]store.Section{
			{ID: 20, CategoryID: 10, Title: "Request", Kind: store.KindRequest},
			{ID: 21, CategoryID: 10, Title: "Read eBooks", Kind: store.KindConsume},
			{ID: 22, CategoryID: 10, Title: "Listen to Audiobooks", Kind: store.KindConsume},
			{ID: 23, CategoryID: 11, Title: "Request", Kind: store.KindRequest},
			{ID: 24, CategoryID: 11, Title: "Watch", Kind: store.KindConsume},
			{ID: 25, CategoryID: 12, Title: "Links", Kind: store.KindOther},
			{ID: 26, CategoryID: 12, Title: "Disabled things", Kind: store.KindOther},
		},
		[]store.Placement{
			{SectionID: 20, ServiceID: 1, NoteMD: "Search for the book"},
			{SectionID: 21, ServiceID: 2},
			{SectionID: 22, ServiceID: 3},
			{SectionID: 23, ServiceID: 1, NoteMD: "Search for the show"},
			{SectionID: 24, ServiceID: 4},
			{SectionID: 25, ServiceID: 5},
			{SectionID: 25, ServiceID: 6},
			{SectionID: 26, ServiceID: 8},
		})
}

func apps(slugs ...string) []discovery.App {
	var out []discovery.App
	for _, s := range slugs {
		a := discovery.App{Slug: s, Name: strings.ToUpper(s[:1]) + s[1:], LaunchURL: "https://" + s + ".example/", Description: s + " app"}
		if s == "plex" || s == "zulu" {
			a.IconURL = "https://cdn.example/" + s + ".png"
		}
		out = append(out, a)
	}
	return out
}

type shape map[string][]string // "category/section" → card names

func shapeOf(v View) shape {
	out := shape{}
	for _, c := range v.Categories {
		for _, s := range c.Sections {
			for _, card := range s.Cards {
				out[c.Slug+"/"+s.Title] = append(out[c.Slug+"/"+s.Title], card.Name)
			}
		}
	}
	return out
}

func names(cards []Card) []string {
	var out []string
	for _, c := range cards {
		out = append(out, c.Name)
	}
	return out
}

func TestVisible(t *testing.T) {
	cat := fixture()
	tests := []struct {
		name   string
		apps   []discovery.App
		groups []string
		cats   []string
		shape  shape
		other  []string
	}{
		{
			// Criterion #13: a service in two categories; the Books sections in order.
			name: "everything", apps: apps("seerr", "kavita", "abs", "plex"), groups: []string{"family"},
			cats: []string{"books", "tv", "family"},
			shape: shape{"books/Request": {"Seerr"}, "books/Read eBooks": {"Kavita"}, "books/Listen to Audiobooks": {"Audiobookshelf"},
				"tv/Request": {"Seerr"}, "tv/Watch": {"Plex"}, "family/Links": {"Wiki", "Docs"}},
		},
		{
			// Criteria #8 and #11: another group sees other apps; links by group.
			name: "tv only, not family", apps: apps("plex"), groups: []string{"friends"},
			cats:  []string{"tv", "family"},
			shape: shape{"tv/Watch": {"Plex"}, "family/Links": {"Docs"}},
		},
		{
			// Criterion #14: unplaced and unknown apps go to Other, by name;
			// disabled services never show.
			name: "other", apps: apps("zulu", "unplaced", "off", "alpha"),
			cats:  []string{"family"},
			shape: shape{"family/Links": {"Docs"}},
			other: []string{"Alpha", "Unplaced service", "Zulu"},
		},
		{
			// A local admin has no Authentik list: only links for everyone.
			name: "no apps", cats: []string{"family"}, shape: shape{"family/Links": {"Docs"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v := Visible(cat, tt.apps, tt.groups)
			var cats []string
			for _, c := range v.Categories {
				cats = append(cats, c.Slug)
			}
			if !slices.Equal(cats, tt.cats) {
				t.Errorf("categories = %v, want %v", cats, tt.cats)
			}
			got := shapeOf(v)
			if len(got) != len(tt.shape) {
				t.Errorf("sections = %v, want %v", got, tt.shape)
			}
			for k, want := range tt.shape {
				if !slices.Equal(got[k], want) {
					t.Errorf("%s = %v, want %v", k, got[k], want)
				}
			}
			if o := names(v.Other); !slices.Equal(o, tt.other) {
				t.Errorf("other = %v, want %v", o, tt.other)
			}
		})
	}
}

func TestCardDetails(t *testing.T) {
	v := Visible(fixture(), apps("seerr", "kavita", "abs", "plex", "zulu"), nil)
	by := map[string]Card{}
	for _, c := range v.Categories {
		for _, s := range c.Sections {
			for _, card := range s.Cards {
				by[c.Slug+"/"+card.Name] = card
			}
		}
	}
	if c := by["books/Seerr"]; c.NoteMD != "Search for the book" || c.URL != "https://seerr.example/" || c.Description != "seerr app" {
		t.Errorf("seerr in books = %+v", c)
	}
	if c := by["tv/Seerr"]; c.NoteMD != "Search for the show" {
		t.Errorf("seerr in tv = %+v", c)
	}
	if c := by["books/Audiobookshelf"]; c.URL != "https://abs.override/" {
		t.Errorf("launch URL override ignored: %+v", c)
	}
	if c := by["tv/Plex"]; c.Icon.Src != "/img/service/4" {
		t.Errorf("uploaded icon: %+v", c.Icon)
	}
	if c := by["books/Kavita"]; c.Icon.Builtin != "book-open" || c.Icon.Src != "" {
		t.Errorf("built-in icon: %+v", c.Icon)
	}
	if len(v.Other) != 1 || v.Other[0].Icon.Src != "/img/app/zulu" || v.Other[0].ServiceID != 0 {
		t.Errorf("other = %+v", v.Other)
	}
}

func TestValidation(t *testing.T) {
	for v, want := range map[string]bool{
		"https://plex.example/": true, "http://10.0.0.2:32400/web": true, "javascript:alert(1)": false,
		"data:text/html,hi": false, "//plex.example": false, "https://user:pw@plex.example/": false, "": false, "plex": false,
	} {
		if ValidURL(v) != want {
			t.Errorf("ValidURL(%q) = %v", v, !want)
		}
	}
	for in, want := range map[string]string{"Read eBooks": "read-ebooks", "  TV & Movies!! ": "tv-movies", "Ünïcode": "n-code"} {
		if got := Slugify(in); got != want {
			t.Errorf("Slugify(%q) = %q, want %q", in, got, want)
		}
	}
	for s, want := range map[string]bool{"tv": true, "read-ebooks": true, "other": false, "Bad": false, "a--b": false, "-a": false} {
		if ValidSlug(s) != want {
			t.Errorf("ValidSlug(%q) = %v", s, !want)
		}
	}
	if !slices.IsSorted(BuiltinIcons) || !IsBuiltinIcon("tv") || IsBuiltinIcon("../x") {
		t.Error("built-in icon lookup")
	}
	tmpl := StarterTemplate()
	if len(tmpl) != 5 || tmpl[3].Name != "Books" || len(tmpl[3].Sections) != 3 || tmpl[3].Sections[0].Kind != store.KindRequest {
		t.Errorf("template = %+v", tmpl)
	}
}
