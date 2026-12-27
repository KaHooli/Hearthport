// Package catalog decides what each user sees of the catalog (PLAN.md §5.1):
// which services, sections and categories, and the automatic Other list.
// It holds no state; the web layer feeds it the stored catalog, the user's
// Authentik app list and their groups.
package catalog

import (
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/kahooli/hearthport/internal/discovery"
	"github.com/kahooli/hearthport/internal/store"
)

// Card is one service as a user sees it.
type Card struct {
	// ServiceID is 0 for an Authentik app that isn't in the catalog.
	ServiceID      int64
	Slug           string // Authentik slug, if any
	Name           string
	Description    string
	URL            string
	NewTab         bool
	Icon           Icon
	NoteMD         string
	InstructionsMD string
	AppLinks       []store.AppLink
}

// Icon says how to draw a card's or category's icon.
type Icon struct {
	// Src is a same-origin image path (/img/...), or empty.
	Src string
	// Builtin is a built-in icon name, used when Src is empty.
	Builtin string
}

// SectionView is a section with the cards the user can see.
type SectionView struct {
	store.Section
	Cards []Card
}

// CategoryView is a category with the sections the user can see.
type CategoryView struct {
	store.Category
	Sections []SectionView
}

// View is the catalog as one user sees it.
type View struct {
	Categories []CategoryView
	// Other holds the user's Authentik apps that aren't placed anywhere.
	Other []Card
}

// Visible works out one user's view. apps is their Authentik app list (nil
// when there is none, e.g. a local admin); groups is their groups claim.
// Empty sections and categories are left out.
func Visible(cat *store.Catalog, apps []discovery.App, groups []string) View {
	bySlug := make(map[string]discovery.App, len(apps))
	for _, a := range apps {
		bySlug[a.Slug] = a
	}
	cards := map[int64]Card{}
	for i := range cat.Services {
		svc := &cat.Services[i]
		if c, ok := card(svc, bySlug, groups); ok {
			cards[svc.ID] = c
		}
	}

	var v View
	placed := map[int64]bool{}
	for _, c := range cat.Categories {
		cv := CategoryView{Category: c}
		cv.Category.Sections = nil
		for _, s := range c.Sections {
			sv := SectionView{Section: s}
			sv.Placements = nil
			for _, p := range s.Placements {
				placed[p.ServiceID] = true
				if base, ok := cards[p.ServiceID]; ok {
					base.NoteMD = p.NoteMD
					sv.Cards = append(sv.Cards, base)
				}
			}
			if len(sv.Cards) > 0 {
				cv.Sections = append(cv.Sections, sv)
			}
		}
		if len(cv.Sections) > 0 {
			v.Categories = append(v.Categories, cv)
		}
	}

	// Other: every app the user can open that isn't placed, so nothing they
	// may use is invisible. A disabled service hides its app everywhere.
	inCatalog := map[string]*store.Service{}
	for i := range cat.Services {
		if s := &cat.Services[i]; s.Source == store.SourceAuthentik {
			inCatalog[s.AKSlug] = s
		}
	}
	for _, a := range apps {
		svc := inCatalog[a.Slug]
		switch {
		case svc == nil:
			v.Other = append(v.Other, appCard(a))
		case svc.Enabled && !placed[svc.ID]:
			v.Other = append(v.Other, cards[svc.ID])
		}
	}
	slices.SortStableFunc(v.Other, func(a, b Card) int {
		return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
	})
	return v
}

// card returns the service as the user sees it, and whether they may.
func card(svc *store.Service, apps map[string]discovery.App, groups []string) (Card, bool) {
	if !svc.Enabled {
		return Card{}, false
	}
	c := Card{
		ServiceID: svc.ID, Name: svc.Name, Description: svc.Description, URL: svc.URL, NewTab: svc.NewTab,
		InstructionsMD: svc.InstructionsMD, AppLinks: svc.AppLinks, Icon: serviceIcon(svc),
	}
	switch svc.Source {
	case store.SourceAuthentik:
		a, ok := apps[svc.AKSlug]
		if !ok {
			return Card{}, false
		}
		c.Slug = a.Slug
		if c.URL == "" {
			c.URL = a.LaunchURL
		}
		if c.Description == "" {
			c.Description = a.Description
		}
		if c.Icon == (Icon{}) && a.IconURL != "" {
			c.Icon.Src = "/img/app/" + url.PathEscape(a.Slug)
		}
	case store.SourceLink:
		if svc.Visibility != store.VisibleAll && !intersects(svc.Groups, groups) {
			return Card{}, false
		}
	default:
		return Card{}, false
	}
	if c.URL == "" {
		return Card{}, false
	}
	return c, true
}

func serviceIcon(svc *store.Service) Icon {
	switch {
	case svc.IconUploadID != nil || ValidURL(svc.Icon):
		return Icon{Src: "/img/service/" + strconv.FormatInt(svc.ID, 10)}
	case IsBuiltinIcon(svc.Icon):
		return Icon{Builtin: svc.Icon}
	}
	return Icon{}
}

func appCard(a discovery.App) Card {
	c := Card{Slug: a.Slug, Name: a.Name, Description: a.Description, URL: a.LaunchURL, NewTab: a.NewTab}
	if a.IconURL != "" {
		c.Icon.Src = "/img/app/" + url.PathEscape(a.Slug)
	}
	return c
}

func intersects(a, b []string) bool {
	for _, x := range a {
		if slices.Contains(b, x) {
			return true
		}
	}
	return false
}

// ValidURL reports whether v is an absolute http(s) URL without
// credentials: the only kind of link the catalog accepts (§5.1).
func ValidURL(v string) bool {
	u, err := url.Parse(v)
	return err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != "" && u.User == nil
}

var nonSlug = regexp.MustCompile(`[^a-z0-9]+`)

// Slugify makes a URL slug from a name: lower case, ASCII letters, digits
// and hyphens.
func Slugify(name string) string {
	s := strings.Trim(nonSlug.ReplaceAllString(strings.ToLower(name), "-"), "-")
	if len(s) > 48 {
		s = strings.TrimRight(s[:48], "-")
	}
	return s
}

var slugRe = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)

// ValidSlug reports whether s is a usable category slug. "other" is taken
// by the automatic category.
func ValidSlug(s string) bool { return len(s) <= 48 && slugRe.MatchString(s) && s != "other" }

// Platforms are the app-link platforms, in display order (§5.1).
var Platforms = []struct{ Key, Label string }{
	{"ios", "iOS"}, {"android", "Android"}, {"appletv", "Apple TV"}, {"androidtv", "Android TV"}, {"roku", "Roku"},
	{"windows", "Windows"}, {"macos", "macOS"}, {"linux", "Linux"}, {"web", "Web"}, {"other", "Other"},
}

// PlatformLabel returns the display name of a platform key.
func PlatformLabel(key string) string {
	for _, p := range Platforms {
		if p.Key == key {
			return p.Label
		}
	}
	return ""
}

// BuiltinIcons are the icon names admins can pick (a Lucide subset).
var BuiltinIcons = []string{
	"app-window", "book-headphones", "book-open", "calendar", "camera", "circle-plus", "clapperboard", "cloud",
	"download", "file-text", "film", "folder", "gamepad-2", "globe", "headphones", "heart", "house", "image", "inbox",
	"library", "link", "mail", "message-circle", "monitor", "music", "newspaper", "package", "play", "podcast", "radio",
	"search", "server", "settings", "shield", "smartphone", "star", "tv", "users", "video", "wrench",
}

// IsBuiltinIcon reports whether name is one of BuiltinIcons.
func IsBuiltinIcon(name string) bool {
	_, ok := slices.BinarySearch(BuiltinIcons, name)
	return ok
}

// KindIcon is the built-in icon for a section kind.
func KindIcon(kind string) string {
	switch kind {
	case store.KindRequest:
		return "circle-plus"
	case store.KindConsume:
		return "play"
	}
	return "app-window"
}

// StarterTemplate is the "Media server" preset (§5.1).
func StarterTemplate() []store.Category {
	req := store.Section{Title: "Request", Kind: store.KindRequest}
	consume := func(t string) store.Section { return store.Section{Title: t, Kind: store.KindConsume} }
	return []store.Category{
		{Slug: "tv", Name: "TV", Icon: "tv", Sections: []store.Section{req, consume("Watch")}},
		{Slug: "movies", Name: "Movies", Icon: "film", Sections: []store.Section{req, consume("Watch")}},
		{Slug: "music", Name: "Music", Icon: "music", Sections: []store.Section{req, consume("Listen")}},
		{Slug: "books", Name: "Books", Icon: "book-open", Sections: []store.Section{req, consume("Read eBooks"), consume("Listen to Audiobooks")}},
		{Slug: "comics", Name: "Comics", Icon: "newspaper", Sections: []store.Section{req, consume("Read")}},
	}
}
