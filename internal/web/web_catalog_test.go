package web

import (
	"bytes"
	"context"
	"mime/multipart"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/kahooli/hearthport/internal/store"
)

func (h *harness) catalog() *store.Catalog {
	h.t.Helper()
	c, err := h.st.GetCatalog(context.Background())
	if err != nil {
		h.t.Fatal(err)
	}
	return c
}

func categoryIDs(c *store.Catalog) []string {
	var out []string
	for _, cat := range c.Categories {
		out = append(out, cat.Slug)
	}
	return out
}

// TestAdminCatalog: an admin builds a catalog with the template, a custom
// link and an Authentik app, reorders it and cleans up (§5.1).
func TestAdminCatalog(t *testing.T) {
	h := newHarness(t, nil)
	idp, admin := confirmedIdP(t, h)
	tok := h.csrf(admin, "/admin/catalog/categories")

	// Empty catalog: the template is offered, and applies once.
	if p := h.do(admin, "GET", "/admin/catalog/categories", nil); !strings.Contains(p.body, "Apply the Media server template") {
		t.Fatalf("template not offered:\n%s", p.body)
	}
	expect(t, h.do(admin, "POST", "/admin/catalog/template", url.Values{"csrf": {tok}}), http.StatusSeeOther, "/admin/catalog/categories?done=template")
	expect(t, h.do(admin, "POST", "/admin/catalog/template", url.Values{"csrf": {tok}}), http.StatusConflict, "")
	c := h.catalog()
	if got := strings.Join(categoryIDs(c), ","); got != "tv,movies,music,books,comics" {
		t.Fatalf("categories = %s", got)
	}
	if p := h.do(admin, "GET", "/admin/catalog/categories", nil); strings.Contains(p.body, "Apply the Media server template") ||
		!strings.Contains(p.body, "Listen to Audiobooks") || !strings.Contains(p.body, `<svg aria-hidden="true"`) {
		t.Fatalf("categories page:\n%s", p.body)
	}
	books := c.Categories[3]
	tvWatch := c.Categories[0].Sections[1]

	// Categories: add, validate, rename, reorder.
	expect(t, h.do(admin, "POST", "/admin/catalog/categories", url.Values{"csrf": {tok}, "name": {"Games & Fun"}, "icon": {"gamepad-2"}}),
		http.StatusSeeOther, "")
	if c = h.catalog(); c.Categories[5].Slug != "games-fun" || c.Categories[5].Icon != "gamepad-2" {
		t.Fatalf("new category = %+v", c.Categories[5])
	}
	for _, bad := range []url.Values{{"name": {""}}, {"name": {"X"}, "slug": {"other"}}, {"name": {"X"}, "icon": {"../../etc"}}} {
		bad.Set("csrf", tok)
		expect(t, h.do(admin, "POST", "/admin/catalog/categories", bad), http.StatusUnprocessableEntity, "")
	}
	expect(t, h.do(admin, "POST", "/admin/catalog/categories", url.Values{"csrf": {tok}, "name": {"TV again"}, "slug": {"tv"}}), http.StatusConflict, "")
	expect(t, h.do(admin, "POST", "/admin/catalog/categories/"+strconv.FormatInt(books.ID, 10),
		url.Values{"csrf": {tok}, "name": {"Reading"}, "slug": {"reading"}, "intro": {"**Books** and more"}}), http.StatusSeeOther, "")
	expect(t, h.do(admin, "POST", "/admin/catalog/categories/"+strconv.FormatInt(books.ID, 10)+"/move", url.Values{"csrf": {tok}, "dir": {"up"}}),
		http.StatusSeeOther, "")
	if got := strings.Join(categoryIDs(h.catalog()), ","); got != "tv,movies,reading,music,comics,games-fun" {
		t.Fatalf("after move = %s", got)
	}

	// Sections: add one to Games, change kind, validate.
	gamesID := strconv.FormatInt(h.catalog().Categories[5].ID, 10)
	expect(t, h.do(admin, "POST", "/admin/catalog/sections", url.Values{"csrf": {tok}, "category_id": {gamesID}, "title": {"Play"}, "kind": {"consume"}}),
		http.StatusSeeOther, "")
	expect(t, h.do(admin, "POST", "/admin/catalog/sections", url.Values{"csrf": {tok}, "category_id": {gamesID}, "title": {"Play"}, "kind": {"bogus"}}),
		http.StatusUnprocessableEntity, "")
	expect(t, h.do(admin, "POST", "/admin/catalog/sections", url.Values{"csrf": {tok}, "category_id": {"99999"}, "title": {"X"}, "kind": {"other"}}),
		http.StatusNotFound, "")
	play := h.catalog().Categories[5].Sections[0]

	// A custom link for one group, placed in TV › Watch and Games › Play.
	stok := h.csrf(admin, "/admin/catalog/services/new")
	link := url.Values{"csrf": {stok}, "source": {"link"}, "name": {"Family wiki"}, "url": {"https://wiki.example/"},
		"visibility": {"groups"}, "groups": {"family, friends"}, "enabled": {"1"}, "new_tab": {"1"}, "icon_name": {"globe"},
		"link_ios": {"https://apps.apple.com/wiki"}, "instructions": {"Sign in with **Authentik**"},
		"place": {strconv.FormatInt(tvWatch.ID, 10), strconv.FormatInt(play.ID, 10)}, "note_" + strconv.FormatInt(play.ID, 10): {"Game rules"}}
	expect(t, h.do(admin, "POST", "/admin/catalog/services", link), http.StatusSeeOther, "")
	c = h.catalog()
	wiki := c.Services[0]
	if wiki.Name != "Family wiki" || wiki.Visibility != "groups" || len(wiki.Groups) != 2 || wiki.Icon != "globe" ||
		len(wiki.AppLinks) != 1 || len(c.PlacementsOf(wiki.ID)) != 2 || c.Section(play.ID).Placements[0].NoteMD != "Game rules" {
		t.Fatalf("wiki = %+v placements %+v", wiki, c.PlacementsOf(wiki.ID))
	}

	// Validation: unsafe URLs, missing groups, unknown icons.
	for field, value := range map[string]string{"url": "javascript:alert(1)", "link_android": "data:text/html,x",
		"icon_url": "ftp://x/icon.png", "icon_name": "nope", "name": ""} {
		bad := url.Values{}
		for k, v := range link {
			bad[k] = v
		}
		bad.Set(field, value)
		r := h.do(admin, "POST", "/admin/catalog/services", bad)
		if r.status != http.StatusUnprocessableEntity || !strings.Contains(r.body, `value="Family wiki"`) && field != "name" {
			t.Errorf("%s=%q: %d", field, value, r.status)
		}
	}
	noGroups := url.Values{"csrf": {stok}, "source": {"link"}, "name": {"X"}, "url": {"https://x.example/"}, "visibility": {"groups"}}
	expect(t, h.do(admin, "POST", "/admin/catalog/services", noGroups), http.StatusUnprocessableEntity, "")

	// Unplaced apps: apps from lists of people who signed in are known.
	bob := h.oidcSignIn(idp, "bob")
	u := h.do(admin, "GET", "/admin/catalog/unplaced", nil)
	if !strings.Contains(u.body, "jellyfin") || strings.Contains(u.body, "<code>hearthport</code>") || !strings.Contains(u.body, "local admin account") {
		t.Fatalf("unplaced:\n%s", u.body)
	}
	if p := h.do(admin, "GET", "/admin/catalog/services/new?source=authentik&slug=jellyfin", nil); !strings.Contains(p.body, `value="jellyfin"`) {
		t.Fatalf("new from app:\n%s", p.body)
	}
	jelly := url.Values{"csrf": {stok}, "source": {"authentik"}, "ak_slug": {"jellyfin"}, "name": {"Jellyfin"}, "enabled": {"1"},
		"visibility": {"groups"}, "groups": {"ignored"}, "place": {strconv.FormatInt(tvWatch.ID, 10)}}
	expect(t, h.do(admin, "POST", "/admin/catalog/services", jelly), http.StatusSeeOther, "")
	expect(t, h.do(admin, "POST", "/admin/catalog/services", jelly), http.StatusConflict, "")
	c = h.catalog()
	jf := c.Services[1]
	if jf.AKSlug != "jellyfin" || jf.Visibility != "all" || len(jf.Groups) != 0 || jf.URL != "" {
		t.Fatalf("jellyfin = %+v", jf)
	}
	if u := h.do(admin, "GET", "/admin/catalog/unplaced", nil); strings.Contains(u.body, "<code>jellyfin</code>") {
		t.Fatal("placed app still listed as unplaced")
	}
	// Reorder within TV › Watch: wiki then jellyfin → jellyfin first.
	expect(t, h.do(admin, "POST", "/admin/catalog/placements/move", url.Values{"csrf": {tok}, "section_id": {strconv.FormatInt(tvWatch.ID, 10)},
		"service_id": {strconv.FormatInt(jf.ID, 10)}, "dir": {"up"}}), http.StatusSeeOther, "")
	if p := h.catalog().Section(tvWatch.ID).Placements; p[0].ServiceID != jf.ID {
		t.Fatalf("placement order = %+v", p)
	}

	// Editing keeps placements in place, and an uploaded icon is served.
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	for k, vs := range link {
		for _, v := range vs {
			mw.WriteField(k, v)
		}
	}
	mw.WriteField("name", "Wiki")
	fw, _ := mw.CreateFormFile("icon_file", "icon.png")
	fw.Write(append([]byte("\x89PNG\r\n\x1a\n"), make([]byte, 32)...))
	mw.Close()
	wid := strconv.FormatInt(wiki.ID, 10)
	expect(t, h.postMultipart(admin, "/admin/catalog/services/"+wid, &body, mw.FormDataContentType()), http.StatusSeeOther, "")
	c = h.catalog()
	if w := c.Service(wiki.ID); w.IconUploadID == nil || c.Section(tvWatch.ID).Placements[0].ServiceID != jf.ID {
		t.Fatalf("after edit: %+v %+v", w, c.Section(tvWatch.ID).Placements)
	}
	if r := h.do(admin, "GET", "/img/service/"+wid, nil); r.status != http.StatusOK || r.header.Get("Content-Type") != "image/png" {
		t.Fatalf("service icon: %d %v", r.status, r.header)
	}

	// Delete a section, a category and a service.
	expect(t, h.do(admin, "POST", "/admin/catalog/sections/"+strconv.FormatInt(play.ID, 10)+"/delete", url.Values{"csrf": {tok}}), http.StatusSeeOther, "")
	expect(t, h.do(admin, "POST", "/admin/catalog/categories/"+gamesID+"/delete", url.Values{"csrf": {tok}}), http.StatusSeeOther, "")
	expect(t, h.do(admin, "POST", "/admin/catalog/services/"+wid+"/delete", url.Values{"csrf": {tok}}), http.StatusSeeOther, "/admin/catalog?done=deleted")
	expect(t, h.do(admin, "POST", "/admin/catalog/services/"+wid+"/delete", url.Values{"csrf": {tok}}), http.StatusNotFound, "")
	if r := h.do(admin, "GET", "/img/service/"+wid, nil); r.status != http.StatusNotFound {
		t.Fatalf("deleted service icon: %d", r.status)
	}

	// Non-admins can't see any of it.
	expect(t, h.do(bob, "GET", "/admin/catalog", nil), http.StatusForbidden, "")

	for _, a := range []string{"catalog.template_applied", "catalog.category_created", "catalog.category_updated", "catalog.section_created",
		"catalog.service_created", "catalog.service_updated", "catalog.reordered", "catalog.section_deleted", "catalog.category_deleted",
		"catalog.service_deleted"} {
		if !hasAudit(h, a) {
			t.Errorf("no %s audit entry", a)
		}
	}
}
