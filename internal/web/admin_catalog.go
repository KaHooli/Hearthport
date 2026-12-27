package web

import (
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"

	"github.com/kahooli/hearthport/internal/catalog"
	"github.com/kahooli/hearthport/internal/discovery"
	"github.com/kahooli/hearthport/internal/store"
)

// /admin/catalog (§5.1): services, categories with their sections, and
// Authentik apps that aren't arranged yet. Plain forms that redirect after
// each change; reordering is by up/down buttons.

const (
	maxServiceName   = 80
	maxDescription   = 300
	maxInstructions  = 8000
	maxNote          = 1000
	maxCategoryName  = 40
	maxSectionTitle  = 60
	maxCategoryIntro = 4000
	maxGroups        = 20
)

// builtinIcon returns the inline SVG of a built-in icon, or nothing.
func builtinIcon(name string) template.HTML {
	if !catalog.IsBuiltinIcon(name) {
		return ""
	}
	b, err := fs.ReadFile(lucideFS, "lucide/"+name+".svg")
	if err != nil {
		return ""
	}
	return template.HTML(b) // #nosec G203 -- embedded, trusted SVG from the binary
}

func (s *Server) catalogAudit(r *http.Request, action string, detail map[string]any) store.AuditEntry {
	if detail == nil {
		detail = map[string]any{}
	}
	detail["ip"] = clientIP(r, s.Config.TrustedProxies).String()
	b, _ := json.Marshal(detail)
	return store.AuditEntry{At: time.Now(), Actor: actor(sessionFrom(r)), Action: action, Detail: string(b)}
}

// catalogDone finishes a write: on success it clears the cache and
// redirects, otherwise it shows why.
func (s *Server) catalogDone(w http.ResponseWriter, r *http.Request, err error, to string) {
	switch {
	case err == nil:
		s.invalidateCatalog()
		http.Redirect(w, r, to, http.StatusSeeOther) // #nosec G710 -- callers pass a fixed local path
	case errors.Is(err, store.ErrNotFound):
		s.errorPage(w, r, http.StatusNotFound, "That catalog entry no longer exists.")
	case errors.Is(err, store.ErrConflict):
		s.errorPage(w, r, http.StatusConflict, "That slug or Authentik app is already in the catalog.")
	case errors.Is(err, store.ErrNotEmpty):
		s.errorPage(w, r, http.StatusConflict, "The template can only be applied to an empty catalog.")
	default:
		s.Log.Error("saving catalog", "err", err)
		s.errorPage(w, r, http.StatusInternalServerError, "Couldn't save because of a server error.")
	}
}

func pathID(r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	return id, err == nil && id > 0
}

func formID(r *http.Request, name string) int64 {
	id, _ := strconv.ParseInt(r.FormValue(name), 10, 64)
	return id
}

// freshCatalog reads the catalog from the database, for admin pages and
// writes, which must not work from a stale copy.
func (s *Server) freshCatalog(w http.ResponseWriter, r *http.Request) (*store.Catalog, bool) {
	cat, err := s.Store.GetCatalog(r.Context())
	if err != nil {
		s.dbError(w, r, err)
		return nil, false
	}
	return cat, true
}

// ---- Services tab ----

type serviceRow struct {
	store.Service
	Placements int
}

func (s *Server) catalogServices(w http.ResponseWriter, r *http.Request) {
	cat, ok := s.freshCatalog(w, r)
	if !ok {
		return
	}
	rows := make([]serviceRow, 0, len(cat.Services))
	for _, svc := range cat.Services {
		rows = append(rows, serviceRow{Service: svc, Placements: len(cat.PlacementsOf(svc.ID))})
	}
	s.render(w, r, http.StatusOK, "admin_catalog", map[string]any{
		"Title": "Catalog", "Tab": "services", "Services": rows, "Notice": catalogNotice(r),
	})
}

func catalogNotice(r *http.Request) string {
	switch r.URL.Query().Get("done") {
	case "saved":
		return "Saved."
	case "deleted":
		return "Deleted."
	case "template":
		return "The Media server template has been added. Rename, delete or add services to its categories."
	}
	return ""
}

// serviceForm is what the service editor shows.
type serviceForm struct {
	Svc        store.Service
	IconURL    string // Icon when it is a URL
	IconName   string // Icon when it is a built-in name
	Links      map[string]string
	GroupsText string
	Placed     map[int64]bool
	Notes      map[int64]string
	AppName    string // the Authentik app's own name, when known
}

func (s *Server) newServiceForm(cat *store.Catalog, svc store.Service) serviceForm {
	f := serviceForm{Svc: svc, Links: map[string]string{}, Placed: map[int64]bool{}, Notes: map[int64]string{},
		GroupsText: strings.Join(svc.Groups, ", ")}
	if catalog.ValidURL(svc.Icon) {
		f.IconURL = svc.Icon
	} else {
		f.IconName = svc.Icon
	}
	for _, l := range svc.AppLinks {
		f.Links[l.Platform] = l.URL
	}
	if svc.ID != 0 {
		for _, p := range cat.PlacementsOf(svc.ID) {
			f.Placed[p.SectionID] = true
			f.Notes[p.SectionID] = p.NoteMD
		}
	}
	return f
}

func (s *Server) renderServiceForm(w http.ResponseWriter, r *http.Request, status int, cat *store.Catalog, f serviceForm, msg string) {
	title := "New service"
	if f.Svc.ID != 0 {
		title = "Edit " + f.Svc.Name
	}
	s.render(w, r, status, "admin_service", map[string]any{
		"Title": "Catalog", "Heading": title, "F": f, "Categories": cat.Categories, "Error": msg,
		"Platforms": catalog.Platforms, "Icons": catalog.BuiltinIcons,
	})
}

func (s *Server) newService(w http.ResponseWriter, r *http.Request) {
	cat, ok := s.freshCatalog(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	svc := store.Service{Source: store.SourceLink, NewTab: true, Enabled: true, Visibility: store.VisibleAll}
	if q.Get("source") == store.SourceAuthentik {
		svc.Source = store.SourceAuthentik
		svc.AKSlug = strings.TrimSpace(q.Get("slug"))
		if a, ok := s.knownApp(r, svc.AKSlug); ok {
			svc.Name, svc.NewTab = a.Name, a.NewTab
		}
	}
	f := s.newServiceForm(cat, svc)
	if a, ok := s.knownApp(r, svc.AKSlug); ok {
		f.AppName = a.Name
	}
	s.renderServiceForm(w, r, http.StatusOK, cat, f, "")
}

func (s *Server) editService(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r)
	if !ok {
		s.errorPage(w, r, http.StatusNotFound, "")
		return
	}
	cat, ok := s.freshCatalog(w, r)
	if !ok {
		return
	}
	svc := cat.Service(id)
	if svc == nil {
		s.errorPage(w, r, http.StatusNotFound, "")
		return
	}
	f := s.newServiceForm(cat, *svc)
	if a, ok := s.knownApp(r, svc.AKSlug); ok {
		f.AppName = a.Name
	}
	s.renderServiceForm(w, r, http.StatusOK, cat, f, "")
}

// saveService handles both the new and the edit form (multipart, for the
// icon upload).
func (s *Server) saveService(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	cat, ok := s.freshCatalog(w, r)
	if !ok {
		return
	}
	var cur *store.Service
	if chi.URLParam(r, "id") != "" {
		id, ok := pathID(r)
		if cur = cat.Service(id); !ok || cur == nil {
			s.errorPage(w, r, http.StatusNotFound, "")
			return
		}
	}
	svc, placements, f, msg := parseServiceForm(r, cat, cur)
	fail := func(status int, msg string) { s.renderServiceForm(w, r, status, cat, f, msg) }
	if msg != "" {
		fail(http.StatusUnprocessableEntity, msg)
		return
	}
	oldUpload := svc.IconUploadID
	if r.FormValue("remove_icon") == "1" {
		svc.IconUploadID = nil
	}
	newUpload, msg := s.readImageUpload(r, "icon_file", uploadService, "icon")
	if msg != "" {
		fail(http.StatusUnprocessableEntity, msg)
		return
	}
	if newUpload != 0 {
		svc.IconUploadID = &newUpload
	}
	action := "catalog.service_created"
	if svc.ID != 0 {
		action = "catalog.service_updated"
	}
	id, err := s.Store.SaveService(ctx, svc, placements, s.catalogAudit(r, action, map[string]any{
		"name": svc.Name, "source": svc.Source, "ak_slug": svc.AKSlug, "placements": len(placements)}))
	if err != nil {
		if newUpload != 0 {
			s.dropUploads(ctx, []int64{newUpload})
		}
		if errors.Is(err, store.ErrConflict) {
			f.Svc.IconUploadID = oldUpload
			fail(http.StatusConflict, "Another service already uses the Authentik app "+strconv.Quote(svc.AKSlug)+". Edit that one instead.")
			return
		}
		s.catalogDone(w, r, err, "")
		return
	}
	if oldUpload != nil && (svc.IconUploadID == nil || *svc.IconUploadID != *oldUpload) {
		s.dropUploads(ctx, []int64{*oldUpload})
	}
	s.catalogDone(w, r, nil, "/admin/catalog?done=saved#service-"+strconv.FormatInt(id, 10))
}

// parseServiceForm reads and checks the service form. It returns a message
// for the admin when something is wrong, along with the form to show again.
func parseServiceForm(r *http.Request, cat *store.Catalog, cur *store.Service) (store.Service, []store.Placement, serviceForm, string) {
	trim := func(k string) string { return strings.TrimSpace(r.FormValue(k)) }
	svc := store.Service{
		Source: trim("source"), AKSlug: trim("ak_slug"), Name: trim("name"), URL: trim("url"),
		Description: trim("description"), InstructionsMD: strings.ReplaceAll(r.FormValue("instructions"), "\r\n", "\n"),
		NewTab: r.FormValue("new_tab") == "1", Enabled: r.FormValue("enabled") == "1",
		Visibility: trim("visibility"),
	}
	if cur != nil {
		svc.ID, svc.Source, svc.IconUploadID = cur.ID, cur.Source, cur.IconUploadID
	}
	iconName, iconURL := trim("icon_name"), trim("icon_url")
	svc.Icon = iconName
	if iconURL != "" {
		svc.Icon = iconURL
	}
	for _, p := range catalog.Platforms {
		if u := trim("link_" + p.Key); u != "" {
			svc.AppLinks = append(svc.AppLinks, store.AppLink{Platform: p.Key, URL: u})
		}
	}
	groupsText := r.FormValue("groups")
	for _, g := range strings.Split(groupsText, ",") {
		if g = strings.TrimSpace(g); g != "" && !slices.Contains(svc.Groups, g) {
			svc.Groups = append(svc.Groups, g)
		}
	}

	// Placements keep their position in sections they were already in; new
	// ones go last.
	existing := map[int64]store.Placement{}
	if cur != nil {
		for _, p := range cat.PlacementsOf(cur.ID) {
			existing[p.SectionID] = p
		}
	}
	var placements []store.Placement
	for _, v := range r.Form["place"] {
		sid, _ := strconv.ParseInt(v, 10, 64)
		sec := cat.Section(sid)
		if sec == nil || slices.ContainsFunc(placements, func(p store.Placement) bool { return p.SectionID == sid }) {
			continue
		}
		p := store.Placement{SectionID: sid, NoteMD: strings.TrimSpace(strings.ReplaceAll(r.FormValue("note_"+v), "\r\n", "\n"))}
		if old, ok := existing[sid]; ok {
			p.SortOrder = old.SortOrder
		} else {
			for _, q := range sec.Placements {
				p.SortOrder = max(p.SortOrder, q.SortOrder)
			}
			p.SortOrder++
		}
		placements = append(placements, p)
	}

	f := serviceForm{Svc: svc, IconName: iconName, IconURL: iconURL, Links: map[string]string{}, GroupsText: groupsText,
		Placed: map[int64]bool{}, Notes: map[int64]string{}}
	for _, l := range svc.AppLinks {
		f.Links[l.Platform] = l.URL
	}
	for _, v := range r.Form["place"] {
		sid, _ := strconv.ParseInt(v, 10, 64)
		f.Placed[sid] = true
	}
	for _, sec := range allSections(cat) {
		f.Notes[sec.ID] = r.FormValue("note_" + strconv.FormatInt(sec.ID, 10))
	}

	switch {
	case svc.Source != store.SourceAuthentik && svc.Source != store.SourceLink:
		return svc, nil, f, "Choose whether this is an Authentik app or a custom link."
	case svc.Name == "":
		return svc, nil, f, "Give the service a name."
	case utf8.RuneCountInString(svc.Name) > maxServiceName:
		return svc, nil, f, fmt.Sprintf("The name can be at most %d characters.", maxServiceName)
	case utf8.RuneCountInString(svc.Description) > maxDescription:
		return svc, nil, f, fmt.Sprintf("The description can be at most %d characters.", maxDescription)
	case utf8.RuneCountInString(svc.InstructionsMD) > maxInstructions:
		return svc, nil, f, fmt.Sprintf("The instructions can be at most %d characters.", maxInstructions)
	case svc.Source == store.SourceAuthentik && !validAKSlug(svc.AKSlug):
		return svc, nil, f, "Enter the Authentik application's slug: lower-case letters, digits, hyphens and underscores."
	case svc.Source == store.SourceLink && svc.URL == "":
		return svc, nil, f, "A custom link needs a launch URL."
	case svc.URL != "" && !catalog.ValidURL(svc.URL):
		return svc, nil, f, "The launch URL must start with https:// or http://."
	case iconURL != "" && !catalog.ValidURL(iconURL):
		return svc, nil, f, "The icon URL must start with https:// or http://."
	case iconURL == "" && iconName != "" && !catalog.IsBuiltinIcon(iconName):
		return svc, nil, f, "Pick a built-in icon from the list."
	}
	for _, l := range svc.AppLinks {
		if !catalog.ValidURL(l.URL) {
			return svc, nil, f, "The " + catalog.PlatformLabel(l.Platform) + " app link must start with https:// or http://."
		}
	}
	for _, p := range placements {
		if utf8.RuneCountInString(p.NoteMD) > maxNote {
			return svc, nil, f, fmt.Sprintf("Notes can be at most %d characters.", maxNote)
		}
	}
	if svc.Source == store.SourceLink {
		if svc.Visibility != store.VisibleGroups {
			svc.Visibility, svc.Groups = store.VisibleAll, nil
		} else if len(svc.Groups) == 0 {
			return svc, nil, f, "List the Authentik groups that may see this link, or make it visible to everyone."
		} else if len(svc.Groups) > maxGroups {
			return svc, nil, f, fmt.Sprintf("A link can be limited to at most %d groups.", maxGroups)
		}
	} else {
		// Authentik decides who sees an Authentik app (§5).
		svc.Visibility, svc.Groups = store.VisibleAll, nil
	}
	f.Svc = svc
	return svc, placements, f, ""
}

func validAKSlug(s string) bool {
	if s == "" || len(s) > 50 {
		return false
	}
	for _, c := range s {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

func allSections(cat *store.Catalog) []store.Section {
	var out []store.Section
	for _, c := range cat.Categories {
		out = append(out, c.Sections...)
	}
	return out
}

func (s *Server) deleteService(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r)
	if !ok {
		s.errorPage(w, r, http.StatusNotFound, "")
		return
	}
	cat, ok := s.freshCatalog(w, r)
	if !ok {
		return
	}
	svc := cat.Service(id)
	if svc == nil {
		s.errorPage(w, r, http.StatusNotFound, "")
		return
	}
	err := s.Store.DeleteService(r.Context(), id, s.catalogAudit(r, "catalog.service_deleted", map[string]any{"name": svc.Name}))
	if err == nil && svc.IconUploadID != nil {
		s.dropUploads(r.Context(), []int64{*svc.IconUploadID})
	}
	s.catalogDone(w, r, err, "/admin/catalog?done=deleted")
}

// ---- Categories & sections tab ----

func (s *Server) catalogCategories(w http.ResponseWriter, r *http.Request) {
	cat, ok := s.freshCatalog(w, r)
	if !ok {
		return
	}
	s.render(w, r, http.StatusOK, "admin_catalog", map[string]any{
		"Title": "Catalog", "Tab": "categories", "Cat": cat, "Notice": catalogNotice(r), "Icons": catalog.BuiltinIcons,
		"Kinds": []string{store.KindRequest, store.KindConsume, store.KindOther},
	})
}

func (s *Server) saveCategory(w http.ResponseWriter, r *http.Request) {
	c := store.Category{
		Name: strings.TrimSpace(r.FormValue("name")), Slug: strings.TrimSpace(r.FormValue("slug")),
		Icon: strings.TrimSpace(r.FormValue("icon")), IntroMD: strings.ReplaceAll(r.FormValue("intro"), "\r\n", "\n"),
	}
	if chi.URLParam(r, "id") != "" {
		id, ok := pathID(r)
		if !ok {
			s.errorPage(w, r, http.StatusNotFound, "")
			return
		}
		c.ID = id
	}
	if c.Slug == "" {
		c.Slug = catalog.Slugify(c.Name)
	}
	var msg string
	switch {
	case c.Name == "" || utf8.RuneCountInString(c.Name) > maxCategoryName:
		msg = fmt.Sprintf("A category needs a name of at most %d characters.", maxCategoryName)
	case !catalog.ValidSlug(c.Slug):
		msg = "The slug must be lower-case letters and digits separated by single hyphens, and can't be \"other\"."
	case c.Icon != "" && !catalog.IsBuiltinIcon(c.Icon):
		msg = "Pick a built-in icon from the list."
	case utf8.RuneCountInString(c.IntroMD) > maxCategoryIntro:
		msg = fmt.Sprintf("The intro can be at most %d characters.", maxCategoryIntro)
	}
	if msg != "" {
		s.errorPage(w, r, http.StatusUnprocessableEntity, msg)
		return
	}
	action := "catalog.category_created"
	if c.ID != 0 {
		action = "catalog.category_updated"
	}
	id, err := s.Store.SaveCategory(r.Context(), c, s.catalogAudit(r, action, map[string]any{"name": c.Name, "slug": c.Slug}))
	s.catalogDone(w, r, err, fmt.Sprintf("/admin/catalog/categories?done=saved#category-%d", id))
}

func (s *Server) deleteCategory(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r)
	if !ok {
		s.errorPage(w, r, http.StatusNotFound, "")
		return
	}
	err := s.Store.DeleteCategory(r.Context(), id, s.catalogAudit(r, "catalog.category_deleted", map[string]any{"id": id}))
	s.catalogDone(w, r, err, "/admin/catalog/categories?done=deleted")
}

func (s *Server) saveSection(w http.ResponseWriter, r *http.Request) {
	sec := store.Section{Title: strings.TrimSpace(r.FormValue("title")), Kind: r.FormValue("kind"), CategoryID: formID(r, "category_id")}
	if chi.URLParam(r, "id") != "" {
		id, ok := pathID(r)
		if !ok {
			s.errorPage(w, r, http.StatusNotFound, "")
			return
		}
		sec.ID = id
	}
	switch {
	case sec.Title == "" || utf8.RuneCountInString(sec.Title) > maxSectionTitle:
		s.errorPage(w, r, http.StatusUnprocessableEntity, fmt.Sprintf("A section needs a title of at most %d characters.", maxSectionTitle))
		return
	case sec.Kind != store.KindRequest && sec.Kind != store.KindConsume && sec.Kind != store.KindOther:
		s.errorPage(w, r, http.StatusUnprocessableEntity, "Choose a section type.")
		return
	}
	if sec.ID == 0 {
		cat, ok := s.freshCatalog(w, r)
		if !ok {
			return
		}
		if cat.Category(sec.CategoryID) == nil {
			s.errorPage(w, r, http.StatusNotFound, "That category no longer exists.")
			return
		}
	}
	action := "catalog.section_created"
	if sec.ID != 0 {
		action = "catalog.section_updated"
	}
	_, err := s.Store.SaveSection(r.Context(), sec, s.catalogAudit(r, action, map[string]any{"title": sec.Title, "kind": sec.Kind}))
	s.catalogDone(w, r, err, "/admin/catalog/categories?done=saved")
}

func (s *Server) deleteSection(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r)
	if !ok {
		s.errorPage(w, r, http.StatusNotFound, "")
		return
	}
	err := s.Store.DeleteSection(r.Context(), id, s.catalogAudit(r, "catalog.section_deleted", map[string]any{"id": id}))
	s.catalogDone(w, r, err, "/admin/catalog/categories?done=deleted")
}

// moved returns ids with id moved one place up or down, and whether it
// moved at all.
func moved(ids []int64, id int64, dir string) ([]int64, bool) {
	i := slices.Index(ids, id)
	j := i - 1
	if dir == "down" {
		j = i + 1
	}
	if i < 0 || j < 0 || j >= len(ids) {
		return ids, false
	}
	out := slices.Clone(ids)
	out[i], out[j] = out[j], out[i]
	return out, true
}

func (s *Server) moveCategory(w http.ResponseWriter, r *http.Request) {
	id, _ := pathID(r)
	cat, ok := s.freshCatalog(w, r)
	if !ok {
		return
	}
	var ids []int64
	for _, c := range cat.Categories {
		ids = append(ids, c.ID)
	}
	to := fmt.Sprintf("/admin/catalog/categories#category-%d", id)
	if ids, ok = moved(ids, id, r.FormValue("dir")); !ok {
		http.Redirect(w, r, to, http.StatusSeeOther) // #nosec G710 -- a local path with a numeric fragment
		return
	}
	err := s.Store.ReorderCategories(r.Context(), ids, s.catalogAudit(r, "catalog.reordered", map[string]any{"categories": ids}))
	s.catalogDone(w, r, err, to)
}

func (s *Server) moveSection(w http.ResponseWriter, r *http.Request) {
	id, _ := pathID(r)
	cat, ok := s.freshCatalog(w, r)
	if !ok {
		return
	}
	sec := cat.Section(id)
	if sec == nil {
		s.errorPage(w, r, http.StatusNotFound, "")
		return
	}
	var ids []int64
	for _, x := range cat.Category(sec.CategoryID).Sections {
		ids = append(ids, x.ID)
	}
	to := fmt.Sprintf("/admin/catalog/categories#section-%d", id)
	if ids, ok = moved(ids, id, r.FormValue("dir")); !ok {
		http.Redirect(w, r, to, http.StatusSeeOther) // #nosec G710 -- a local path with a numeric fragment
		return
	}
	err := s.Store.ReorderSections(r.Context(), ids, s.catalogAudit(r, "catalog.reordered", map[string]any{"sections": ids}))
	s.catalogDone(w, r, err, to)
}

func (s *Server) movePlacement(w http.ResponseWriter, r *http.Request) {
	secID, svcID := formID(r, "section_id"), formID(r, "service_id")
	cat, ok := s.freshCatalog(w, r)
	if !ok {
		return
	}
	sec := cat.Section(secID)
	if sec == nil {
		s.errorPage(w, r, http.StatusNotFound, "")
		return
	}
	var ids []int64
	for _, p := range sec.Placements {
		ids = append(ids, p.ServiceID)
	}
	to := fmt.Sprintf("/admin/catalog/categories#section-%d", secID)
	if ids, ok = moved(ids, svcID, r.FormValue("dir")); !ok {
		http.Redirect(w, r, to, http.StatusSeeOther) // #nosec G710 -- a local path with a numeric fragment
		return
	}
	err := s.Store.ReorderPlacements(r.Context(), secID, ids, s.catalogAudit(r, "catalog.reordered", map[string]any{"section": secID, "services": ids}))
	s.catalogDone(w, r, err, to)
}

func (s *Server) applyTemplate(w http.ResponseWriter, r *http.Request) {
	err := s.Store.ApplyStarterTemplate(r.Context(), catalog.StarterTemplate(), s.catalogAudit(r, "catalog.template_applied", map[string]any{"template": "media-server"}))
	s.catalogDone(w, r, err, "/admin/catalog/categories?done=template")
}

// ---- Unplaced apps tab ----

type unplacedApp struct {
	discovery.App
	ServiceID int64 // its service, if it has one without placements
}

// adminApps are the Authentik apps the catalog admin can see: their own
// list (OIDC admins) plus every app in any user's cached list. The
// discovery account can only list apps for a given user, so there is no
// complete list (§5).
func (s *Server) adminApps(r *http.Request) []discovery.App {
	seen := map[string]bool{}
	var out []discovery.App
	for _, a := range append(appsFrom(r).Result.Apps, s.Discovery.Known()...) {
		if !seen[a.Slug] {
			seen[a.Slug] = true
			out = append(out, a)
		}
	}
	slices.SortFunc(out, func(a, b discovery.App) int { return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)) })
	return out
}

func (s *Server) knownApp(r *http.Request, slug string) (discovery.App, bool) {
	for _, a := range s.adminApps(r) {
		if a.Slug == slug {
			return a, true
		}
	}
	return discovery.App{}, false
}

func (s *Server) catalogUnplaced(w http.ResponseWriter, r *http.Request) {
	cat, ok := s.freshCatalog(w, r)
	if !ok {
		return
	}
	bySlug := map[string]*store.Service{}
	for i := range cat.Services {
		if svc := &cat.Services[i]; svc.Source == store.SourceAuthentik {
			bySlug[svc.AKSlug] = svc
		}
	}
	var apps []unplacedApp
	for _, a := range s.adminApps(r) {
		svc := bySlug[a.Slug]
		switch {
		case svc == nil:
			apps = append(apps, unplacedApp{App: a})
		case len(cat.PlacementsOf(svc.ID)) == 0:
			apps = append(apps, unplacedApp{App: a, ServiceID: svc.ID})
		}
	}
	st := appsFrom(r)
	s.render(w, r, http.StatusOK, "admin_catalog", map[string]any{
		"Title": "Catalog", "Tab": "unplaced", "Apps": apps, "Local": st.Local, "AppsError": st.Err != nil && !st.Local,
		"Stale": st.Result.Stale,
	})
}

func newServiceURL(a discovery.App) string {
	return "/admin/catalog/services/new?source=authentik&slug=" + url.QueryEscape(a.Slug)
}
