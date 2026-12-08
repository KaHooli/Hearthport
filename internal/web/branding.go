package web

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/microcosm-cc/bluemonday"
	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/extension"

	"github.com/kahooli/hearthport/internal/store"
)

// settingBranding is the settings key holding Branding as JSON.
const settingBranding = "branding"

// Limits for the branding editor.
const (
	maxTitle       = 60
	maxMessage     = 4000
	maxFooterLinks = 8
	maxLinkLabel   = 40
	maxLogoBytes   = 512 << 10
	uploadLogo     = "logo"
)

// FooterLink is one link under the login form.
type FooterLink struct {
	Label string `json:"label"`
	URL   string `json:"url"`
}

// Branding is what an admin can change about how Hearthport looks (§6).
type Branding struct {
	Title       string       `json:"title,omitempty"`
	MessageMD   string       `json:"message_md,omitempty"`
	FooterLinks []FooterLink `json:"footer_links,omitempty"`
	ThemeColor  string       `json:"theme_color,omitempty"` // #rrggbb
	LogoID      int64        `json:"logo_id,omitempty"`
}

// brandView is Branding prepared for templates.
type brandView struct {
	Title       string
	Custom      bool // an admin set a title (the tagline is then hidden)
	MessageHTML template.HTML
	FooterLinks []FooterLink
	LogoURL     string
	ThemeURL    string
	ThemeColor  string
}

// brandCache keeps the rendered branding briefly, so pages don't hit the
// database and re-render Markdown on every request.
type brandCache struct {
	mu   sync.Mutex
	view *brandView
	raw  Branding
	at   time.Time
}

const brandTTL = 10 * time.Second

var hexColor = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)

var mdPolicy = func() *bluemonday.Policy {
	p := bluemonday.UGCPolicy()
	p.RequireNoReferrerOnLinks(true)
	p.AddTargetBlankToFullyQualifiedLinks(true)
	return p
}()

var md = goldmark.New(goldmark.WithExtensions(extension.Linkify, extension.Strikethrough))

// renderMarkdown turns admin-written Markdown into safe HTML. Goldmark
// drops raw HTML by default and bluemonday removes anything else unsafe.
func renderMarkdown(src string) template.HTML {
	if strings.TrimSpace(src) == "" {
		return ""
	}
	var buf bytes.Buffer
	if err := md.Convert([]byte(src), &buf); err != nil {
		return template.HTML(template.HTMLEscapeString(src)) // #nosec G203 -- escaped
	}
	return template.HTML(mdPolicy.SanitizeBytes(buf.Bytes())) // #nosec G203 -- sanitized by bluemonday
}

func (s *Server) loadBranding(ctx context.Context) (Branding, error) {
	var b Branding
	raw, err := s.Store.GetSetting(ctx, settingBranding)
	if errors.Is(err, store.ErrNotFound) {
		return b, nil
	}
	if err != nil {
		return b, err
	}
	err = json.Unmarshal([]byte(raw), &b)
	return b, err
}

// brand returns the current branding view; errors fall back to the
// defaults so a page still renders.
func (s *Server) brand(ctx context.Context) *brandView {
	s.brandCache.mu.Lock()
	defer s.brandCache.mu.Unlock()
	if s.brandCache.view != nil && time.Since(s.brandCache.at) < brandTTL {
		return s.brandCache.view
	}
	b, err := s.loadBranding(ctx)
	if err != nil {
		s.Log.Warn("loading branding", "err", err)
		if s.brandCache.view != nil {
			return s.brandCache.view
		}
	}
	v := &brandView{Title: "Hearthport", MessageHTML: renderMarkdown(b.MessageMD), FooterLinks: b.FooterLinks, ThemeColor: b.ThemeColor}
	if b.Title != "" {
		v.Title, v.Custom = b.Title, true
	}
	if b.LogoID != 0 {
		v.LogoURL = "/branding/logo/" + strconv.FormatInt(b.LogoID, 10)
	}
	if b.ThemeColor != "" {
		sum := sha256.Sum256([]byte(b.ThemeColor))
		v.ThemeURL = "/branding/theme.css?v=" + hex.EncodeToString(sum[:4])
	}
	s.brandCache.view, s.brandCache.raw, s.brandCache.at = v, b, time.Now()
	return v
}

func (s *Server) invalidateBrand() {
	s.brandCache.mu.Lock()
	s.brandCache.view = nil
	s.brandCache.mu.Unlock()
}

// serveLogo serves an uploaded logo. Uploads are immutable (a new logo gets
// a new ID), so they can be cached for a long time. SVGs are served with a
// sandboxing CSP so a script inside one can't run if opened directly.
func (s *Server) serveLogo(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		s.errorPage(w, r, http.StatusNotFound, "")
		return
	}
	u, err := s.Store.GetUpload(r.Context(), id)
	if err != nil || u.Kind != uploadLogo {
		s.errorPage(w, r, http.StatusNotFound, "")
		return
	}
	h := w.Header()
	h.Set("Content-Type", u.ContentType)
	h.Set("Cache-Control", "public, max-age=31536000, immutable")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; sandbox")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("ETag", `"`+u.SHA256+`"`)
	if r.Header.Get("If-None-Match") == `"`+u.SHA256+`"` {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Write(u.Bytes)
}

// serveTheme serves the admin's accent colour as CSS custom properties, so
// pages need no inline styles (CSP).
func (s *Server) serveTheme(w http.ResponseWriter, r *http.Request) {
	s.brand(r.Context())
	s.brandCache.mu.Lock()
	c := s.brandCache.raw.ThemeColor
	s.brandCache.mu.Unlock()
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=86400")
	if !hexColor.MatchString(c) {
		return
	}
	on := "#142531"
	if luminance(c) < 0.4 {
		on = "#ffffff"
	}
	fmt.Fprintf(w, ":root { --accent-fill: %s; --on-accent: %s; }\n", c, on)
}

// luminance is the WCAG relative luminance of #rrggbb.
func luminance(c string) float64 {
	ch := func(i int) float64 {
		v, _ := strconv.ParseUint(c[i:i+2], 16, 8)
		x := float64(v) / 255
		if x <= 0.03928 {
			return x / 12.92
		}
		return math.Pow((x+0.055)/1.055, 2.4)
	}
	return 0.2126*ch(1) + 0.7152*ch(3) + 0.0722*ch(5)
}

// brandingPage shows the editor.
func (s *Server) brandingPage(w http.ResponseWriter, r *http.Request) {
	b, err := s.loadBranding(r.Context())
	if err != nil {
		s.Log.Error("loading branding", "err", err)
		s.errorPage(w, r, http.StatusInternalServerError, "")
		return
	}
	data := map[string]any{"Title": "Branding", "B": b, "Links": footerLinksText(b.FooterLinks)}
	if r.URL.Query().Get("saved") == "1" {
		data["Notice"] = "Branding saved."
	}
	s.render(w, r, http.StatusOK, "admin_branding", data)
}

func footerLinksText(ls []FooterLink) string {
	var sb strings.Builder
	for _, l := range ls {
		sb.WriteString(l.Label + " | " + l.URL + "\n")
	}
	return sb.String()
}

// parseFooterLinks reads "Label | https://url" lines.
func parseFooterLinks(text string) ([]FooterLink, error) {
	var out []FooterLink
	for i, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		label, raw, ok := strings.Cut(line, "|")
		label, raw = strings.TrimSpace(label), strings.TrimSpace(raw)
		if !ok || label == "" || raw == "" {
			return nil, fmt.Errorf("footer link line %d: write it as Label | https://address", i+1)
		}
		if utf8.RuneCountInString(label) > maxLinkLabel {
			return nil, fmt.Errorf("footer link line %d: the label can be at most %d characters", i+1, maxLinkLabel)
		}
		u, err := url.Parse(raw)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return nil, fmt.Errorf("footer link line %d: the address must start with https:// or http://", i+1)
		}
		out = append(out, FooterLink{Label: label, URL: u.String()})
	}
	if len(out) > maxFooterLinks {
		return nil, fmt.Errorf("at most %d footer links", maxFooterLinks)
	}
	return out, nil
}

// sniffLogo returns the content type of an allowed logo image.
func sniffLogo(b []byte) (string, bool) {
	switch ct := http.DetectContentType(b); ct {
	case "image/png", "image/jpeg", "image/gif", "image/webp":
		return ct, true
	}
	head := strings.ToLower(string(b[:min(len(b), 1024)]))
	if strings.Contains(head, "<svg") {
		return "image/svg+xml", true
	}
	return "", false
}

// saveBranding handles the editor form (multipart, for the logo).
func (s *Server) saveBranding(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	cur, err := s.loadBranding(ctx)
	if err != nil {
		s.Log.Error("loading branding", "err", err)
		s.errorPage(w, r, http.StatusInternalServerError, "")
		return
	}
	nb := Branding{
		Title:      strings.TrimSpace(r.FormValue("title")),
		MessageMD:  strings.ReplaceAll(r.FormValue("message"), "\r\n", "\n"),
		ThemeColor: strings.ToLower(strings.TrimSpace(r.FormValue("theme_color"))),
		LogoID:     cur.LogoID,
	}
	linksText := r.FormValue("footer_links")
	fail := func(msg string) {
		s.render(w, r, http.StatusUnprocessableEntity, "admin_branding", map[string]any{
			"Title": "Branding", "B": nb, "Links": linksText, "Error": msg})
	}
	if utf8.RuneCountInString(nb.Title) > maxTitle {
		fail(fmt.Sprintf("The title can be at most %d characters.", maxTitle))
		return
	}
	if utf8.RuneCountInString(nb.MessageMD) > maxMessage {
		fail(fmt.Sprintf("The message can be at most %d characters.", maxMessage))
		return
	}
	if r.FormValue("theme_default") == "1" {
		nb.ThemeColor = ""
	} else if nb.ThemeColor != "" && !hexColor.MatchString(nb.ThemeColor) {
		fail("The theme colour must look like #eab377.")
		return
	}
	if nb.FooterLinks, err = parseFooterLinks(linksText); err != nil {
		fail(err.Error() + ".")
		return
	}

	oldLogo := cur.LogoID
	if r.FormValue("remove_logo") == "1" {
		nb.LogoID = 0
	}
	if f, hdr, err := r.FormFile("logo"); err == nil {
		defer f.Close()
		if hdr.Size > maxLogoBytes {
			fail(fmt.Sprintf("The logo can be at most %d KB.", maxLogoBytes>>10))
			return
		}
		b, err := io.ReadAll(io.LimitReader(f, maxLogoBytes+1))
		if err != nil || len(b) > maxLogoBytes {
			fail(fmt.Sprintf("The logo can be at most %d KB.", maxLogoBytes>>10))
			return
		}
		ct, ok := sniffLogo(b)
		if !ok {
			fail("The logo must be a PNG, JPEG, GIF, WebP or SVG image.")
			return
		}
		sum := sha256.Sum256(b)
		id, err := s.Store.CreateUpload(ctx, store.Upload{Kind: uploadLogo, ContentType: ct, Bytes: b,
			SHA256: hex.EncodeToString(sum[:]), CreatedAt: time.Now()})
		if err != nil {
			s.Log.Error("storing logo", "err", err)
			fail("Couldn't store the logo because of a server error.")
			return
		}
		nb.LogoID = id
	} else if !errors.Is(err, http.ErrMissingFile) {
		fail("Couldn't read the uploaded logo.")
		return
	}

	raw, _ := json.Marshal(nb)
	if err := s.Store.SetSetting(ctx, settingBranding, string(raw)); err != nil {
		s.Log.Error("saving branding", "err", err)
		fail("Couldn't save because of a server error.")
		return
	}
	if oldLogo != 0 && oldLogo != nb.LogoID {
		if err := s.Store.DeleteUpload(ctx, oldLogo); err != nil {
			s.Log.Warn("deleting old logo", "err", err)
		}
	}
	s.invalidateBrand()
	s.auditLog(r, actor(sessionFrom(r)), "branding.saved", map[string]any{"logo_changed": oldLogo != nb.LogoID})
	http.Redirect(w, r, "/admin/branding?saved=1", http.StatusSeeOther)
}
