package web

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"io/fs"
	"net/http"
	"path"
	"strings"
)

//go:embed static
var staticFS embed.FS

//go:embed templates/*.html
var templateFS embed.FS

// lucideFS holds the built-in icons (Lucide, ISC licence; see lucide/LICENSE).
//
//go:embed lucide
var lucideFS embed.FS

// assets serves embedded static files. URLs carry a content hash
// (?v=…), so a matching request can be cached for a year (§5.4 groundwork).
type assets struct {
	fs     fs.FS
	hashes map[string]string // path under static/ → short sha256
}

func newAssets() *assets {
	sub, err := fs.Sub(staticFS, "static")
	if err != nil {
		panic(err)
	}
	a := &assets{fs: sub, hashes: map[string]string{}}
	err = fs.WalkDir(sub, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := fs.ReadFile(sub, p)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(b)
		a.hashes[p] = hex.EncodeToString(sum[:6])
		return nil
	})
	if err != nil {
		panic(err)
	}
	return a
}

// url returns the fingerprinted URL of a static file. An unknown name panics
// at template execution, which the template tests catch.
func (a *assets) url(name string) string {
	h, ok := a.hashes[name]
	if !ok {
		panic("unknown static asset " + name)
	}
	return "/static/" + name + "?v=" + h
}

func (a *assets) handler() http.Handler {
	files := http.FileServerFS(a.fs)
	return http.StripPrefix("/static/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := path.Clean(strings.TrimPrefix(r.URL.Path, "/"))
		h, ok := a.hashes[name]
		if !ok {
			http.NotFound(w, r) // no directory listings
			return
		}
		if r.URL.Query().Get("v") == h {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			w.Header().Set("Cache-Control", "public, max-age=300")
		}
		files.ServeHTTP(w, r)
	}))
}
