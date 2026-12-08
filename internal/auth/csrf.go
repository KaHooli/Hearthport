package auth

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/kahooli/hearthport/internal/crypto"
)

// CSRF tokens are an HMAC of what they're bound to: the session ID when
// signed in, otherwise a random pre-session cookie (for the login form). So
// nothing needs storing, and a token from one session is useless in another.
type CSRF struct {
	Keys   *crypto.Keys
	Secure bool
}

// FieldName is the form field (or X-CSRF-Token header) carrying the token.
const FieldName = "csrf"

func (c *CSRF) cookieName() string {
	if c.Secure {
		return "__Host-hearthport_csrf"
	}
	return "hearthport_csrf"
}

func (c *CSRF) binding(w http.ResponseWriter, r *http.Request, s *Session, create bool) string {
	if s != nil {
		return "s:" + s.ID
	}
	if ck, err := r.Cookie(c.cookieName()); err == nil && len(ck.Value) >= 22 {
		return "p:" + ck.Value
	}
	if !create {
		return ""
	}
	v, err := crypto.RandomToken(24)
	if err != nil {
		return ""
	}
	http.SetCookie(w, &http.Cookie{Name: c.cookieName(), Value: v, Path: "/", HttpOnly: true,
		Secure: c.Secure, SameSite: http.SameSiteLaxMode})
	// Make the new value visible to a check later in this request.
	r.AddCookie(&http.Cookie{Name: c.cookieName(), Value: v})
	return "p:" + v
}

// Token returns the token for forms on this page, setting the pre-session
// cookie if there's no session yet.
func (c *CSRF) Token(w http.ResponseWriter, r *http.Request, s *Session) string {
	b := c.binding(w, r, s, true)
	if b == "" {
		return ""
	}
	return c.Keys.Sign("csrf", b)
}

// Valid checks a state-changing request: the token must match its binding,
// and a present Origin header must be this site.
func (c *CSRF) Valid(r *http.Request, s *Session, publicHost string) bool {
	if o := r.Header.Get("Origin"); o != "" && o != "null" {
		u, err := url.Parse(o)
		host := r.Host
		if publicHost != "" {
			host = publicHost
		}
		if err != nil || !strings.EqualFold(u.Host, host) {
			return false
		}
	}
	tok := r.Header.Get("X-CSRF-Token")
	if tok == "" {
		tok = r.PostFormValue(FieldName)
	}
	b := c.binding(nil, r, s, false)
	return tok != "" && b != "" && c.Keys.Verify("csrf", b, tok)
}
