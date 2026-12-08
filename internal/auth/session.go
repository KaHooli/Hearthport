package auth

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/kahooli/hearthport/internal/crypto"
	"github.com/kahooli/hearthport/internal/store"
)

// Roles (§4.4). Roles are worked out at login and never stored permanently.
const (
	RoleAdmin = "admin"
	RoleUser  = "user"
)

// SessionData is what a session remembers about its user. It is stored
// encrypted; the cookie holds only an opaque random value (§3).
type SessionData struct {
	Username    string `json:"u"`
	DisplayName string `json:"n,omitempty"`
	Role        string `json:"r"`
	// PasswordChangeRequired limits the session to the change-password page
	// (signed in with a generated bootstrap password, §4.1).
	PasswordChangeRequired bool `json:"pcr,omitempty"`
	// OIDC sessions (§4.4). The ID token is kept only as the id_token_hint
	// for RP-initiated logout; access and refresh tokens are not kept.
	Email   string   `json:"e,omitempty"`
	Groups  []string `json:"g,omitempty"`
	AKPK    *int64   `json:"pk,omitempty"`
	IDToken string   `json:"it,omitempty"`
}

// Session is a loaded, valid session.
type Session struct {
	ID      string // hash of the cookie value; also the CSRF binding
	Kind    string
	Subject string
	Data    SessionData
}

// IsAdmin reports whether the session has the admin role.
func (s *Session) IsAdmin() bool { return s != nil && s.Data.Role == RoleAdmin }

// Sessions creates, loads and destroys server-side sessions.
type Sessions struct {
	Store  store.Store
	Keys   *crypto.Keys
	TTL    time.Duration // absolute lifetime
	Idle   time.Duration // idle timeout
	Secure bool          // HTTPS: Secure cookies with the __Host- prefix
	Log    *slog.Logger
	Now    func() time.Time
}

// touchEvery limits last-seen writes to one per session per minute.
const touchEvery = time.Minute

func (m *Sessions) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

// CookieName is the session cookie's name. On HTTPS it uses the __Host-
// prefix, which browsers only accept as Secure, host-only and Path=/.
func (m *Sessions) CookieName() string {
	if m.Secure {
		return "__Host-hearthport_session"
	}
	return "hearthport_session"
}

func aad(id string) string { return "session:" + id }

// newSession builds a session row and the cookie value that refers to it.
func (m *Sessions) newSession(kind, subject string, d SessionData) (store.Session, string, error) {
	token, err := crypto.RandomToken(32)
	if err != nil {
		return store.Session{}, "", err
	}
	id := crypto.HashToken(token)
	raw, err := json.Marshal(d)
	if err != nil {
		return store.Session{}, "", err
	}
	enc, err := m.Keys.Encrypt(raw, aad(id))
	if err != nil {
		return store.Session{}, "", err
	}
	now := m.now()
	return store.Session{ID: id, Kind: kind, Subject: subject, Data: enc,
		CreatedAt: now, LastSeenAt: now, ExpiresAt: now.Add(m.TTL)}, token, nil
}

// Start creates a session, replacing oldID if given (rotation on login), and
// sets the cookie.
func (m *Sessions) Start(ctx context.Context, w http.ResponseWriter, oldID, kind, subject string, d SessionData) (*Session, error) {
	row, token, err := m.newSession(kind, subject, d)
	if err != nil {
		return nil, err
	}
	if oldID != "" {
		err = m.Store.ReplaceSession(ctx, oldID, row)
	} else {
		err = m.Store.CreateSession(ctx, row)
	}
	if err != nil {
		return nil, err
	}
	m.setCookie(w, token, row.ExpiresAt)
	return &Session{ID: row.ID, Kind: kind, Subject: subject, Data: d}, nil
}

// Prepare builds a rotated session without saving it, for callers that save
// it inside a larger transaction (store.ChangeLocalPassword). Commit sets the
// cookie once the transaction has succeeded.
func (m *Sessions) Prepare(kind, subject string, d SessionData) (store.Session, func(http.ResponseWriter), error) {
	row, token, err := m.newSession(kind, subject, d)
	if err != nil {
		return store.Session{}, nil, err
	}
	return row, func(w http.ResponseWriter) { m.setCookie(w, token, row.ExpiresAt) }, nil
}

func (m *Sessions) setCookie(w http.ResponseWriter, token string, expires time.Time) {
	http.SetCookie(w, &http.Cookie{
		Name: m.CookieName(), Value: token, Path: "/", Expires: expires,
		HttpOnly: true, Secure: m.Secure, SameSite: http.SameSiteLaxMode,
	})
}

func (m *Sessions) clearCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: m.CookieName(), Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: m.Secure, SameSite: http.SameSiteLaxMode})
}

// Load returns the request's valid session, or nil. Expired, idle, unknown
// or undecryptable sessions are deleted and their cookie cleared.
func (m *Sessions) Load(w http.ResponseWriter, r *http.Request) (*Session, error) {
	c, err := r.Cookie(m.CookieName())
	if err != nil || c.Value == "" {
		return nil, nil
	}
	ctx := r.Context()
	id := crypto.HashToken(c.Value)
	row, err := m.Store.GetSession(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		m.clearCookie(w)
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	now := m.now()
	if !now.Before(row.ExpiresAt) || now.Sub(row.LastSeenAt) >= m.Idle {
		_ = m.Store.DeleteSession(ctx, id)
		m.clearCookie(w)
		return nil, nil
	}
	raw, err := m.Keys.Decrypt(row.Data, aad(id))
	var d SessionData
	if err == nil {
		err = json.Unmarshal(raw, &d)
	}
	if err != nil {
		m.log().Warn("discarding unreadable session", "err", err)
		_ = m.Store.DeleteSession(ctx, id)
		m.clearCookie(w)
		return nil, nil
	}
	if now.Sub(row.LastSeenAt) >= touchEvery {
		if err := m.Store.TouchSession(ctx, id, now); err != nil {
			m.log().Warn("updating session last-seen time", "err", err)
		}
	}
	return &Session{ID: id, Kind: row.Kind, Subject: row.Subject, Data: d}, nil
}

// Destroy deletes the session and clears its cookie.
func (m *Sessions) Destroy(ctx context.Context, w http.ResponseWriter, s *Session) error {
	m.clearCookie(w)
	if s == nil {
		return nil
	}
	return m.Store.DeleteSession(ctx, s.ID)
}

// Sweep deletes expired and idle sessions; the server runs it periodically.
func (m *Sessions) Sweep(ctx context.Context) (int64, error) {
	now := m.now()
	return m.Store.DeleteExpiredSessions(ctx, now, now.Add(-m.Idle))
}

func (m *Sessions) log() *slog.Logger {
	if m.Log != nil {
		return m.Log
	}
	return slog.Default()
}
