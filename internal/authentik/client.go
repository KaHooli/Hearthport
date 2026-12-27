// Package authentik is a small client for the parts of the Authentik API
// Hearthport uses (PLAN.md §4.5, §5). Error messages carry Authentik's
// status code and content type, never the token or the response body, which
// may come from any server the admin pointed Hearthport at; callers log the
// body separately when they need it.
package authentik

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
)

// maxBody caps how much of a response is read.
const maxBody = 8 << 20

// maxPages stops a runaway pagination loop.
const maxPages = 100

// Client calls the Authentik API with a bearer token.
type Client struct {
	BaseURL string // e.g. https://auth.example.com (without /api/v3)
	Token   string
	HTTP    *http.Client
}

// New returns a client for baseURL.
func New(baseURL, token string, hc *http.Client) *Client {
	if hc == nil {
		hc = http.DefaultClient
	}
	return &Client{BaseURL: strings.TrimRight(baseURL, "/"), Token: token, HTTP: hc}
}

// Error is a non-2xx answer from Authentik.
type Error struct {
	Method      string
	Path        string
	Status      int
	ContentType string
	Body        string // for the server log only; never shown to users
}

func (e *Error) Error() string {
	ct := e.ContentType
	if ct == "" {
		ct = "no content type"
	}
	return fmt.Sprintf("Authentik answered %s %s with HTTP %d (%s)", e.Method, e.Path, e.Status, ct)
}

// StatusOf returns the HTTP status of err, or 0.
func StatusOf(err error) int {
	var e *Error
	if errors.As(err, &e) {
		return e.Status
	}
	return 0
}

// Do sends a request to /api/v3{path} and decodes a JSON answer into out
// (if non-nil). body, if non-nil, is sent as JSON.
func (c *Client) Do(ctx context.Context, method, path string, query url.Values, body, out any) error {
	u := c.BaseURL + "/api/v3" + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = strings.NewReader(string(b))
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		// url.Error includes the URL, which has no secrets in it.
		return fmt.Errorf("calling Authentik: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return fmt.Errorf("reading Authentik's answer to %s %s: %w", method, path, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		b := strings.TrimSpace(string(raw))
		if len(b) > 500 {
			b = b[:500] + "…"
		}
		return &Error{Method: method, Path: path, Status: resp.StatusCode, ContentType: resp.Header.Get("Content-Type"), Body: b}
	}
	if out == nil || len(raw) == 0 {
		return nil
	}
	if !strings.Contains(resp.Header.Get("Content-Type"), "json") {
		return fmt.Errorf("the Authentik address answered %s %s with %q, not JSON; is the address right?", method, path, resp.Header.Get("Content-Type"))
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("decoding Authentik's answer to %s %s: %w", method, path, err)
	}
	return nil
}

// Page is one page of a paginated list.
type Page[T any] struct {
	Pagination struct {
		Next int `json:"next"`
	} `json:"pagination"`
	Results []T `json:"results"`
}

// List fetches every page of a list endpoint. Authentik pages some lists
// before filtering them, so a page can be short or empty while more follow:
// it follows pagination.next until it is 0 and ignores count (§5).
func List[T any](ctx context.Context, c *Client, path string, query url.Values) ([]T, error) {
	q := url.Values{}
	for k, v := range query {
		q[k] = v
	}
	if q.Get("page_size") == "" {
		q.Set("page_size", "100")
	}
	var all []T
	page := 1
	for i := 0; i < maxPages; i++ {
		q.Set("page", strconv.Itoa(page))
		var p Page[T]
		if err := c.Do(ctx, http.MethodGet, path, q, nil, &p); err != nil {
			return nil, err
		}
		all = append(all, p.Results...)
		if p.Pagination.Next <= page {
			return all, nil
		}
		page = p.Pagination.Next
	}
	return nil, fmt.Errorf("the Authentik list %s has more than %d pages", path, maxPages)
}

// App is an application as Authentik lists it.
type App struct {
	PK           string `json:"pk"`
	Slug         string `json:"slug"`
	Name         string `json:"name"`
	Group        string `json:"group"`
	LaunchURL    string `json:"launch_url"`
	MetaIcon     string `json:"meta_icon"`
	MetaIconURL  string `json:"meta_icon_url"`
	MetaDesc     string `json:"meta_description"`
	MetaPub      string `json:"meta_publisher"`
	MetaHide     bool   `json:"meta_hide"`
	OpenInNewTab bool   `json:"open_in_new_tab"`
}

// Endpoints that list one user's applications. Authentik 2026.11 moved the
// per-user list to @accessible and made the plain list an ordinary
// permission-filtered one that answers 403 to the discovery account; older
// versions read @accessible as an app slug and answer 404, or 403 to a token
// without view_application.
const (
	appsAccessiblePath = "/core/applications/@accessible/"
	appsLegacyPath     = "/core/applications/"
)

// legacyApps remembers, per Authentik base URL, that only the pre-2026.11
// list works, so logins don't pay for the 404 every time.
var legacyApps sync.Map

// AppsForUser lists the applications user pk may access. It needs
// authentik_core.view_user_applications; without it Authentik answers 400
// "User not found" (§5).
func (c *Client) AppsForUser(ctx context.Context, pk int64) ([]App, error) {
	user := strconv.FormatInt(pk, 10)
	accessible := func() ([]App, error) {
		return List[App](ctx, c, appsAccessiblePath, url.Values{"for_user": {user}})
	}
	legacy := func() ([]App, error) {
		return List[App](ctx, c, appsLegacyPath, url.Values{"for_user": {user}, "superuser_full_list": {"true"}})
	}
	if _, ok := legacyApps.Load(c.BaseURL); ok {
		apps, err := legacy()
		if StatusOf(err) != http.StatusForbidden {
			return apps, err
		}
		// Authentik was upgraded since: forget the old answer.
		legacyApps.Delete(c.BaseURL)
	}
	apps, err := accessible()
	switch StatusOf(err) {
	case http.StatusNotFound, http.StatusForbidden:
		// Before 2026.11, @accessible is an app lookup: a 404, or a 403 for
		// a token without view_application (the discovery account).
		old, lerr := legacy()
		if lerr == nil {
			legacyApps.Store(c.BaseURL, true)
			return old, nil
		}
		if StatusOf(err) == http.StatusNotFound {
			return nil, err
		}
		return nil, lerr
	}
	return apps, err
}

// User is a user as Authentik lists it.
type User struct {
	PK       int64  `json:"pk"`
	Username string `json:"username"`
	UID      string `json:"uid"`
}

// ErrUserNotFound is returned by UserPK when no user has that username.
var ErrUserNotFound = errors.New("no Authentik user with that username")

// UserPK looks up a user's pk by exact username. It needs
// authentik_core.view_user.
func (c *Client) UserPK(ctx context.Context, username string) (int64, error) {
	users, err := List[User](ctx, c, "/core/users/", url.Values{"username": {username}})
	if err != nil {
		return 0, err
	}
	for _, u := range users {
		if u.Username == username {
			return u.PK, nil
		}
	}
	return 0, ErrUserNotFound
}

// Me returns the token's own user; any valid token may call it, so it is
// the reachability check.
func (c *Client) Me(ctx context.Context) (*User, error) {
	var me struct {
		User User `json:"user"`
	}
	if err := c.Do(ctx, http.MethodGet, "/core/users/me/", nil, nil, &me); err != nil {
		return nil, err
	}
	return &me.User, nil
}

// HasApp reports whether apps contains slug.
func HasApp(apps []App, slug string) bool {
	for _, a := range apps {
		if a.Slug == slug {
			return true
		}
	}
	return false
}
