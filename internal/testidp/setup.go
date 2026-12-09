package testidp

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

// setupState is an in-memory Authentik for the "Set up with Authentik" API
// calls. Objects are plain JSON maps per collection.
type setupState struct {
	objs    map[string][]map[string]any
	nextPK  int
	Creates int // objects created, to check a second run creates none
	// Fail makes requests whose path contains this string answer 500.
	Fail string
	// Version is what /admin/version/ reports.
	Version     string
	RolePerms   map[string][]string
	RoleUsers   map[string][]any
	GroupUsers  map[string][]any
	TokenKeys   map[string]string
	RedirectURI string
	LogoutURI   string
}

// SetupState gives tests access to the in-memory objects. Callers must not
// use it concurrently with requests.
func (i *IdP) SetupState() *setupState { return i.setup }

// Objects returns the objects in a collection (e.g. "providers").
func (s *setupState) Objects(coll string) []map[string]any { return s.objs[coll] }

func (i *IdP) registerSetup(mux *http.ServeMux) {
	i.SetupToken = "one-time-setup-token"
	i.setup = &setupState{objs: map[string][]map[string]any{}, nextPK: 100, Version: "2026.8.3",
		RolePerms: map[string][]string{}, RoleUsers: map[string][]any{}, GroupUsers: map[string][]any{}, TokenKeys: map[string]string{}}
	st := i.setup
	for _, s := range []string{"openid", "profile", "email"} {
		st.add("scopemappings", map[string]any{"name": "authentik default OAuth Mapping: OpenID '" + s + "'", "managed": "goauthentik.io/providers/oauth2/scope-" + s, "scope_name": s})
	}
	st.add("flows", map[string]any{"slug": "default-provider-authorization-implicit-consent", "designation": "authorization"})
	st.add("flows", map[string]any{"slug": "default-provider-invalidation-flow", "designation": "invalidation"})
	st.Creates = 0

	h := func(pattern string, fn func(http.ResponseWriter, *http.Request)) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			if !i.apiAuth(w, r) {
				return
			}
			i.mu.Lock()
			fail := st.Fail != "" && strings.Contains(r.URL.Path, st.Fail)
			i.mu.Unlock()
			if fail {
				w.Header().Set("Content-Type", "text/html")
				w.WriteHeader(500)
				w.Write([]byte("<html>internal detail that must not leak</html>"))
				return
			}
			fn(w, r)
		})
	}
	h("GET /api/v3/admin/version/", func(w http.ResponseWriter, r *http.Request) {
		i.mu.Lock()
		v := st.Version
		i.mu.Unlock()
		writeJSON(w, 200, map[string]any{"version_current": v})
	})
	h("GET /api/v3/crypto/certificatekeypairs/", func(w http.ResponseWriter, r *http.Request) { i.list(w, r, "keys") })
	h("POST /api/v3/crypto/certificatekeypairs/generate/", func(w http.ResponseWriter, r *http.Request) {
		b := body(r)
		i.create(w, "keys", map[string]any{"name": b["common_name"]})
	})
	h("GET /api/v3/propertymappings/provider/scope/", func(w http.ResponseWriter, r *http.Request) { i.list(w, r, "scopemappings") })
	h("POST /api/v3/propertymappings/provider/scope/", func(w http.ResponseWriter, r *http.Request) { i.create(w, "scopemappings", body(r)) })
	h("PATCH /api/v3/propertymappings/provider/scope/{pk}/", func(w http.ResponseWriter, r *http.Request) {
		i.patch(w, r, "scopemappings", "pk", r.PathValue("pk"))
	})
	h("GET /api/v3/flows/instances/", func(w http.ResponseWriter, r *http.Request) { i.list(w, r, "flows") })
	h("GET /api/v3/providers/oauth2/", func(w http.ResponseWriter, r *http.Request) { i.list(w, r, "providers") })
	h("POST /api/v3/providers/oauth2/", func(w http.ResponseWriter, r *http.Request) {
		b := body(r)
		if _, ok := b["client_id"]; !ok {
			b["client_id"] = fmt.Sprintf("generated-client-%d", st.nextPK)
			b["client_secret"] = fmt.Sprintf("generated-secret-%d", st.nextPK)
		}
		o := i.create(w, "providers", b)
		i.applyProvider(o)
	})
	h("PATCH /api/v3/providers/oauth2/{pk}/", func(w http.ResponseWriter, r *http.Request) {
		if o := i.patch(w, r, "providers", "pk", r.PathValue("pk")); o != nil {
			i.applyProvider(o)
		}
	})
	h("POST /api/v3/core/applications/", func(w http.ResponseWriter, r *http.Request) {
		b := body(r)
		b["pbm_uuid"] = fmt.Sprintf("pbm-%v", b["slug"])
		i.create(w, "applications", b)
	})
	h("PATCH /api/v3/core/applications/{slug}/", func(w http.ResponseWriter, r *http.Request) {
		i.patch(w, r, "applications", "slug", r.PathValue("slug"))
	})
	h("GET /api/v3/core/groups/", func(w http.ResponseWriter, r *http.Request) { i.list(w, r, "groups") })
	h("POST /api/v3/core/groups/", func(w http.ResponseWriter, r *http.Request) { i.create(w, "groups", body(r)) })
	h("POST /api/v3/core/groups/{pk}/add_user/", func(w http.ResponseWriter, r *http.Request) {
		i.mu.Lock()
		st.GroupUsers[r.PathValue("pk")] = appendOnce(st.GroupUsers[r.PathValue("pk")], body(r)["pk"])
		i.mu.Unlock()
		w.WriteHeader(204)
	})
	h("GET /api/v3/policies/bindings/", func(w http.ResponseWriter, r *http.Request) { i.list(w, r, "bindings") })
	h("POST /api/v3/policies/bindings/", func(w http.ResponseWriter, r *http.Request) { i.create(w, "bindings", body(r)) })
	h("POST /api/v3/core/users/service_account/", func(w http.ResponseWriter, r *http.Request) {
		b := body(r)
		i.mu.Lock()
		st.nextPK++
		pk := st.nextPK
		st.Creates++
		st.objs["users"] = append(st.objs["users"], map[string]any{"pk": pk, "username": b["name"], "type": "service_account"})
		i.mu.Unlock()
		writeJSON(w, 201, map[string]any{"user_pk": pk, "username": b["name"], "token": "app-password-not-for-api"})
	})
	h("GET /api/v3/core/tokens/{id}/", func(w http.ResponseWriter, r *http.Request) {
		i.mu.Lock()
		_, ok := st.TokenKeys[r.PathValue("id")]
		i.mu.Unlock()
		if !ok {
			writeJSON(w, 404, map[string]string{"detail": "Not found."})
			return
		}
		writeJSON(w, 200, map[string]any{"identifier": r.PathValue("id")})
	})
	h("POST /api/v3/core/tokens/", func(w http.ResponseWriter, r *http.Request) {
		b := body(r)
		if b["intent"] != "api" {
			writeJSON(w, 400, map[string]string{"intent": "expected api"})
			return
		}
		id, _ := b["identifier"].(string)
		i.mu.Lock()
		st.Creates++
		st.TokenKeys[id] = fmt.Sprintf("discovery-key-%d", st.nextPK)
		i.APIToken = st.TokenKeys[id]
		i.mu.Unlock()
		writeJSON(w, 201, map[string]any{"identifier": id})
	})
	h("GET /api/v3/core/tokens/{id}/view_key/", func(w http.ResponseWriter, r *http.Request) {
		i.mu.Lock()
		k := st.TokenKeys[r.PathValue("id")]
		i.mu.Unlock()
		writeJSON(w, 200, map[string]any{"key": k})
	})
	h("GET /api/v3/rbac/roles/", func(w http.ResponseWriter, r *http.Request) { i.list(w, r, "roles") })
	h("POST /api/v3/rbac/roles/", func(w http.ResponseWriter, r *http.Request) { i.create(w, "roles", body(r)) })
	h("POST /api/v3/rbac/permissions/assigned_by_roles/{pk}/assign/", func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			Permissions []string `json:"permissions"`
		}
		_ = json.NewDecoder(r.Body).Decode(&b)
		i.mu.Lock()
		st.RolePerms[r.PathValue("pk")] = b.Permissions
		i.mu.Unlock()
		writeJSON(w, 200, []any{})
	})
	h("POST /api/v3/rbac/roles/{pk}/add_user/", func(w http.ResponseWriter, r *http.Request) {
		i.mu.Lock()
		st.RoleUsers[r.PathValue("pk")] = appendOnce(st.RoleUsers[r.PathValue("pk")], body(r)["pk"])
		i.mu.Unlock()
		w.WriteHeader(204)
	})
}

// applyProvider makes the OIDC endpoints accept the created provider's
// credentials, as a real Authentik would.
func (i *IdP) applyProvider(o map[string]any) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if id, ok := o["client_id"].(string); ok {
		i.ClientID = id
	}
	if s, ok := o["client_secret"].(string); ok {
		i.ClientSecret = s
	}
	if uris, ok := o["redirect_uris"].([]any); ok && len(uris) > 0 {
		for _, e := range uris {
			u, _ := e.(map[string]any)
			v, _ := u["url"].(string)
			if u["redirect_uri_type"] == "logout" {
				i.setup.LogoutURI = v
			} else {
				i.setup.RedirectURI = v
			}
		}
	}
}

func appendOnce(list []any, v any) []any {
	for _, x := range list {
		if fmt.Sprint(x) == fmt.Sprint(v) {
			return list
		}
	}
	return append(list, v)
}

func body(r *http.Request) map[string]any {
	b := map[string]any{}
	_ = json.NewDecoder(r.Body).Decode(&b)
	return b
}

func (s *setupState) add(coll string, o map[string]any) map[string]any {
	s.nextPK++
	if _, ok := o["pk"]; !ok {
		o["pk"] = fmt.Sprint(s.nextPK)
	}
	s.objs[coll] = append(s.objs[coll], o)
	s.Creates++
	return o
}

// writeLocked encodes v while holding the lock, so the race detector sees
// no unsynchronised read of maps a later request changes.
func (i *IdP) writeLocked(w http.ResponseWriter, status int, v any) {
	b, _ := json.Marshal(v)
	i.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	w.Write(b)
}

func (i *IdP) create(w http.ResponseWriter, coll string, o map[string]any) map[string]any {
	i.mu.Lock()
	o = i.setup.add(coll, o)
	i.writeLocked(w, 201, o)
	return o
}

func (i *IdP) patch(w http.ResponseWriter, r *http.Request, coll, field, val string) map[string]any {
	b := body(r)
	i.mu.Lock()
	for _, o := range i.setup.objs[coll] {
		if fmt.Sprint(o[field]) == val {
			for k, v := range b {
				if k == "pk" {
					continue
				}
				o[k] = v
			}
			i.writeLocked(w, 200, o)
			return o
		}
	}
	i.mu.Unlock()
	writeJSON(w, 404, map[string]string{"detail": "Not found."})
	return nil
}

// list filters a collection by exact query parameters (and
// managed__startswith), ignoring paging parameters.
func (i *IdP) list(w http.ResponseWriter, r *http.Request, coll string) {
	q := r.URL.Query()
	i.mu.Lock()
	var out []any
	for _, o := range i.setup.objs[coll] {
		match := true
		for k, vs := range q {
			switch k {
			case "page", "page_size", "superuser_full_list":
				continue
			case "managed__startswith":
				m, _ := o["managed"].(string)
				match = match && strings.HasPrefix(m, vs[0])
			default:
				match = match && fmt.Sprint(o[k]) == vs[0]
			}
		}
		if match {
			out = append(out, o)
		}
	}
	i.writeLocked(w, 200, paginate(out, 1, 1000, false))
}

// AddGroup creates an existing Authentik group with the given member pks and
// returns its pk, for tests of setup with the admin's own groups.
func (s *setupState) AddGroup(name string, members ...any) string {
	pk := s.add("groups", map[string]any{"name": name})["pk"].(string)
	s.GroupUsers[pk] = append(s.GroupUsers[pk], members...)
	s.Creates--
	return pk
}
