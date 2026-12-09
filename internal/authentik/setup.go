package authentik

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// Names of the objects setup creates (PLAN.md §4.2.1). Each is found by
// exact name or slug, so running setup again updates rather than duplicates.
const (
	NameKey           = "hearthport"
	NameScopeMapping  = "Hearthport: ak_pk"
	ScopeName         = "hearthport"
	NameProvider      = "hearthport"
	AppSlug           = "hearthport"
	AppName           = "Hearthport"
	GroupUsers        = "hearthport-users"
	GroupAdmins       = "hearthport-admins"
	NameServiceAcct   = "hearthport-discovery"
	TokenIdentifier   = "hearthport-discovery-api"
	NameRole          = "hearthport-discovery"
	AKPKExpression    = `return {"ak_pk": request.user.pk}`
	AppDescription    = "Your apps, all in one place"
	flowAuthzImplicit = "default-provider-authorization-implicit-consent"
	flowInvalidation  = "default-provider-invalidation-flow"
)

// DiscoveryPermissions are the role's permissions (§5).
var DiscoveryPermissions = []string{
	"authentik_core.view_user_applications",
	"authentik_policies.view_policybinding",
}

// OldestTested is the oldest Authentik version setup was tested on.
const OldestTested = "2026.8"

// SetupInput is what the admin enters.
type SetupInput struct {
	BaseURL       string   // Hearthport's public URL
	AdminUsername string   // optional: added to hearthport-admins (default admin group only)
	UserGroups    []string // optional existing groups; default creates hearthport-users
	AdminGroups   []string // optional existing groups; default creates hearthport-admins
}

// Step is one line of the setup report.
type Step struct {
	Name   string
	OK     bool
	Status int    // Authentik's HTTP status on failure, 0 otherwise
	Detail string // safe to show: never a token or a response body
}

// SetupResult is what the draft is filled in with.
type SetupResult struct {
	Version        string
	Issuer         string
	ClientID       string
	ClientSecret   string
	DiscoveryToken string
	AppSlug        string
	AdminGroups    []string
	// Warning is set when setup finished but the test is bound to be
	// refused, such as when nobody is in the admin group.
	Warning string
}

type obj = map[string]any

func str(o obj, k string) string {
	switch v := o[k].(type) {
	case string:
		return v
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	}
	return ""
}

// findOne returns the first result of path?query whose field equals want, or nil.
func (c *Client) findOne(ctx context.Context, path string, query url.Values, field, want string) (obj, error) {
	items, err := List[obj](ctx, c, path, query)
	if err != nil {
		return nil, err
	}
	for _, it := range items {
		if str(it, field) == want {
			return it, nil
		}
	}
	return nil, nil
}

// setupRun carries state between steps.
type setupRun struct {
	c        *Client
	in       SetupInput
	steps    []Step
	res      SetupResult
	keyPK    string
	mappings []string
	provPK   string
	appPBM   string
	groupPKs map[string]string
}

// RunSetup creates or updates everything Hearthport needs in Authentik,
// stopping at the first failure. The client's token is the admin's one-time
// token; it is used for these calls only.
func (c *Client) RunSetup(ctx context.Context, in SetupInput) ([]Step, *SetupResult, error) {
	in.BaseURL = strings.TrimRight(in.BaseURL, "/")
	r := &setupRun{c: c, in: in, groupPKs: map[string]string{}}
	steps := []struct {
		name string
		fn   func(context.Context) (string, error)
	}{
		{"Reach Authentik", r.reach},
		{"Signing key", r.signingKey},
		{"Scope mapping", r.scopeMapping},
		{"Provider", r.provider},
		{"Application", r.application},
		{"Groups and access", r.groups},
		{"Discovery account", r.discovery},
	}
	for _, s := range steps {
		detail, err := s.fn(ctx)
		if err != nil {
			st := Step{Name: s.name, Status: StatusOf(err)}
			var ae *Error
			switch {
			case errors.As(err, &ae) && (ae.Status == http.StatusForbidden || ae.Status == http.StatusUnauthorized):
				st.Detail = fmt.Sprintf("Authentik refused this step (HTTP %d): the token's account isn't allowed to make this change. "+
					"Setup needs an API token from an Authentik superuser", ae.Status)
			case errors.As(err, &ae):
				st.Detail = ae.Error()
			case errors.Is(err, errSetup):
				st.Detail = err.Error()
			default:
				st.Detail = "couldn't reach Authentik at " + c.BaseURL
			}
			r.steps = append(r.steps, st)
			return r.steps, nil, err
		}
		r.steps = append(r.steps, Step{Name: s.name, OK: true, Detail: detail})
	}
	r.res.AppSlug = AppSlug
	r.res.Issuer = c.BaseURL + "/application/o/" + AppSlug + "/"
	return r.steps, &r.res, nil
}

// errSetup marks errors whose message is safe to show.
var errSetup = errors.New("setup")

type setupErr struct{ msg string }

func (e *setupErr) Error() string        { return e.msg }
func (e *setupErr) Is(target error) bool { return target == errSetup }

func failf(format string, a ...any) error { return &setupErr{msg: fmt.Sprintf(format, a...)} }

func (r *setupRun) reach(ctx context.Context) (string, error) {
	var v struct {
		Current string `json:"version_current"`
	}
	if err := r.c.Do(ctx, http.MethodGet, "/admin/version/", nil, nil, &v); err != nil {
		if s := StatusOf(err); s == http.StatusForbidden || s == http.StatusUnauthorized {
			// Any valid API token may read the version, so this token isn't valid at all.
			return "", failf("Authentik didn't accept this token (HTTP %d): it's expired, mistyped, or not an API token. "+
				"In Directory → Tokens and App passwords, use the copy icon in the token's row to copy its key "+
				"(not the identifier), and check its intent is API and it hasn't expired", s)
		}
		return "", err
	}
	r.res.Version = v.Current

	// Any token can read the version, so check whose token this is before
	// the first change: setup creates keys, providers, roles and tokens,
	// which only a superuser may do.
	var me struct {
		User struct {
			Username    string `json:"username"`
			IsSuperuser bool   `json:"is_superuser"`
		} `json:"user"`
	}
	if err := r.c.Do(ctx, http.MethodGet, "/core/users/me/", nil, nil, &me); err != nil {
		return "", err
	}
	if !me.User.IsSuperuser {
		return "", failf("%s", notSuperuser(me.User.Username))
	}
	if VersionLess(v.Current, OldestTested) {
		return fmt.Sprintf("version %s; older than %s, the oldest Hearthport was tested with", v.Current, OldestTested), nil
	}
	return "version " + v.Current, nil
}

// notSuperuser explains, in the admin's terms, why a token can't run setup
// and how to get one that can.
func notSuperuser(username string) string {
	who := fmt.Sprintf("This token belongs to %q, which isn't an Authentik superuser", username)
	if username == "hearthport-discovery" {
		who = `This is the token of "hearthport-discovery", Hearthport's read-only discovery account`
	}
	return who + ", so it can't create the provider, application and groups. " +
		"Sign in to Authentik as a superuser (such as akadmin), open Directory → Tokens and App passwords → New Token, " +
		"choose Intent: API, set an expiry an hour or so away, then copy the key and paste it here. " +
		"Delete that token in Authentik once setup has finished."
}

// VersionLess compares Authentik versions like 2026.8.3 by year and minor.
func VersionLess(a, b string) bool {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < 2; i++ {
		var x, y int
		if i < len(pa) {
			x, _ = strconv.Atoi(pa[i])
		}
		if i < len(pb) {
			y, _ = strconv.Atoi(pb[i])
		}
		if x != y {
			return x < y
		}
	}
	return false
}

func (r *setupRun) signingKey(ctx context.Context) (string, error) {
	k, err := r.c.findOne(ctx, "/crypto/certificatekeypairs/", url.Values{"name": {NameKey}}, "name", NameKey)
	if err != nil {
		return "", err
	}
	if k != nil {
		r.keyPK = str(k, "pk")
		return "found " + NameKey, nil
	}
	var created obj
	if err := r.c.Do(ctx, http.MethodPost, "/crypto/certificatekeypairs/generate/", nil,
		obj{"common_name": NameKey, "subject_alt_name": NameKey, "validity_days": 3650, "alg": "rsa"}, &created); err != nil {
		return "", err
	}
	r.keyPK = str(created, "pk")
	if r.keyPK == "" {
		// Some versions answer generate/ without the object; look it up.
		if k, err = r.c.findOne(ctx, "/crypto/certificatekeypairs/", url.Values{"name": {NameKey}}, "name", NameKey); err != nil || k == nil {
			return "", failf("generated the signing key but couldn't find it afterwards")
		}
		r.keyPK = str(k, "pk")
	}
	return "generated " + NameKey + " (RSA, 10 years)", nil
}

func (r *setupRun) scopeMapping(ctx context.Context) (string, error) {
	const path = "/propertymappings/provider/scope/"
	body := obj{"name": NameScopeMapping, "scope_name": ScopeName, "expression": AKPKExpression,
		"description": "Authentik user ID for Hearthport's app discovery"}
	m, err := r.c.findOne(ctx, path, url.Values{"name": {NameScopeMapping}}, "name", NameScopeMapping)
	if err != nil {
		return "", err
	}
	action := "found"
	if m == nil {
		if err := r.c.Do(ctx, http.MethodPost, path, nil, body, &m); err != nil {
			return "", err
		}
		action = "created"
	} else if str(m, "expression") != AKPKExpression || str(m, "scope_name") != ScopeName {
		if err := r.c.Do(ctx, http.MethodPatch, path+str(m, "pk")+"/", nil, body, &m); err != nil {
			return "", err
		}
		action = "updated"
	}
	managed, err := List[obj](ctx, r.c, path, url.Values{"managed__startswith": {"goauthentik.io/providers/oauth2/scope-"}})
	if err != nil {
		return "", err
	}
	want := map[string]string{}
	for _, mm := range managed {
		for _, s := range []string{"openid", "profile", "email"} {
			if str(mm, "managed") == "goauthentik.io/providers/oauth2/scope-"+s {
				want[s] = str(mm, "pk")
			}
		}
	}
	for _, s := range []string{"openid", "profile", "email"} {
		if want[s] == "" {
			return "", failf("Authentik's managed %q scope mapping is missing; has the worker finished starting?", s)
		}
		r.mappings = append(r.mappings, want[s])
	}
	r.mappings = append(r.mappings, str(m, "pk"))
	return action + " " + NameScopeMapping + "; using the managed openid, profile and email mappings", nil
}

func (r *setupRun) flow(ctx context.Context, slug, designation string) (string, error) {
	f, err := r.c.findOne(ctx, "/flows/instances/", url.Values{"slug": {slug}}, "slug", slug)
	if err != nil {
		return "", err
	}
	if f != nil {
		return str(f, "pk"), nil
	}
	fs, err := List[obj](ctx, r.c, "/flows/instances/", url.Values{"designation": {designation}})
	if err != nil {
		return "", err
	}
	if len(fs) == 0 {
		return "", failf("Authentik has no %s flow", designation)
	}
	return str(fs[0], "pk"), nil
}

// Paths Hearthport registers on the provider: the sign-in callback and
// where Authentik sends people after RP-initiated logout.
const (
	CallbackPath = "/auth/oidc/callback"
	LogoutPath   = "/login?signed_out=1"
)

// RedirectURIs are the provider's allowed redirects. Authentik only honours
// post_logout_redirect_uri for entries of type "logout".
func RedirectURIs(baseURL string) []obj {
	base := strings.TrimRight(baseURL, "/")
	return []obj{
		{"matching_mode": "strict", "url": base + CallbackPath, "redirect_uri_type": "authorization"},
		{"matching_mode": "strict", "url": base + LogoutPath, "redirect_uri_type": "logout"},
	}
}

func (r *setupRun) provider(ctx context.Context) (string, error) {
	const path = "/providers/oauth2/"
	authz, err := r.flow(ctx, flowAuthzImplicit, "authorization")
	if err != nil {
		return "", err
	}
	inval, err := r.flow(ctx, flowInvalidation, "invalidation")
	if err != nil {
		return "", err
	}
	body := obj{
		"name": NameProvider, "authorization_flow": authz, "invalidation_flow": inval,
		"client_type": "confidential", "signing_key": r.keyPK, "property_mappings": r.mappings,
		// Since 2026.8 a provider created without grant types refuses every sign-in.
		"grant_types":                []string{"authorization_code"},
		"sub_mode":                   "user_uuid",
		"include_claims_in_id_token": true,
		"redirect_uris":              RedirectURIs(r.in.BaseURL),
	}
	p, err := r.c.findOne(ctx, path, url.Values{"name": {NameProvider}}, "name", NameProvider)
	if err != nil {
		return "", err
	}
	action := "created"
	if p == nil {
		err = r.c.Do(ctx, http.MethodPost, path, nil, body, &p)
	} else {
		// Updating in place keeps the client ID and secret.
		action = "updated"
		err = r.c.Do(ctx, http.MethodPatch, path+str(p, "pk")+"/", nil, body, &p)
	}
	if err != nil {
		return "", err
	}
	r.provPK = str(p, "pk")
	r.res.ClientID, r.res.ClientSecret = str(p, "client_id"), str(p, "client_secret")
	if r.res.ClientID == "" || r.res.ClientSecret == "" {
		return "", failf("Authentik didn't return the provider's client ID and secret")
	}
	return action + " OAuth2 provider " + NameProvider, nil
}

func (r *setupRun) application(ctx context.Context) (string, error) {
	const path = "/core/applications/"
	base := r.in.BaseURL
	body := obj{"name": AppName, "slug": AppSlug, "provider": r.provPK, "meta_launch_url": base + "/",
		"meta_description": AppDescription, "meta_icon": base + "/static/brand/icon-192.png"}
	pk, _ := strconv.Atoi(r.provPK)
	if pk != 0 {
		body["provider"] = pk
	}
	a, err := r.c.findOne(ctx, path, url.Values{"slug": {AppSlug}, "superuser_full_list": {"true"}}, "slug", AppSlug)
	if err != nil {
		return "", err
	}
	action := "created"
	if a == nil {
		err = r.c.Do(ctx, http.MethodPost, path, nil, body, &a)
	} else {
		action = "updated"
		err = r.c.Do(ctx, http.MethodPatch, path+AppSlug+"/", nil, body, &a)
	}
	if err != nil {
		return "", err
	}
	r.appPBM = str(a, "pbm_uuid")
	if r.appPBM == "" {
		return "", failf("Authentik didn't return the application's policy target")
	}
	return action + " application " + AppSlug, nil
}

func (r *setupRun) group(ctx context.Context, name string, create bool) (string, error) {
	g, err := r.c.findOne(ctx, "/core/groups/", url.Values{"name": {name}}, "name", name)
	if err != nil {
		return "", err
	}
	if g == nil {
		if !create {
			return "", failf("there is no Authentik group called %q", name)
		}
		if err := r.c.Do(ctx, http.MethodPost, "/core/groups/", nil, obj{"name": name}, &g); err != nil {
			return "", err
		}
	}
	return str(g, "pk"), nil
}

func (r *setupRun) groups(ctx context.Context) (string, error) {
	// Existing groups are used as they are and must exist; the defaults
	// (hearthport-users, hearthport-admins) are created when missing.
	users, createUsers := r.in.UserGroups, false
	if len(users) == 0 {
		users, createUsers = []string{GroupUsers}, true
	}
	admins, createAdmins := r.in.AdminGroups, false
	if len(admins) == 0 {
		admins, createAdmins = []string{GroupAdmins}, true
	}
	r.res.AdminGroups = admins
	isAdmin := map[string]bool{}
	for _, name := range admins {
		isAdmin[name] = true
	}
	var all []string
	seen := map[string]bool{}
	for _, name := range append(append([]string{}, users...), admins...) {
		if !seen[name] {
			seen[name] = true
			all = append(all, name)
		}
	}
	for _, name := range all {
		create := (createUsers && !isAdmin[name]) || (createAdmins && isAdmin[name])
		pk, err := r.group(ctx, name, create)
		if err != nil {
			return "", err
		}
		r.groupPKs[name] = pk
	}
	bindings, err := List[obj](ctx, r.c, "/policies/bindings/", url.Values{"target": {r.appPBM}})
	if err != nil {
		return "", err
	}
	bound := map[string]bool{}
	order := 0
	for _, b := range bindings {
		bound[str(b, "group")] = true
		if o, ok := b["order"].(float64); ok && int(o) >= order {
			order = int(o) + 1
		}
	}
	added := 0
	for _, name := range all {
		if bound[r.groupPKs[name]] {
			continue
		}
		if err := r.c.Do(ctx, http.MethodPost, "/policies/bindings/", nil,
			obj{"target": r.appPBM, "group": r.groupPKs[name], "order": order, "enabled": true}, nil); err != nil {
			return "", err
		}
		order++
		added++
	}
	detail := fmt.Sprintf("bound %s to the application (%d new); admins: %s", strings.Join(all, ", "), added, strings.Join(admins, ", "))

	var user obj
	if u := strings.TrimSpace(r.in.AdminUsername); u != "" {
		user, err = r.c.findOne(ctx, "/core/users/", url.Values{"username": {u}}, "username", u)
		if err != nil {
			return "", err
		}
		if user == nil {
			return "", failf("there is no Authentik user called %q (use the username, not the email address)", u)
		}
		if createAdmins {
			if err := r.c.Do(ctx, http.MethodPost, "/core/groups/"+r.groupPKs[GroupAdmins]+"/add_user/", nil, obj{"pk": user["pk"]}, nil); err != nil {
				return "", err
			}
			return detail + "; added " + u + " to " + GroupAdmins, nil
		}
	}

	// Existing admin groups are never changed. Check that someone (the given
	// user, if any) is in one, or the test is bound to be refused.
	var members int
	inGroup := false
	for _, name := range admins {
		list, err := List[obj](ctx, r.c, "/core/users/", url.Values{"groups_by_pk": {r.groupPKs[name]}})
		if err != nil {
			return "", err
		}
		members += len(list)
		for _, m := range list {
			if user != nil && str(m, "pk") == str(user, "pk") {
				inGroup = true
			}
		}
	}
	switch {
	case user != nil && !inGroup:
		r.res.Warning = fmt.Sprintf("%s isn't in %s, so the test will be refused for them. "+
			"Add them to one of those groups in Authentik (Directory → Groups) before running the test.",
			str(user, "username"), strings.Join(admins, " or "))
		detail += "; " + str(user, "username") + " isn't in an admin group"
	case user != nil:
		detail += "; " + str(user, "username") + " is an admin"
	case members == 0:
		r.res.Warning = "Nobody is in " + strings.Join(admins, " or ") + " yet, so Authentik will refuse the test with \"Permission denied\". " +
			"Add your Authentik user to an admin group (Directory → Groups), or run setup again with your Authentik username."
		detail += "; the admin groups have no members yet"
	}
	return detail, nil
}

func (r *setupRun) discovery(ctx context.Context) (string, error) {
	u, err := r.c.findOne(ctx, "/core/users/", url.Values{"username": {NameServiceAcct}}, "username", NameServiceAcct)
	if err != nil {
		return "", err
	}
	var userPK any
	if u != nil {
		userPK = u["pk"]
	} else {
		var created obj
		if err := r.c.Do(ctx, http.MethodPost, "/core/users/service_account/", nil,
			obj{"name": NameServiceAcct, "create_group": false, "expiring": false}, &created); err != nil {
			return "", err
		}
		userPK = created["user_pk"]
	}
	// The token service_account/ returns is an app password, which the API
	// rejects; discovery needs an API-intent token.
	err = r.c.Do(ctx, http.MethodGet, "/core/tokens/"+TokenIdentifier+"/", nil, nil, nil)
	if StatusOf(err) == http.StatusNotFound {
		err = r.c.Do(ctx, http.MethodPost, "/core/tokens/", nil,
			obj{"identifier": TokenIdentifier, "intent": "api", "user": userPK, "expiring": false,
				"description": "Hearthport app discovery"}, nil)
	}
	if err != nil {
		return "", err
	}
	var key struct {
		Key string `json:"key"`
	}
	if err := r.c.Do(ctx, http.MethodGet, "/core/tokens/"+TokenIdentifier+"/view_key/", nil, nil, &key); err != nil {
		return "", err
	}
	if key.Key == "" {
		return "", failf("Authentik didn't return the discovery token")
	}
	r.res.DiscoveryToken = key.Key

	role, err := r.c.findOne(ctx, "/rbac/roles/", url.Values{"name": {NameRole}}, "name", NameRole)
	if err != nil {
		return "", err
	}
	if role == nil {
		if err := r.c.Do(ctx, http.MethodPost, "/rbac/roles/", nil, obj{"name": NameRole}, &role); err != nil {
			return "", err
		}
	}
	rp := str(role, "pk")
	if err := r.c.Do(ctx, http.MethodPost, "/rbac/permissions/assigned_by_roles/"+rp+"/assign/", nil,
		obj{"permissions": DiscoveryPermissions}, nil); err != nil {
		return "", err
	}
	if err := r.c.Do(ctx, http.MethodPost, "/rbac/roles/"+rp+"/add_user/", nil, obj{"pk": userPK}, nil); err != nil {
		return "", err
	}
	return "service account " + NameServiceAcct + " with an API token and role " + NameRole, nil
}
