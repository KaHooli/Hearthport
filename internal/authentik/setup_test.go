package authentik_test

import (
	"context"
	"strings"
	"testing"

	"github.com/kahooli/hearthport/internal/authentik"
	"github.com/kahooli/hearthport/internal/testidp"
)

var ctx = context.Background()

func setupIdP(t *testing.T) *testidp.IdP {
	idp := testidp.New(t)
	idp.AddUser(testidp.User{Sub: "uuid-alice", Username: "alice", Groups: []string{}, PK: 7})
	return idp
}

func TestSetupCreatesEverythingAndIsIdempotent(t *testing.T) {
	idp := setupIdP(t)
	c := authentik.New(idp.BaseURL(), idp.SetupToken, idp.Server.Client())
	steps, res, err := c.RunSetup(ctx, authentik.SetupInput{BaseURL: "https://hp.example/", AdminUsername: "alice"})
	if err != nil {
		t.Fatalf("setup failed: %v\n%+v", err, steps)
	}
	if len(steps) != 7 {
		t.Fatalf("steps = %+v", steps)
	}
	for _, s := range steps {
		if !s.OK {
			t.Errorf("step %s failed: %s", s.Name, s.Detail)
		}
	}
	st := idp.SetupState()
	if res.Issuer != idp.BaseURL()+"/application/o/hearthport/" || res.ClientID == "" || res.ClientSecret == "" ||
		res.DiscoveryToken == "" || res.AppSlug != "hearthport" || res.AdminGroup != "hearthport-admins" || res.Version != "2026.8.3" {
		t.Fatalf("result = %+v", res)
	}
	prov := st.Objects("providers")[0]
	if g, _ := prov["grant_types"].([]any); len(g) != 1 || g[0] != "authorization_code" {
		t.Errorf("grant_types = %v", prov["grant_types"])
	}
	if prov["sub_mode"] != "user_uuid" || prov["include_claims_in_id_token"] != true || st.RedirectURI != "https://hp.example/auth/oidc/callback" ||
		st.LogoutURI != "https://hp.example/login?signed_out=1" {
		t.Errorf("provider = %v", prov)
	}
	if pm, _ := prov["property_mappings"].([]any); len(pm) != 4 {
		t.Errorf("property mappings = %v", prov["property_mappings"])
	}
	if n := len(st.Objects("bindings")); n != 2 {
		t.Errorf("%d bindings, want 2", n)
	}
	for role, perms := range st.RolePerms {
		if strings.Join(perms, ",") != "authentik_core.view_user_applications,authentik_policies.view_policybinding" || len(st.RoleUsers[role]) != 1 {
			t.Errorf("role %s: perms %v users %v", role, perms, st.RoleUsers[role])
		}
	}
	var adminsPK string
	for _, g := range st.Objects("groups") {
		if g["name"] == "hearthport-admins" {
			adminsPK = g["pk"].(string)
		}
	}
	if u := st.GroupUsers[adminsPK]; len(u) != 1 {
		t.Errorf("hearthport-admins members = %v", u)
	}

	// A second run, with a new BaseURL, creates nothing, keeps every secret
	// and updates the redirect URI.
	created := st.Creates
	_, res2, err := c.RunSetup(ctx, authentik.SetupInput{BaseURL: "https://portal.example"})
	if err != nil {
		t.Fatal(err)
	}
	if st.Creates != created {
		t.Errorf("second run created %d objects", st.Creates-created)
	}
	if res2.ClientID != res.ClientID || res2.ClientSecret != res.ClientSecret || res2.DiscoveryToken != res.DiscoveryToken {
		t.Error("second run changed the secrets")
	}
	if st.RedirectURI != "https://portal.example/auth/oidc/callback" {
		t.Errorf("redirect URI = %s", st.RedirectURI)
	}
	if st.LogoutURI != "https://portal.example/login?signed_out=1" {
		t.Errorf("logout redirect URI = %s", st.LogoutURI)
	}
}

func TestSetupStopsAtFirstFailureWithoutLeaking(t *testing.T) {
	idp := setupIdP(t)
	idp.SetupState().Fail = "/providers/oauth2/"
	c := authentik.New(idp.BaseURL(), idp.SetupToken, idp.Server.Client())
	steps, res, err := c.RunSetup(ctx, authentik.SetupInput{BaseURL: "https://hp.example"})
	if err == nil || res != nil {
		t.Fatal("setup succeeded despite a failing step")
	}
	last := steps[len(steps)-1]
	if last.Name != "Provider" || last.OK || last.Status != 500 || len(steps) != 4 {
		t.Fatalf("steps = %+v", steps)
	}
	for _, s := range steps {
		if strings.Contains(s.Detail, "internal detail") || strings.Contains(s.Detail, idp.SetupToken) {
			t.Errorf("step detail leaks: %q", s.Detail)
		}
	}
	// Steps before the failure stay done; the next run picks them up.
	idp.SetupState().Fail = ""
	created := idp.SetupState().Creates
	if _, _, err := c.RunSetup(ctx, authentik.SetupInput{BaseURL: "https://hp.example"}); err != nil {
		t.Fatal(err)
	}
	if n := len(idp.SetupState().Objects("keys")); n != 1 {
		t.Errorf("%d signing keys after re-run", n)
	}
	if idp.SetupState().Creates == created {
		t.Error("re-run created nothing although the provider was missing")
	}
}

func TestSetupRejectsBadToken(t *testing.T) {
	idp := setupIdP(t)
	c := authentik.New(idp.BaseURL(), "wrong", idp.Server.Client())
	steps, _, err := c.RunSetup(ctx, authentik.SetupInput{BaseURL: "https://hp.example"})
	if err == nil || len(steps) != 1 || !strings.Contains(steps[0].Detail, "didn't accept this token") {
		t.Fatalf("steps = %+v, err = %v", steps, err)
	}
}

func TestSetupUnknownAdminAndGroups(t *testing.T) {
	idp := setupIdP(t)
	c := authentik.New(idp.BaseURL(), idp.SetupToken, idp.Server.Client())
	steps, _, err := c.RunSetup(ctx, authentik.SetupInput{BaseURL: "https://hp.example", AdminUsername: "nobody"})
	if err == nil || !strings.Contains(steps[len(steps)-1].Detail, `no Authentik user called "nobody"`) {
		t.Fatalf("steps = %+v", steps)
	}
	steps, _, err = c.RunSetup(ctx, authentik.SetupInput{BaseURL: "https://hp.example", UserGroups: []string{"family"}})
	if err == nil || !strings.Contains(steps[len(steps)-1].Detail, `no Authentik group called "family"`) {
		t.Fatalf("steps = %+v", steps)
	}
}

// A token that Authentik accepts but that isn't a superuser's (here the
// discovery account's) must stop before any change, with a plain explanation.
func TestSetupNeedsSuperuserToken(t *testing.T) {
	idp := setupIdP(t)
	c := authentik.New(idp.BaseURL(), idp.APIToken, idp.Server.Client())
	steps, res, err := c.RunSetup(ctx, authentik.SetupInput{BaseURL: "https://hp.example"})
	if err == nil || res != nil {
		t.Fatal("setup succeeded with a non-superuser token")
	}
	if len(steps) != 1 || steps[0].Name != "Reach Authentik" || steps[0].OK {
		t.Fatalf("steps = %+v", steps)
	}
	d := steps[0].Detail
	if !strings.Contains(d, "hearthport-discovery") || !strings.Contains(d, "superuser") || !strings.Contains(d, "Tokens and App passwords") {
		t.Errorf("detail doesn't explain the fix: %q", d)
	}
	if n := idp.SetupState().Creates; n != 0 {
		t.Errorf("%d objects created with a non-superuser token", n)
	}
}
