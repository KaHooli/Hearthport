package authentik

import (
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestBlueprint(t *testing.T) {
	b, err := Blueprint(BlueprintInput{BaseURL: "https://hp.example/", ClientID: "cid123", ClientSecret: "sec456", TokenKey: "key789"})
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, want := range []string{
		"client_id: cid123", "client_secret: sec456", "key: key789",
		"url: https://hp.example/auth/oidc/callback",
		"url: https://hp.example/login?signed_out=1",
		"redirect_uri_type: logout",
		"authorization_flow: !Find [authentik_flows.flow, [slug, default-provider-authorization-implicit-consent]]",
		"provider: !KeyOf provider", "target: !KeyOf app", "- !KeyOf akpk", "- !KeyOf role",
		"type: service_account", "intent: api", "- authorization_code", "sub_mode: user_uuid",
		"include_claims_in_id_token: true", "- authentik_core.view_user_applications",
		"expression: 'return {\"ak_pk\": request.user.pk}'",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("blueprint lacks %q", want)
		}
	}
	var doc struct {
		Version int `yaml:"version"`
		Entries []struct {
			Model string `yaml:"model"`
		} `yaml:"entries"`
	}
	// Unknown tags are fine for yaml.v3 when decoding into structs.
	if err := yaml.Unmarshal(b, &doc); err != nil {
		t.Fatalf("blueprint doesn't parse: %v\n%s", err, s)
	}
	if doc.Version != 1 || len(doc.Entries) != 10 {
		t.Fatalf("version %d, %d entries\n%s", doc.Version, len(doc.Entries), s)
	}
}

func TestVersionLess(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{{"2026.8.3", "2026.8", false}, {"2026.6.1", "2026.8", true}, {"2025.12.0", "2026.8", true}, {"2027.1", "2026.8", false}, {"", "2026.8", true}} {
		if got := VersionLess(c.a, c.b); got != c.want {
			t.Errorf("VersionLess(%q,%q) = %v", c.a, c.b, got)
		}
	}
}
