package storetest

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/kahooli/hearthport/internal/store"
)

func testSettings(t *testing.T, s store.Store) {
	if _, err := s.GetSetting(ctx, "branding"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("missing setting: %v", err)
	}
	must(t, s.SetSetting(ctx, "branding", `{"title":"A"}`))
	must(t, s.SetSetting(ctx, "branding", `{"title":"B","links":[1,2]}`))
	v, err := s.GetSetting(ctx, "branding")
	must(t, err)
	// PostgreSQL normalises JSONB, so compare decoded values.
	var got map[string]any
	must(t, json.Unmarshal([]byte(v), &got))
	if got["title"] != "B" || len(got["links"].([]any)) != 2 {
		t.Fatalf("got %s", v)
	}
}

func draft(issuer string) store.OIDCConfig {
	return store.OIDCConfig{
		IssuerURL: issuer, ClientID: "cid", ClientSecretEnc: []byte{1, 2, 3}, Scopes: "openid profile",
		ClaimMapJSON: `{"groups":"groups"}`, AdminGroupsJSON: `["admins"]`, AKBaseURL: "https://ak",
		AKTokenEnc: []byte{4, 5}, AKAppSlug: "hearthport", CreatedBy: "local:admin",
	}
}

func audit(action string) store.AuditEntry {
	return store.AuditEntry{At: time.Now(), Actor: "local:admin", Action: action}
}

func testOIDCLifecycle(t *testing.T, s store.Store) {
	for _, st := range []string{store.OIDCDraft, store.OIDCConfirmed} {
		if _, err := s.GetOIDCConfig(ctx, st); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("%s before any save: %v", st, err)
		}
	}
	d, err := s.SaveOIDCDraft(ctx, draft("https://one"), audit("oidc.draft_saved"))
	must(t, err)
	if d.State != store.OIDCDraft || d.ID == 0 || d.TestedAt != nil || !bytes.Equal(d.ClientSecretEnc, []byte{1, 2, 3}) {
		t.Fatalf("saved draft: %+v", d)
	}
	// Confirming an untested draft fails and leaves nothing confirmed.
	if err := s.ConfirmOIDC(ctx, d.ID, "local:admin", time.Now(), audit("oidc.confirmed")); !errors.Is(err, store.ErrNotTested) {
		t.Fatalf("confirm untested: %v", err)
	}
	if _, err := s.GetOIDCConfig(ctx, store.OIDCConfirmed); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("confirmed after failed confirm: %v", err)
	}

	// A failed test records the result without tested_at.
	must(t, s.RecordOIDCTest(ctx, d.ID, `{"ok":false}`, nil, "local:admin"))
	if err := s.ConfirmOIDC(ctx, d.ID, "local:admin", time.Now(), audit("oidc.confirmed")); !errors.Is(err, store.ErrNotTested) {
		t.Fatalf("confirm after failed test: %v", err)
	}
	// A passed test, then a re-save, clears it again.
	now := time.Now()
	must(t, s.RecordOIDCTest(ctx, d.ID, `{"ok":true}`, &now, "local:admin"))
	got, err := s.GetOIDCConfig(ctx, store.OIDCDraft)
	must(t, err)
	if got.TestedAt == nil || !ms(*got.TestedAt).Equal(ms(now)) || got.TestResultJSON != `{"ok":true}` {
		t.Fatalf("after test: %+v", got)
	}
	d2, err := s.SaveOIDCDraft(ctx, draft("https://two"), audit("oidc.draft_saved"))
	must(t, err)
	if d2.ID != d.ID || d2.TestedAt != nil || d2.TestResultJSON != "" || d2.IssuerURL != "https://two" {
		t.Fatalf("re-saved draft should be the same row, untested: %+v", d2)
	}
	if err := s.ConfirmOIDC(ctx, d.ID, "local:admin", time.Now(), audit("oidc.confirmed")); !errors.Is(err, store.ErrNotTested) {
		t.Fatalf("confirm after re-save: %v", err)
	}

	must(t, s.RecordOIDCTest(ctx, d.ID, `{"ok":true}`, &now, "local:admin"))
	must(t, s.ConfirmOIDC(ctx, d.ID, "local:admin", now, audit("oidc.confirmed")))
	c, err := s.GetOIDCConfig(ctx, store.OIDCConfirmed)
	must(t, err)
	if c.ID != d.ID || c.ConfirmedAt == nil || c.ConfirmedBy != "local:admin" || c.IssuerURL != "https://two" {
		t.Fatalf("confirmed: %+v", c)
	}
	if _, err := s.GetOIDCConfig(ctx, store.OIDCDraft); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("draft after confirm: %v", err)
	}

	// Editing a confirmed config makes a new draft; the confirmed one stays
	// active until the new draft is confirmed (§4.2 step 6).
	d3, err := s.SaveOIDCDraft(ctx, draft("https://three"), audit("oidc.draft_saved"))
	must(t, err)
	if d3.ID == c.ID {
		t.Fatal("new draft reused the confirmed row")
	}
	if c2, _ := s.GetOIDCConfig(ctx, store.OIDCConfirmed); c2 == nil || c2.ID != c.ID {
		t.Fatal("confirmed config changed when a new draft was saved")
	}
	must(t, s.RecordOIDCTest(ctx, d3.ID, `{}`, &now, "local:admin"))
	must(t, s.ConfirmOIDC(ctx, d3.ID, "local:admin", now, audit("oidc.confirmed")))
	if c3, _ := s.GetOIDCConfig(ctx, store.OIDCConfirmed); c3 == nil || c3.ID != d3.ID {
		t.Fatal("second confirm didn't replace the confirmed config")
	}

	// Recording a test on a row that is no longer the draft fails.
	if err := s.RecordOIDCTest(ctx, d3.ID, `{}`, &now, "x"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("test on confirmed row: %v", err)
	}

	// Discarding a draft.
	if err := s.DeleteOIDCDraft(ctx, audit("oidc.draft_discarded")); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("discard with no draft: %v", err)
	}
	_, err = s.SaveOIDCDraft(ctx, draft("https://four"), audit("oidc.draft_saved"))
	must(t, err)
	must(t, s.DeleteOIDCDraft(ctx, audit("oidc.draft_discarded")))
	if _, err := s.GetOIDCConfig(ctx, store.OIDCDraft); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("draft after discard: %v", err)
	}

	entries, err := s.ListAudit(ctx, 100)
	must(t, err)
	counts := map[string]int{}
	for _, e := range entries {
		counts[e.Action]++
	}
	want := map[string]int{"oidc.draft_saved": 4, "oidc.confirmed": 2, "oidc.draft_discarded": 1}
	if !reflect.DeepEqual(counts, want) {
		t.Fatalf("audit counts %v, want %v (failed confirms must not be audited)", counts, want)
	}
}

func testUsers(t *testing.T, s store.Store) {
	if _, err := s.GetUser(ctx, "sub-1"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("missing user: %v", err)
	}
	t1 := time.Now().Add(-time.Hour)
	must(t, s.UpsertUser(ctx, store.User{Sub: "sub-1", Username: "alice", Email: "a@x", GroupsJSON: `["media"]`, LastLoginAt: t1}))
	pk := int64(42)
	t2 := time.Now()
	must(t, s.UpsertUser(ctx, store.User{Sub: "sub-1", Username: "alice2", DisplayName: "Alice", AKPK: &pk, LastLoginAt: t2}))
	u, err := s.GetUser(ctx, "sub-1")
	must(t, err)
	if u.Username != "alice2" || u.DisplayName != "Alice" || u.Email != "" || u.AKPK == nil || *u.AKPK != 42 ||
		!ms(u.LastLoginAt).Equal(ms(t2)) || !ms(u.CreatedAt).Equal(ms(t1)) {
		t.Fatalf("user: %+v", u)
	}
	var groups []string
	must(t, json.Unmarshal([]byte(u.GroupsJSON), &groups))
	if len(groups) != 0 {
		t.Fatalf("groups not replaced: %v", groups)
	}
}

func testUploads(t *testing.T, s store.Store) {
	data := []byte("\x89PNG\r\n\x1a\n\x00binary\xff")
	id, err := s.CreateUpload(ctx, store.Upload{Kind: "logo", ContentType: "image/png", Bytes: data, SHA256: "abc"})
	must(t, err)
	u, err := s.GetUpload(ctx, id)
	must(t, err)
	if u.ID != id || u.Kind != "logo" || u.ContentType != "image/png" || !bytes.Equal(u.Bytes, data) || u.SHA256 != "abc" {
		t.Fatalf("upload: %+v", u)
	}
	must(t, s.DeleteUpload(ctx, id))
	if _, err := s.GetUpload(ctx, id); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("after delete: %v", err)
	}
}
