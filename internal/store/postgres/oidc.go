package postgres

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"time"

	"github.com/kahooli/hearthport/internal/store"
	"github.com/kahooli/hearthport/internal/store/postgres/db"
)

func utcPtr(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	u := t.UTC()
	return &u
}

func (s *Store) GetSetting(ctx context.Context, key string) (string, error) {
	v, err := s.q.GetSetting(ctx, key)
	return v, notFound(err)
}

func (s *Store) SetSetting(ctx context.Context, key, valueJSON string) error {
	return s.q.SetSetting(ctx, db.SetSettingParams{Key: key, ValueJson: valueJSON, Now: time.Now()})
}

func toOIDC(r db.OidcConfig) *store.OIDCConfig {
	return &store.OIDCConfig{
		ID: r.ID, State: r.State, IssuerURL: r.IssuerUrl, ClientID: r.ClientID, ClientSecretEnc: r.ClientSecretEnc,
		Scopes: r.Scopes, ClaimMapJSON: r.ClaimMapJson, AdminGroupsJSON: r.AdminGroupsJson,
		AKBaseURL: r.AkBaseUrl, AKTokenEnc: r.AkTokenEnc, AKAppSlug: r.AkAppSlug,
		TestResultJSON: r.TestResultJson, TestedAt: utcPtr(r.TestedAt), TestedBy: r.TestedBy,
		ConfirmedAt: utcPtr(r.ConfirmedAt), ConfirmedBy: r.ConfirmedBy, CreatedBy: r.CreatedBy,
		CreatedAt: utc(r.CreatedAt), UpdatedAt: utc(r.UpdatedAt),
	}
}

func (s *Store) GetOIDCConfig(ctx context.Context, state string) (*store.OIDCConfig, error) {
	r, err := s.q.GetOIDCConfig(ctx, state)
	if err != nil {
		return nil, notFound(err)
	}
	return toOIDC(r), nil
}

func (s *Store) SaveOIDCDraft(ctx context.Context, c store.OIDCConfig, audit store.AuditEntry) (*store.OIDCConfig, error) {
	var out *store.OIDCConfig
	now := time.Now()
	err := s.tx(ctx, func(q *db.Queries) error {
		r, err := q.UpdateOIDCDraft(ctx, db.UpdateOIDCDraftParams{
			IssuerUrl: c.IssuerURL, ClientID: c.ClientID, ClientSecretEnc: c.ClientSecretEnc, Scopes: c.Scopes,
			ClaimMapJson: c.ClaimMapJSON, AdminGroupsJson: c.AdminGroupsJSON, AkBaseUrl: c.AKBaseURL,
			AkTokenEnc: c.AKTokenEnc, AkAppSlug: c.AKAppSlug, Now: now,
		})
		if errors.Is(err, pgx.ErrNoRows) {
			r, err = q.InsertOIDCDraft(ctx, db.InsertOIDCDraftParams{
				IssuerUrl: c.IssuerURL, ClientID: c.ClientID, ClientSecretEnc: c.ClientSecretEnc, Scopes: c.Scopes,
				ClaimMapJson: c.ClaimMapJSON, AdminGroupsJson: c.AdminGroupsJSON, AkBaseUrl: c.AKBaseURL,
				AkTokenEnc: c.AKTokenEnc, AkAppSlug: c.AKAppSlug, CreatedBy: c.CreatedBy, Now: now,
			})
		}
		if err != nil {
			return err
		}
		out = toOIDC(r)
		return addAudit(ctx, q, audit)
	})
	return out, err
}

func (s *Store) RecordOIDCTest(ctx context.Context, id int64, resultJSON string, testedAt *time.Time, testedBy string) error {
	n, err := s.q.RecordOIDCTest(ctx, db.RecordOIDCTestParams{
		TestResultJson: resultJSON, TestedAt: utcPtr(testedAt), TestedBy: testedBy, ID: id,
	})
	if err == nil && n == 0 {
		err = store.ErrNotFound
	}
	return err
}

func (s *Store) ConfirmOIDC(ctx context.Context, id int64, by string, at time.Time, audit store.AuditEntry) error {
	return s.tx(ctx, func(q *db.Queries) error {
		// Supersede first: the unique index allows only one confirmed row.
		if err := q.SupersedeConfirmedOIDC(ctx, at); err != nil {
			return err
		}
		n, err := q.ConfirmOIDCDraft(ctx, db.ConfirmOIDCDraftParams{Now: utcPtr(&at), ConfirmedBy: by, ID: id})
		if err != nil {
			return err
		}
		if n == 0 {
			return store.ErrNotTested // rolls back the supersede
		}
		return addAudit(ctx, q, audit)
	})
}

func (s *Store) DeleteOIDCDraft(ctx context.Context, audit store.AuditEntry) error {
	return s.tx(ctx, func(q *db.Queries) error {
		n, err := q.DeleteOIDCDraft(ctx)
		if err != nil {
			return err
		}
		if n == 0 {
			return store.ErrNotFound
		}
		return addAudit(ctx, q, audit)
	})
}

func (s *Store) UpsertUser(ctx context.Context, u store.User) error {
	var pk pgtype.Int8
	if u.AKPK != nil {
		pk = pgtype.Int8{Int64: *u.AKPK, Valid: true}
	}
	if u.GroupsJSON == "" {
		u.GroupsJSON = "[]"
	}
	return s.q.UpsertUser(ctx, db.UpsertUserParams{
		Sub: u.Sub, Username: u.Username, DisplayName: u.DisplayName, Email: u.Email, AkPk: pk,
		GroupsJson: u.GroupsJSON, Now: u.LastLoginAt,
	})
}

func (s *Store) GetUser(ctx context.Context, sub string) (*store.User, error) {
	r, err := s.q.GetUser(ctx, sub)
	if err != nil {
		return nil, notFound(err)
	}
	u := &store.User{Sub: r.Sub, Username: r.Username, DisplayName: r.DisplayName, Email: r.Email,
		GroupsJSON: r.GroupsJson, LastLoginAt: utc(r.LastLoginAt), CreatedAt: utc(r.CreatedAt)}
	if r.AkPk.Valid {
		u.AKPK = &r.AkPk.Int64
	}
	return u, nil
}

func (s *Store) CreateUpload(ctx context.Context, u store.Upload) (int64, error) {
	return s.q.CreateUpload(ctx, db.CreateUploadParams{
		Kind: u.Kind, ContentType: u.ContentType, Bytes: u.Bytes, Sha256: u.SHA256, Now: time.Now(),
	})
}

func (s *Store) GetUpload(ctx context.Context, id int64) (*store.Upload, error) {
	r, err := s.q.GetUpload(ctx, id)
	if err != nil {
		return nil, notFound(err)
	}
	return &store.Upload{ID: r.ID, Kind: r.Kind, ContentType: r.ContentType, Bytes: r.Bytes, SHA256: r.Sha256,
		CreatedAt: utc(r.CreatedAt)}, nil
}

func (s *Store) DeleteUpload(ctx context.Context, id int64) error { return s.q.DeleteUpload(ctx, id) }
