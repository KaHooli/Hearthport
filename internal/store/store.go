// Package store defines Hearthport's persistence interface. The sqlite and
// postgres packages implement it; nothing else knows which database is in use
// (PLAN.md §3, §7.1).
package store

import (
	"context"
	"errors"
	"time"
)

// ErrNotFound is returned when a looked-up row doesn't exist.
var ErrNotFound = errors.New("not found")

// Store is every persistence operation Hearthport needs.
type Store interface {
	// Kind is "sqlite" or "postgres", for logs and the admin status page.
	Kind() string
	Close() error
	Ping(ctx context.Context) error
	// Migrate applies pending schema migrations.
	Migrate(ctx context.Context) error
	// WithStartupLock runs fn while holding a lock shared by every Hearthport
	// process using this database, so two containers starting together don't
	// both migrate or both generate a bootstrap password.
	WithStartupLock(ctx context.Context, fn func(context.Context) error) error

	GetMeta(ctx context.Context, key string) (string, error)
	SetMeta(ctx context.Context, key, value string) error

	GetLocalUser(ctx context.Context, username string) (*LocalUser, error)
	CreateLocalUser(ctx context.Context, username, passwordHash string, mustChange bool) (*LocalUser, error)
	// ResetBootstrapPassword stores a newly generated password hash, sets
	// must_change and deletes the user's sessions, in one transaction.
	ResetBootstrapPassword(ctx context.Context, userID int64, username, passwordHash string) error
	SetMustChange(ctx context.Context, username string, mustChange bool) error
	// ChangeLocalPassword is a user changing the password through the UI: in
	// one transaction it stores the hash, clears must_change, writes the audit
	// entry and replaces the current session with a rotated one.
	ChangeLocalPassword(ctx context.Context, c PasswordChange) error

	CreateSession(ctx context.Context, s Session) error
	GetSession(ctx context.Context, id string) (*Session, error)
	TouchSession(ctx context.Context, id string, at time.Time) error
	DeleteSession(ctx context.Context, id string) error
	DeleteSessionsFor(ctx context.Context, kind, subject string) (int64, error)
	// DeleteExpiredSessions removes sessions past their absolute expiry or
	// last seen before idleCutoff.
	DeleteExpiredSessions(ctx context.Context, now, idleCutoff time.Time) (int64, error)
	// ReplaceSession deletes oldID and creates s in one transaction (session
	// ID rotation on privilege change).
	ReplaceSession(ctx context.Context, oldID string, s Session) error

	AddAudit(ctx context.Context, e AuditEntry) error
	ListAudit(ctx context.Context, limit int) ([]AuditEntry, error)

	// GetSetting returns a settings value (JSON) or ErrNotFound.
	GetSetting(ctx context.Context, key string) (string, error)
	SetSetting(ctx context.Context, key, valueJSON string) error

	// GetOIDCConfig returns the draft or confirmed OIDC config (§4.2), or
	// ErrNotFound.
	GetOIDCConfig(ctx context.Context, state string) (*OIDCConfig, error)
	// SaveOIDCDraft creates the draft or replaces its fields, clearing any
	// earlier test result, and writes the audit entry, in one transaction.
	SaveOIDCDraft(ctx context.Context, c OIDCConfig, audit AuditEntry) (*OIDCConfig, error)
	// RecordOIDCTest stores a test run on draft id. testedAt is non-nil only
	// when every check passed; it is what ConfirmOIDC requires. Returns
	// ErrNotFound if id is no longer the draft.
	RecordOIDCTest(ctx context.Context, id int64, resultJSON string, testedAt *time.Time, testedBy string) error
	// ConfirmOIDC makes draft id the confirmed config (the previous one
	// becomes superseded) and writes the audit entry, in one transaction.
	// Returns ErrNotTested unless id is still the draft and passed its test.
	ConfirmOIDC(ctx context.Context, id int64, by string, at time.Time, audit AuditEntry) error
	DeleteOIDCDraft(ctx context.Context, audit AuditEntry) error

	UpsertUser(ctx context.Context, u User) error
	GetUser(ctx context.Context, sub string) (*User, error)

	// Catalog (§5.1). GetCatalog reads everything in one transaction. Every
	// write also adds its audit entry, in the same transaction. Writes return
	// ErrConflict when a slug or Authentik app is already taken.
	GetCatalog(ctx context.Context) (*Catalog, error)
	// SaveService creates (ID 0) or updates a service and replaces its
	// groups, app links and placements. It returns the service's ID.
	SaveService(ctx context.Context, svc Service, placements []Placement, audit AuditEntry) (int64, error)
	DeleteService(ctx context.Context, id int64, audit AuditEntry) error
	// SaveCategory creates (ID 0, appended last) or updates a category; its
	// Sections are ignored.
	SaveCategory(ctx context.Context, c Category, audit AuditEntry) (int64, error)
	DeleteCategory(ctx context.Context, id int64, audit AuditEntry) error
	// SaveSection creates (ID 0, appended last in its category) or updates a
	// section's title and kind.
	SaveSection(ctx context.Context, sec Section, audit AuditEntry) (int64, error)
	DeleteSection(ctx context.Context, id int64, audit AuditEntry) error
	// ReorderCategories, ReorderSections and ReorderPlacements set sort_order
	// to each ID's position in the list.
	ReorderCategories(ctx context.Context, ids []int64, audit AuditEntry) error
	ReorderSections(ctx context.Context, ids []int64, audit AuditEntry) error
	ReorderPlacements(ctx context.Context, sectionID int64, serviceIDs []int64, audit AuditEntry) error
	// ApplyStarterTemplate creates the given categories and their sections,
	// in order. It returns ErrNotEmpty if any category exists.
	ApplyStarterTemplate(ctx context.Context, cats []Category, audit AuditEntry) error

	CreateUpload(ctx context.Context, u Upload) (int64, error)
	GetUpload(ctx context.Context, id int64) (*Upload, error)
	DeleteUpload(ctx context.Context, id int64) error
}

// ErrConflict is returned when a write would duplicate a unique value, such
// as a category slug or a service's Authentik app.
var ErrConflict = errors.New("already exists")

// ErrNotEmpty is returned by ApplyStarterTemplate when the catalog already
// has categories.
var ErrNotEmpty = errors.New("the catalog already has categories")

// Service sources and visibilities (§5.1).
const (
	SourceAuthentik = "authentik"
	SourceLink      = "link"

	VisibleAll    = "all"
	VisibleGroups = "groups"
)

// Section kinds (§5.1).
const (
	KindRequest = "request"
	KindConsume = "consume"
	KindOther   = "other"
)

// Catalog is the whole catalog: services by name, categories in order, each
// with its sections in order, each with its placements in order.
type Catalog struct {
	Services   []Service
	Categories []Category
}

// Service is one row of services, with its groups and app links.
type Service struct {
	ID             int64
	Source         string // SourceAuthentik or SourceLink
	AKSlug         string // Authentik services only
	Name           string
	URL            string // launch URL; for Authentik services it overrides Authentik's
	Icon           string // built-in icon name or http(s) image URL
	IconUploadID   *int64 // an uploaded icon, which wins over Icon
	Description    string
	InstructionsMD string
	NewTab         bool
	Visibility     string   // custom links: VisibleAll or VisibleGroups
	Groups         []string // custom links with VisibleGroups
	Enabled        bool
	AppLinks       []AppLink
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

// AppLink is a store or download link for one platform.
type AppLink struct {
	Platform string
	URL      string
}

// Category is a left-menu entry.
type Category struct {
	ID        int64
	Slug      string
	Name      string
	Icon      string
	IntroMD   string
	SortOrder int
	Sections  []Section
}

// Section is a titled group of services within a category.
type Section struct {
	ID         int64
	CategoryID int64
	Title      string
	Kind       string // KindRequest, KindConsume or KindOther
	SortOrder  int
	Placements []Placement
}

// Placement puts a service in a section.
type Placement struct {
	SectionID int64
	ServiceID int64
	NoteMD    string
	SortOrder int
}

// ErrNotTested is returned by ConfirmOIDC when the draft hasn't passed a test
// since it was last saved.
var ErrNotTested = errors.New("the OIDC draft has not passed a test since it was saved")

// OIDC config states.
const (
	OIDCDraft     = "draft"
	OIDCConfirmed = "confirmed"
)

// OIDCConfig is one row of oidc_configs. Secrets are encrypted by the caller;
// ClaimMap and AdminGroups are JSON.
type OIDCConfig struct {
	ID              int64
	State           string
	IssuerURL       string
	ClientID        string
	ClientSecretEnc []byte
	Scopes          string
	ClaimMapJSON    string
	AdminGroupsJSON string
	AKBaseURL       string
	AKTokenEnc      []byte
	AKAppSlug       string
	TestResultJSON  string
	TestedAt        *time.Time
	TestedBy        string
	ConfirmedAt     *time.Time
	ConfirmedBy     string
	CreatedBy       string
	CreatedAt       time.Time
	UpdatedAt       time.Time
}

// User is an OIDC user as last seen at sign-in.
type User struct {
	Sub         string
	Username    string
	DisplayName string
	Email       string
	AKPK        *int64
	GroupsJSON  string
	LastLoginAt time.Time
	CreatedAt   time.Time
}

// Upload is a stored file (logo, service icon).
type Upload struct {
	ID          int64
	Kind        string
	ContentType string
	Bytes       []byte
	SHA256      string
	CreatedAt   time.Time
}

// LocalUser is the bootstrap admin (the only local account, §4.1).
type LocalUser struct {
	ID                int64
	Username          string
	PasswordHash      string
	MustChange        bool
	PasswordChangedAt *time.Time
	CreatedAt         time.Time
	UpdatedAt         time.Time
}

// Session kinds.
const (
	SessionLocal = "local"
	SessionOIDC  = "oidc"
)

// Session is a server-side session. ID is the hash of the cookie value; Data
// is encrypted by the caller.
type Session struct {
	ID         string
	Kind       string
	Subject    string
	Data       []byte
	CreatedAt  time.Time
	LastSeenAt time.Time
	ExpiresAt  time.Time
}

// AuditEntry is one row of the audit log. Detail is a JSON object.
type AuditEntry struct {
	ID     int64
	At     time.Time
	Actor  string
	Action string
	Detail string
}

// PasswordChange is the input to ChangeLocalPassword.
type PasswordChange struct {
	UserID       int64
	PasswordHash string
	At           time.Time
	Audit        AuditEntry
	OldSessionID string
	NewSession   Session
}

// StartupLockID is the PostgreSQL advisory lock key ("hearthpo" in ASCII).
const StartupLockID int64 = 0x6865617274686f

// Meta keys.
const (
	MetaKeyCheck = "key_check"
)
