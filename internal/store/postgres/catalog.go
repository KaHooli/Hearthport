package postgres

import (
	"context"
	"errors"
	"math"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/kahooli/hearthport/internal/store"
	"github.com/kahooli/hearthport/internal/store/postgres/db"
)

func nullStr(s string) pgtype.Text { return pgtype.Text{String: s, Valid: s != ""} }

func nullID(id *int64) pgtype.Int8 {
	if id == nil {
		return pgtype.Int8{}
	}
	return pgtype.Int8{Int64: *id, Valid: true}
}

// i32 converts a sort order; real catalogs are far from the limit.
func i32(n int) int32 {
	if n > math.MaxInt32 {
		return math.MaxInt32
	}
	if n < math.MinInt32 {
		return math.MinInt32
	}
	return int32(n)
}

// conflict maps a unique-constraint failure to store.ErrConflict.
func conflict(err error) error {
	var pe *pgconn.PgError
	if errors.As(err, &pe) && pe.Code == "23505" {
		return store.ErrConflict
	}
	return err
}

func (s *Store) GetCatalog(ctx context.Context) (*store.Catalog, error) {
	var out *store.Catalog
	err := s.tx(ctx, func(q *db.Queries) error {
		svcRows, err := q.ListServices(ctx)
		if err != nil {
			return err
		}
		grpRows, err := q.ListServiceGroups(ctx)
		if err != nil {
			return err
		}
		linkRows, err := q.ListAppLinks(ctx)
		if err != nil {
			return err
		}
		catRows, err := q.ListCategories(ctx)
		if err != nil {
			return err
		}
		secRows, err := q.ListSections(ctx)
		if err != nil {
			return err
		}
		plRows, err := q.ListPlacements(ctx)
		if err != nil {
			return err
		}
		svcs := make([]store.Service, 0, len(svcRows))
		for _, r := range svcRows {
			svc := store.Service{
				ID: r.ID, Source: r.Source, AKSlug: r.AkSlug.String, Name: r.Name, URL: r.Url, Icon: r.Icon,
				Description: r.Description, InstructionsMD: r.InstructionsMd, NewTab: r.NewTab,
				Visibility: r.Visibility, Enabled: r.Enabled, CreatedAt: utc(r.CreatedAt), UpdatedAt: utc(r.UpdatedAt),
			}
			if r.IconUploadID.Valid {
				id := r.IconUploadID.Int64
				svc.IconUploadID = &id
			}
			svcs = append(svcs, svc)
		}
		groups := map[int64][]string{}
		for _, g := range grpRows {
			groups[g.ServiceID] = append(groups[g.ServiceID], g.GroupName)
		}
		links := map[int64][]store.AppLink{}
		for _, l := range linkRows {
			links[l.ServiceID] = append(links[l.ServiceID], store.AppLink{Platform: l.Platform, URL: l.Url})
		}
		cats := make([]store.Category, 0, len(catRows))
		for _, r := range catRows {
			cats = append(cats, store.Category{ID: r.ID, Slug: r.Slug, Name: r.Name, Icon: r.Icon, IntroMD: r.IntroMd, SortOrder: int(r.SortOrder)})
		}
		secs := make([]store.Section, 0, len(secRows))
		for _, r := range secRows {
			secs = append(secs, store.Section{ID: r.ID, CategoryID: r.CategoryID, Title: r.Title, Kind: r.Kind, SortOrder: int(r.SortOrder)})
		}
		pls := make([]store.Placement, 0, len(plRows))
		for _, r := range plRows {
			pls = append(pls, store.Placement{SectionID: r.SectionID, ServiceID: r.ServiceID, NoteMD: r.NoteMd, SortOrder: int(r.SortOrder)})
		}
		out = store.BuildCatalog(svcs, groups, links, cats, secs, pls)
		return nil
	})
	return out, err
}

func (s *Store) SaveService(ctx context.Context, svc store.Service, placements []store.Placement, audit store.AuditEntry) (int64, error) {
	id := svc.ID
	now := time.Now()
	err := s.tx(ctx, func(q *db.Queries) error {
		akSlug := nullStr(svc.AKSlug)
		if svc.Source != store.SourceAuthentik {
			akSlug = pgtype.Text{}
		}
		if id == 0 {
			var err error
			id, err = q.InsertService(ctx, db.InsertServiceParams{
				Source: svc.Source, AkSlug: akSlug, Name: svc.Name, Url: svc.URL, Icon: svc.Icon,
				IconUploadID: nullID(svc.IconUploadID), Description: svc.Description, InstructionsMd: svc.InstructionsMD,
				NewTab: svc.NewTab, Visibility: svc.Visibility, Enabled: svc.Enabled, Now: now,
			})
			if err != nil {
				return conflict(err)
			}
		} else {
			n, err := q.UpdateService(ctx, db.UpdateServiceParams{
				Source: svc.Source, AkSlug: akSlug, Name: svc.Name, Url: svc.URL, Icon: svc.Icon,
				IconUploadID: nullID(svc.IconUploadID), Description: svc.Description, InstructionsMd: svc.InstructionsMD,
				NewTab: svc.NewTab, Visibility: svc.Visibility, Enabled: svc.Enabled, Now: now, ID: id,
			})
			if err != nil {
				return conflict(err)
			}
			if n == 0 {
				return store.ErrNotFound
			}
		}
		if err := q.DeleteServiceGroups(ctx, id); err != nil {
			return err
		}
		for _, g := range svc.Groups {
			if err := q.InsertServiceGroup(ctx, db.InsertServiceGroupParams{ServiceID: id, GroupName: g}); err != nil {
				return conflict(err)
			}
		}
		if err := q.DeleteAppLinks(ctx, id); err != nil {
			return err
		}
		for i, l := range svc.AppLinks {
			if err := q.InsertAppLink(ctx, db.InsertAppLinkParams{ServiceID: id, Platform: l.Platform, Url: l.URL, SortOrder: int32(i)}); err != nil {
				return err
			}
		}
		if err := q.DeleteServicePlacements(ctx, id); err != nil {
			return err
		}
		for _, p := range placements {
			if err := q.InsertPlacement(ctx, db.InsertPlacementParams{SectionID: p.SectionID, ServiceID: id, NoteMd: p.NoteMD, SortOrder: i32(p.SortOrder)}); err != nil {
				return conflict(err)
			}
		}
		return addAudit(ctx, q, audit)
	})
	return id, err
}

// deleted runs a delete that must hit one row, then writes the audit entry.
func (s *Store) deleted(ctx context.Context, del func(*db.Queries) (int64, error), audit store.AuditEntry) error {
	return s.tx(ctx, func(q *db.Queries) error {
		n, err := del(q)
		if err != nil {
			return err
		}
		if n == 0 {
			return store.ErrNotFound
		}
		return addAudit(ctx, q, audit)
	})
}

func (s *Store) DeleteService(ctx context.Context, id int64, audit store.AuditEntry) error {
	return s.deleted(ctx, func(q *db.Queries) (int64, error) { return q.DeleteService(ctx, id) }, audit)
}

func (s *Store) SaveCategory(ctx context.Context, c store.Category, audit store.AuditEntry) (int64, error) {
	id := c.ID
	err := s.tx(ctx, func(q *db.Queries) error {
		if id == 0 {
			var err error
			id, err = q.InsertCategory(ctx, db.InsertCategoryParams{Slug: c.Slug, Name: c.Name, Icon: c.Icon, IntroMd: c.IntroMD})
			if err != nil {
				return conflict(err)
			}
		} else {
			n, err := q.UpdateCategory(ctx, db.UpdateCategoryParams{Slug: c.Slug, Name: c.Name, Icon: c.Icon, IntroMd: c.IntroMD, ID: id})
			if err != nil {
				return conflict(err)
			}
			if n == 0 {
				return store.ErrNotFound
			}
		}
		return addAudit(ctx, q, audit)
	})
	return id, err
}

func (s *Store) DeleteCategory(ctx context.Context, id int64, audit store.AuditEntry) error {
	return s.deleted(ctx, func(q *db.Queries) (int64, error) { return q.DeleteCategory(ctx, id) }, audit)
}

func (s *Store) SaveSection(ctx context.Context, sec store.Section, audit store.AuditEntry) (int64, error) {
	id := sec.ID
	err := s.tx(ctx, func(q *db.Queries) error {
		if id == 0 {
			var err error
			id, err = q.InsertSection(ctx, db.InsertSectionParams{CategoryID: sec.CategoryID, Title: sec.Title, Kind: sec.Kind})
			if err != nil {
				return err
			}
		} else {
			n, err := q.UpdateSection(ctx, db.UpdateSectionParams{Title: sec.Title, Kind: sec.Kind, ID: id})
			if err != nil {
				return err
			}
			if n == 0 {
				return store.ErrNotFound
			}
		}
		return addAudit(ctx, q, audit)
	})
	return id, err
}

func (s *Store) DeleteSection(ctx context.Context, id int64, audit store.AuditEntry) error {
	return s.deleted(ctx, func(q *db.Queries) (int64, error) { return q.DeleteSection(ctx, id) }, audit)
}

func (s *Store) ReorderCategories(ctx context.Context, ids []int64, audit store.AuditEntry) error {
	return s.tx(ctx, func(q *db.Queries) error {
		for i, id := range ids {
			if err := q.SetCategoryOrder(ctx, db.SetCategoryOrderParams{SortOrder: int32(i + 1), ID: id}); err != nil {
				return err
			}
		}
		return addAudit(ctx, q, audit)
	})
}

func (s *Store) ReorderSections(ctx context.Context, ids []int64, audit store.AuditEntry) error {
	return s.tx(ctx, func(q *db.Queries) error {
		for i, id := range ids {
			if err := q.SetSectionOrder(ctx, db.SetSectionOrderParams{SortOrder: int32(i + 1), ID: id}); err != nil {
				return err
			}
		}
		return addAudit(ctx, q, audit)
	})
}

func (s *Store) ReorderPlacements(ctx context.Context, sectionID int64, serviceIDs []int64, audit store.AuditEntry) error {
	return s.tx(ctx, func(q *db.Queries) error {
		for i, id := range serviceIDs {
			if err := q.SetPlacementOrder(ctx, db.SetPlacementOrderParams{SortOrder: int32(i + 1), SectionID: sectionID, ServiceID: id}); err != nil {
				return err
			}
		}
		return addAudit(ctx, q, audit)
	})
}

func (s *Store) ApplyStarterTemplate(ctx context.Context, cats []store.Category, audit store.AuditEntry) error {
	return s.tx(ctx, func(q *db.Queries) error {
		n, err := q.CountCategories(ctx)
		if err != nil {
			return err
		}
		if n > 0 {
			return store.ErrNotEmpty
		}
		for _, c := range cats {
			id, err := q.InsertCategory(ctx, db.InsertCategoryParams{Slug: c.Slug, Name: c.Name, Icon: c.Icon, IntroMd: c.IntroMD})
			if err != nil {
				return conflict(err)
			}
			for _, sec := range c.Sections {
				if _, err := q.InsertSection(ctx, db.InsertSectionParams{CategoryID: id, Title: sec.Title, Kind: sec.Kind}); err != nil {
					return err
				}
			}
		}
		return addAudit(ctx, q, audit)
	})
}
