package store

// BuildCatalog assembles a Catalog from rows read in order: services by name,
// categories and sections by sort order, placements by section and sort
// order. Both database implementations use it after reading their tables.
func BuildCatalog(svcs []Service, groups map[int64][]string, links map[int64][]AppLink,
	cats []Category, secs []Section, pls []Placement) *Catalog {
	for i := range svcs {
		svcs[i].Groups = groups[svcs[i].ID]
		svcs[i].AppLinks = links[svcs[i].ID]
	}
	bySection := map[int64][]Placement{}
	for _, p := range pls {
		bySection[p.SectionID] = append(bySection[p.SectionID], p)
	}
	byCategory := map[int64][]Section{}
	for _, s := range secs {
		s.Placements = bySection[s.ID]
		byCategory[s.CategoryID] = append(byCategory[s.CategoryID], s)
	}
	for i := range cats {
		cats[i].Sections = byCategory[cats[i].ID]
	}
	return &Catalog{Services: svcs, Categories: cats}
}

// Service returns the service with the given ID, or nil.
func (c *Catalog) Service(id int64) *Service {
	for i := range c.Services {
		if c.Services[i].ID == id {
			return &c.Services[i]
		}
	}
	return nil
}

// Category returns the category with the given ID, or nil.
func (c *Catalog) Category(id int64) *Category {
	for i := range c.Categories {
		if c.Categories[i].ID == id {
			return &c.Categories[i]
		}
	}
	return nil
}

// Section returns the section with the given ID, or nil.
func (c *Catalog) Section(id int64) *Section {
	for i := range c.Categories {
		for j := range c.Categories[i].Sections {
			if c.Categories[i].Sections[j].ID == id {
				return &c.Categories[i].Sections[j]
			}
		}
	}
	return nil
}

// PlacementsOf returns every placement of a service, in category and
// section order.
func (c *Catalog) PlacementsOf(serviceID int64) []Placement {
	var out []Placement
	for _, cat := range c.Categories {
		for _, sec := range cat.Sections {
			for _, p := range sec.Placements {
				if p.ServiceID == serviceID {
					out = append(out, p)
				}
			}
		}
	}
	return out
}
