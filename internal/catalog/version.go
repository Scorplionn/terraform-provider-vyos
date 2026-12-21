// Copyright (c) 2026 Konstantin Satvaldyev
// SPDX-License-Identifier: MIT

package catalog

import (
	"embed"
	"fmt"
	"io/fs"
	"regexp"
	"sort"
	"strconv"
	"sync"
)

// Version is a VyOS image version, such as "1.5.1" or
// "1.5-rolling-202612160443".
type Version struct {
	Major, Minor, Patch int
	// PreRelease is everything after the first "-", for example
	// "rolling-202612160443". It is empty for a release.
	PreRelease string
}

var versionRe = regexp.MustCompile(`^(\d+)\.(\d+)(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?$`)

// ParseVersion parses what the router reports in the version field of
// /info.
func ParseVersion(s string) (Version, error) {
	m := versionRe.FindStringSubmatch(s)
	if m == nil {
		return Version{}, fmt.Errorf("not a VyOS version: %q", s)
	}
	v := Version{PreRelease: m[4]}
	v.Major, _ = strconv.Atoi(m[1])
	v.Minor, _ = strconv.Atoi(m[2])
	v.Patch, _ = strconv.Atoi(m[3])
	return v, nil
}

func (v Version) String() string {
	s := fmt.Sprintf("%d.%d.%d", v.Major, v.Minor, v.Patch)
	if v.PreRelease != "" {
		return s + "-" + v.PreRelease
	}
	return s
}

// Line is the major.minor the version belongs to, for example "1.5". It is
// what decides which catalogs may serve as a hint.
func (v Version) Line() string { return fmt.Sprintf("%d.%d", v.Major, v.Minor) }

// Compare returns -1, 0 or 1 as a is less than, equal to or greater than b.
// A release is greater than any pre-release of the same number, which orders
// rolling builds before the release they lead up to and is the only claim
// the ordering makes: two rolling builds are compared by their text, not by
// when they were built.
func Compare(a, b Version) int {
	for _, p := range [][2]int{{a.Major, b.Major}, {a.Minor, b.Minor}, {a.Patch, b.Patch}} {
		if p[0] < p[1] {
			return -1
		}
		if p[0] > p[1] {
			return 1
		}
	}
	switch {
	case a.PreRelease == b.PreRelease:
		return 0
	case a.PreRelease == "":
		return 1
	case b.PreRelease == "":
		return -1
	case a.PreRelease < b.PreRelease:
		return -1
	default:
		return 1
	}
}

// Mode says how much a catalog may be trusted for the router at hand.
type Mode int

const (
	// ModeNone: there is no catalog for the router's line of versions.
	// Node kinds are learned from the router, and paths are not checked
	// in advance.
	ModeNone Mode = iota
	// ModeHint: the catalog was taken from another version of the same
	// line, typically a rolling build. A path it does not know is a
	// warning, not an error.
	ModeHint
	// ModeStrict: the catalog was taken from the router's exact version.
	// An unknown path is an error.
	ModeStrict
)

func (m Mode) String() string {
	switch m {
	case ModeNone:
		return "none"
	case ModeHint:
		return "hint"
	case ModeStrict:
		return "strict"
	}
	return fmt.Sprintf("Mode(%d)", int(m))
}

// Selection is the catalog chosen for a router and how far it can be
// trusted there.
type Selection struct {
	Mode    Mode
	Catalog *Catalog
	Reason  string
}

// Set is a collection of catalogs, one per version.
type Set struct {
	catalogs []*Catalog
}

// NewSet builds a set out of catalogs. Every catalog must name its version,
// and no two may share one.
func NewSet(catalogs ...*Catalog) (*Set, error) {
	if len(catalogs) == 0 {
		return nil, fmt.Errorf("catalog set is empty")
	}
	seen := make(map[string]int, len(catalogs))
	for _, c := range catalogs {
		if c.VyOSVersion == "" {
			return nil, fmt.Errorf("catalog does not name its VyOS version")
		}
		if err := checkVersion(c.VyOSVersion); err != nil {
			return nil, err
		}
		if prev, dup := seen[c.VyOSVersion]; dup {
			return nil, fmt.Errorf("two catalogs for VyOS %s (%d and %d nodes)",
				c.VyOSVersion, prev, c.Len())
		}
		seen[c.VyOSVersion] = c.Len()
	}
	s := &Set{catalogs: append([]*Catalog(nil), catalogs...)}
	sort.Slice(s.catalogs, func(i, j int) bool {
		return Compare(s.catalogs[i].Version(), s.catalogs[j].Version()) < 0
	})
	return s, nil
}

func checkVersion(s string) error {
	if _, err := ParseVersion(s); err != nil {
		return fmt.Errorf("catalog names an unparsable VyOS version: %w", err)
	}
	return nil
}

// Catalogs returns the catalogs sorted by version.
func (s *Set) Catalogs() []*Catalog { return s.catalogs }

// Select chooses the catalog for a router version.
//
// The catalog of the exact version is strict. Otherwise the newest catalog
// of the same line is a hint: a rolling build of 1.5 is served by the 1.5
// catalog, because most paths do not move within a line. A version whose
// line has no catalog gets none.
func (s *Set) Select(v Version) Selection {
	var hint *Catalog
	for _, c := range s.catalogs {
		switch {
		case c.VyOSVersion == v.String():
			return Selection{Mode: ModeStrict, Catalog: c,
				Reason: fmt.Sprintf("catalog for VyOS %s", v)}
		case c.Version().Line() == v.Line():
			hint = c // sorted ascending, so the last one is the newest
		}
	}
	if hint != nil {
		return Selection{Mode: ModeHint, Catalog: hint,
			Reason: fmt.Sprintf("no catalog for VyOS %s, using the catalog for VyOS %s as a hint", v, hint.VyOSVersion)}
	}
	return Selection{Mode: ModeNone,
		Reason: fmt.Sprintf("no catalog for VyOS %s", v)}
}

//go:embed catalogs/*.json.gz
var embedded embed.FS

var loadEmbedded = sync.OnceValues(func() (*Set, error) {
	entries, err := fs.ReadDir(embedded, "catalogs")
	if err != nil {
		return nil, fmt.Errorf("catalog: embedded: %w", err)
	}
	var catalogs []*Catalog
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		f, err := embedded.Open("catalogs/" + e.Name())
		if err != nil {
			return nil, fmt.Errorf("catalog: embedded %s: %w", e.Name(), err)
		}
		c, err := ParseGZIP(f)
		_ = f.Close()
		if err != nil {
			return nil, fmt.Errorf("catalog: embedded %s: %w", e.Name(), err)
		}
		catalogs = append(catalogs, c)
	}
	return NewSet(catalogs...)
})

// Embedded returns the catalogs the provider is built with.
func Embedded() (*Set, error) { return loadEmbedded() }

// Version is the version the catalog was taken from.
func (c *Catalog) Version() Version {
	v, err := ParseVersion(c.VyOSVersion)
	if err != nil {
		return Version{}
	}
	return v
}
