// Copyright (c) 2026 Konstantin Satvaldyev
// SPDX-License-Identifier: MIT

package catalog

import (
	"reflect"
	"testing"
)

func TestParseVersion(t *testing.T) {
	tests := []struct {
		in      string
		want    Version
		wantErr bool
	}{
		{"1.5.1", Version{1, 5, 1, ""}, false},
		{"1.5.0", Version{1, 5, 0, ""}, false},
		{"1.5", Version{1, 5, 0, ""}, false},
		{"1.5-rolling-202612160443", Version{1, 5, 0, "rolling-202612160443"}, false},
		{"1.6-rolling-20261216", Version{1, 6, 0, "rolling-20261216"}, false},
		{"", Version{}, true},
		{"current", Version{}, true},
		{"v1.5.1", Version{}, true},
		{"1.5.1-rolling", Version{1, 5, 1, "rolling"}, false},
	}
	for _, tt := range tests {
		got, err := ParseVersion(tt.in)
		if (err != nil) != tt.wantErr {
			t.Errorf("ParseVersion(%q) error = %v, wantErr %v", tt.in, err, tt.wantErr)
			continue
		}
		if !reflect.DeepEqual(got, tt.want) {
			t.Errorf("ParseVersion(%q) = %+v, want %+v", tt.in, got, tt.want)
		}
	}
}

func TestVersionString(t *testing.T) {
	// A version without a patch is printed with one, the way the router
	// reports releases.
	for in, want := range map[string]string{"1.5.1": "1.5.1", "1.5": "1.5.0", "1.5-rolling-2026": "1.5.0-rolling-2026"} {
		v, err := ParseVersion(in)
		if err != nil {
			t.Fatalf("ParseVersion(%q) error: %v", in, err)
		}
		if got := v.String(); got != want {
			t.Errorf("ParseVersion(%q).String() = %q, want %q", in, got, want)
		}
	}
}

func TestVersionProperties(t *testing.T) {
	v := Version{1, 5, 1, ""}
	if v.Line() != "1.5" {
		t.Errorf("release 1.5.1: Line() = %q", v.Line())
	}
	r := Version{1, 5, 0, "rolling-202612160443"}
	if r.Line() != "1.5" {
		t.Errorf("rolling 1.5: Line() = %q", r.Line())
	}
}

func TestCompare(t *testing.T) {
	tests := []struct {
		a, b string
		want int
	}{
		{"1.5.0", "1.5.1", -1},
		{"1.5.1", "1.5.1", 0},
		{"1.6.0", "1.5.9", 1},
		{"1.5.1", "1.5", 1},
		{"1.5.0", "1.5", 0},
		{"1.5-rolling-202612160443", "1.5.0", -1}, // a pre-release is below the release
		{"1.5-rolling-20261101000000", "1.5-rolling-202612160443", -1},
		{"1.5.1-rolling", "1.5.1", -1},
	}
	for _, tt := range tests {
		a, err := ParseVersion(tt.a)
		if err != nil {
			t.Fatalf("ParseVersion(%q): %v", tt.a, err)
		}
		b, err := ParseVersion(tt.b)
		if err != nil {
			t.Fatalf("ParseVersion(%q): %v", tt.b, err)
		}
		if got := Compare(a, b); got != tt.want {
			t.Errorf("Compare(%s, %s) = %d, want %d", tt.a, tt.b, got, tt.want)
		}
	}
}

func TestSelect(t *testing.T) {
	s := mustEmbedded(t)
	tests := []struct {
		version  string
		wantMode Mode
		wantCat  string // version of the selected catalog, "" for none
	}{
		{"1.5.0", ModeStrict, "1.5.0"},
		{"1.5.1", ModeStrict, "1.5.1"},
		{"1.5.2", ModeHint, "1.5.1"}, // newer than every catalog of its line
		{"1.5", ModeStrict, "1.5.0"}, // reported as 1.5.0
		{"1.5-rolling-202612160443", ModeHint, "1.5.1"},
		{"1.6-rolling-202612160443", ModeNone, ""},
		{"1.4.5", ModeNone, ""},
	}
	for _, tt := range tests {
		t.Run(tt.version, func(t *testing.T) {
			v, err := ParseVersion(tt.version)
			if err != nil {
				t.Fatalf("ParseVersion() error: %v", err)
			}
			got := s.Select(v)
			if got.Mode != tt.wantMode {
				t.Errorf("Mode = %s, want %s (%s)", got.Mode, tt.wantMode, got.Reason)
			}
			switch {
			case tt.wantCat == "" && got.Catalog != nil:
				t.Errorf("Catalog = VyOS %s, want none", got.Catalog.VyOSVersion)
			case tt.wantCat != "" && (got.Catalog == nil || got.Catalog.VyOSVersion != tt.wantCat):
				t.Errorf("Catalog = %v, want VyOS %s", got.Catalog, tt.wantCat)
			}
			if got.Reason == "" {
				t.Error("Reason is empty")
			}
		})
	}
}

func TestModeString(t *testing.T) {
	for m, want := range map[Mode]string{ModeNone: "none", ModeHint: "hint", ModeStrict: "strict", Mode(9): "Mode(9)"} {
		if got := m.String(); got != want {
			t.Errorf("Mode(%d).String() = %q, want %q", int(m), got, want)
		}
	}
}
