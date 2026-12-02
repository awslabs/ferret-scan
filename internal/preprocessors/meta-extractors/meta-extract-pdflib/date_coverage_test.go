// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package metaextractpdflib

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCovExtractInt(t *testing.T) {
	tests := []struct {
		s                  string
		start, length, def int
		want               int
	}{
		{"20210506", 0, 4, 9, 2021},
		{"20210506", 4, 2, 9, 5},
		{"20210506", 6, 2, 9, 6},
		{"20210506", 8, 2, 9, 9}, // past the end: default
		{"20210506", 6, 3, 9, 9}, // runs past the end: default
		{"20ab0506", 2, 2, 9, 9}, // not a number: default
		{"", 0, 1, 7, 7},
	}
	for _, tt := range tests {
		if got := extractInt(tt.s, tt.start, tt.length, tt.def); got != tt.want {
			t.Errorf("extractInt(%q,%d,%d,%d) = %d, want %d", tt.s, tt.start, tt.length, tt.def, got, tt.want)
		}
	}
}

func TestCovParsePDFDate(t *testing.T) {
	t.Run("full timestamp without an offset is read as UTC", func(t *testing.T) {
		got, err := parsePDFDate("D:20210506070809")
		if err != nil {
			t.Fatal(err)
		}
		if want := time.Date(2021, 5, 6, 7, 8, 9, 0, time.UTC); !got.Equal(want) {
			t.Errorf("got %v, want %v", got, want)
		}
	})
	t.Run("missing components default to the first of the month at midnight", func(t *testing.T) {
		got, err := parsePDFDate("2019")
		if err != nil {
			t.Fatal(err)
		}
		if want := time.Date(2019, 1, 1, 0, 0, 0, 0, time.UTC); !got.Equal(want) {
			t.Errorf("got %v, want %v", got, want)
		}
		got, _ = parsePDFDate("D:201907")
		if want := time.Date(2019, 7, 1, 0, 0, 0, 0, time.UTC); !got.Equal(want) {
			t.Errorf("got %v, want %v", got, want)
		}
	})
	t.Run("an offset sets the zone", func(t *testing.T) {
		for in, want := range map[string]int{
			"D:20210506070809+02'00'": 2 * 3600,
			"D:20210506070809-05'30'": -(5*3600 + 30*60),
			"D:20210506070809Z":       0,
		} {
			got, err := parsePDFDate(in)
			if err != nil {
				t.Fatalf("%s: %v", in, err)
			}
			if _, off := got.Zone(); off != want {
				t.Errorf("%s: zone offset = %d, want %d", in, off, want)
			}
		}
	})
	t.Run("too short", func(t *testing.T) {
		for _, in := range []string{"", "D:", "D:20", "123"} {
			if _, err := parsePDFDate(in); err == nil {
				t.Errorf("parsePDFDate(%q) must fail", in)
			}
		}
	})
}

func TestCovExtractMetadataParsesInfoDates(t *testing.T) {
	pdf := "%PDF-1.4\n" +
		"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n" +
		"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n" +
		"3 0 obj\n<< /Type /Page /Parent 2 0 R >>\nendobj\n" +
		"4 0 obj\n<< /Title (Plan) /CreationDate (D:20210506070809+02'00') /ModDate (D:20220102030405) >>\nendobj\n" +
		"trailer\n<< /Root 1 0 R /Info 4 0 R >>\n%%EOF\n"
	p := filepath.Join(t.TempDir(), "d.pdf")
	if err := os.WriteFile(p, []byte(pdf), 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := ExtractMetadata(p)
	if err != nil {
		t.Fatal(err)
	}
	if m.Title != "Plan" || m.Version != "1.4" || m.PageCount != 1 {
		t.Errorf("metadata = %+v", m)
	}
	if m.CreatedDate.IsZero() || m.CreatedDate.Year() != 2021 {
		t.Errorf("CreatedDate = %v", m.CreatedDate)
	}
	if want := time.Date(2022, 1, 2, 3, 4, 5, 0, time.UTC); !m.ModDate.Equal(want) {
		t.Errorf("ModDate = %v, want %v", m.ModDate, want)
	}
	if m.Properties["CreationDate"] != "D:20210506070809+02'00'" || m.Properties["ModificationDate"] != "D:20220102030405" {
		t.Errorf("properties = %v", m.Properties)
	}
}
