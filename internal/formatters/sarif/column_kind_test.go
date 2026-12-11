// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package sarif

import (
	"encoding/json"
	"math/rand"
	"strings"
	"testing"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/awslabs/ferret-scan/v2/internal/detector"
	"github.com/awslabs/ferret-scan/v2/internal/formatters"
)

// The SARIF column unit (#1230). The detector records 1-based UTF-8 byte columns; SARIF 2.1.0 has
// no byte unit and requires run.columnKind (§3.14.27), so this formatter declares utf16CodeUnits
// and converts. See columnKind for why that unit.

var allConfidence = map[string]bool{"high": true, "medium": true, "low": true}

const addr1230 = "user007@example.com"

// at1230 is a finding of value on line, positioned the way detector.AssignLineColumns positions it:
// the n-th occurrence (0-based), 1-based byte columns, exclusive end.
func at1230(line, value string, n int) detector.Match {
	off := -1
	for i := 0; i <= n; i++ {
		next := strings.Index(line[off+1:], value)
		if next < 0 {
			panic("value not in line")
		}
		off += 1 + next
	}
	return detector.Match{
		Text: value, Type: "EMAIL", Confidence: 90, LineNumber: 3, Filename: "notes.txt", Validator: "email",
		StartColumn: off + 1, EndColumn: off + len(value) + 1,
		Context: detector.ContextInfo{FullLine: line},
	}
}

// regions formats matches and returns the run's columnKind and each result's raw region.
func regions(t *testing.T, matches ...detector.Match) (string, []map[string]any) {
	t.Helper()
	out, err := NewFormatter().Format(matches, nil, formatters.FormatterOptions{ConfidenceLevel: allConfidence})
	if err != nil {
		t.Fatalf("Format: %v", err)
	}
	var report struct {
		Runs []struct {
			ColumnKind string `json:"columnKind"`
			Results    []struct {
				Locations []struct {
					PhysicalLocation struct {
						Region map[string]any `json:"region"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("not JSON: %v", err)
	}
	if len(report.Runs) != 1 {
		t.Fatalf("%d runs, want 1", len(report.Runs))
	}
	var got []map[string]any
	for _, r := range report.Runs[0].Results {
		got = append(got, r.Locations[0].PhysicalLocation.Region)
	}
	return report.Runs[0].ColumnKind, got
}

func intField(t *testing.T, region map[string]any, key string) (int, bool) {
	t.Helper()
	v, ok := region[key]
	if !ok {
		return 0, false
	}
	f, isNum := v.(float64)
	if !isNum {
		t.Fatalf("%s is %T, not a number", key, v)
	}
	return int(f), true
}

// utf16Text is the text a consumer counting UTF-16 code units reads at [start, end).
func utf16Text(line string, start, end int) string {
	units := utf16.Encode([]rune(line))
	if start < 1 || end-1 > len(units) || end < start {
		return "<outside the line>"
	}
	return string(utf16.Decode(units[start-1 : end-1]))
}

func TestEveryRunDeclaresTheColumnUnit(t *testing.T) {
	for name, matches := range map[string][]detector.Match{
		"with a result": {at1230("Contact "+addr1230, addr1230, 0)},
		// §3.14.27 allows it on an empty run, and the unit is the tool's, so a clean scan says it too.
		"with no result": nil,
	} {
		t.Run(name, func(t *testing.T) {
			kind, _ := regions(t, matches...)
			if kind != "utf16CodeUnits" {
				t.Errorf("run.columnKind is %q, want utf16CodeUnits; SARIF 2.1.0 §3.14.27 requires the unit "+
					"and has no byte unit", kind)
			}
		})
	}
}

// TestRegionColumnsCountUTF16CodeUnits: the region names the value's characters when a two-, three-
// or four-byte UTF-8 character precedes it. The four-byte one is outside the Basic Multilingual Plane,
// where a UTF-16 count (2) and a code point count (1) differ, so it tells the declared unit apart.
func TestRegionColumnsCountUTF16CodeUnits(t *testing.T) {
	for _, tc := range []struct {
		name, line string
		wantStart  int
	}{
		{"the issue's line", "Ansprechpartnerin für Rückfragen – Büro München: " + addr1230, 50},
		{"two-byte character", "Grüße: " + addr1230, 8},
		{"three-byte character", "Kontakt – " + addr1230, 11},
		{"four-byte character", "Notiz \U0001F600 " + addr1230, 10}, // 9 code points before it
		{"all three", "ü – \U0001F600 \U0001D11E: " + addr1230, 12},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, got := regions(t, at1230(tc.line, addr1230, 0))
			start, _ := intField(t, got[0], "startColumn")
			end, _ := intField(t, got[0], "endColumn")
			if start != tc.wantStart {
				t.Errorf("startColumn %d, want %d (the byte column is %d)", start, tc.wantStart,
					strings.Index(tc.line, addr1230)+1)
			}
			if text := utf16Text(tc.line, start, end); text != addr1230 {
				t.Errorf("region %d-%d names %q in UTF-16 code units, want the address", start, end, text)
			}
		})
	}
}

// TestTheEndColumnIsConvertedToo: a value that holds multi-byte characters itself, so a converted
// start with an unconverted end would overshoot.
func TestTheEndColumnIsConvertedToo(t *testing.T) {
	const name = "José Müller-Lüdenscheidt \U0001F600"
	line := "Name: Ångström \U0001F600 " + name + " – ok"
	m := at1230(line, name, 0)
	m.Type = "PERSON_NAME"
	_, got := regions(t, m)
	start, _ := intField(t, got[0], "startColumn")
	end, _ := intField(t, got[0], "endColumn")
	if text := utf16Text(line, start, end); text != name {
		t.Errorf("region %d-%d names %q, want %q", start, end, text, name)
	}
}

// TestASCIIColumnsAreUnchanged is the decoy: where every byte before and inside the finding is ASCII,
// bytes and UTF-16 code units are the same count, so the columns are today's byte for byte, including
// when non-ASCII text follows the finding.
func TestASCIIColumnsAreUnchanged(t *testing.T) {
	for name, line := range map[string]string{
		"ASCII line":               "Contact: " + addr1230 + " today",
		"non-ASCII after it":       "Contact " + addr1230 + " – Grüße \U0001F600",
		"at the start of the line": addr1230 + " – ü",
		"at the end of the line":   "mail " + addr1230,
	} {
		t.Run(name, func(t *testing.T) {
			m := at1230(line, addr1230, 0)
			_, got := regions(t, m)
			start, _ := intField(t, got[0], "startColumn")
			end, _ := intField(t, got[0], "endColumn")
			if start != m.StartColumn || end != m.EndColumn {
				t.Errorf("columns %d-%d, want the byte columns %d-%d unchanged", start, end, m.StartColumn, m.EndColumn)
			}
		})
	}
}

// TestTheSearchFallbackIsConvertedToo: a finding with no recorded column is located by searching the
// line, which yields a byte offset like any other.
func TestTheSearchFallbackIsConvertedToo(t *testing.T) {
	line := "Grüße \U0001F600 " + addr1230
	m := at1230(line, addr1230, 0)
	m.StartColumn, m.EndColumn = 0, 0
	_, got := regions(t, m)
	start, ok := intField(t, got[0], "startColumn")
	end, _ := intField(t, got[0], "endColumn")
	if !ok {
		t.Fatal("no startColumn: the search fallback must still position the finding")
	}
	if text := utf16Text(line, start, end); text != addr1230 {
		t.Errorf("region %d-%d names %q, want the address", start, end, text)
	}
}

// TestTwoOccurrencesOnANonASCIILineKeepTheirOwnRegions: #321's same-line case on a line where the
// conversion moves both regions.
func TestTwoOccurrencesOnANonASCIILineKeepTheirOwnRegions(t *testing.T) {
	line := "Grüße \U0001F600 " + addr1230 + " – " + addr1230 + " ü"
	_, got := regions(t, at1230(line, addr1230, 0), at1230(line, addr1230, 1))
	if len(got) != 2 {
		t.Fatalf("%d results, want 2", len(got))
	}
	seen := map[int]bool{}
	for _, r := range got {
		start, _ := intField(t, r, "startColumn")
		end, _ := intField(t, r, "endColumn")
		if text := utf16Text(line, start, end); text != addr1230 {
			t.Errorf("region %d-%d names %q, want the address", start, end, text)
		}
		seen[start] = true
	}
	if len(seen) != 2 {
		t.Errorf("both results got the same region; the second occurrence is never annotated")
	}
}

// TestAColumnThatCannotBeConvertedIsLeftOut: with no line to count in, or a span outside the line or
// inside a character, there is no right UTF-16 column. Both columns are left out, which SARIF reads as
// the whole line (§3.30.6, §3.30.8), and the line itself is kept.
func TestAColumnThatCannotBeConvertedIsLeftOut(t *testing.T) {
	short := "Grüße: " + addr1230
	long := strings.Repeat("ü", columnDirectWalkMax) + " " + addr1230
	for _, tc := range []struct {
		name       string
		line       string
		start, end int
	}{
		{"no line", "", 8, 27},
		{"end past the line", short, 3, len(short) + 5},
		{"start inside a character", short, 4, 10}, // byte 4 is the second byte of ü
		{"end inside a character", short, 1, 4},
		{"end past a long line", long, 3, len(long) + 5},
		{"start inside a character on a long line", long, 2, 12},
		{"end inside a character on a long line", long, 1, 2*columnIndexStride + 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := detector.Match{
				Text: addr1230, Type: "EMAIL", Confidence: 90, LineNumber: 7, Filename: "notes.txt",
				StartColumn: tc.start, EndColumn: tc.end, Context: detector.ContextInfo{FullLine: tc.line},
			}
			_, got := regions(t, m)
			if _, ok := got[0]["startColumn"]; ok {
				t.Errorf("startColumn emitted for a span that cannot be converted: %v", got[0])
			}
			if _, ok := got[0]["endColumn"]; ok {
				t.Errorf("endColumn emitted for a span that cannot be converted: %v", got[0])
			}
			if line, _ := intField(t, got[0], "startLine"); line != 7 {
				t.Errorf("startLine %d, want 7: the region must still name the line", line)
			}
		})
	}
}

// TestAnEndBeforeTheStartIsNotConverted: span's own contract, for a caller that hands it a reversed
// span. buildRegion never does (it derives the end from the start when the end is not past it), so
// this is checked on span directly, on both of its paths.
func TestAnEndBeforeTheStartIsNotConverted(t *testing.T) {
	var c columnConverter
	for name, line := range map[string]string{
		"short line": "Grüße: " + addr1230,
		"long line":  strings.Repeat("a", columnDirectWalkMax) + " " + addr1230,
	} {
		t.Run(name, func(t *testing.T) {
			if s, e, ok := c.span("f", 1, line, 20, 9); ok {
				t.Errorf("a reversed span converted to %d-%d", s, e)
			}
			if _, _, ok := c.span("f", 1, line, 0, 9); ok {
				t.Error("a start before the line converted")
			}
		})
	}
}

// TestBytesThatAreNotUTF8CountOneColumnEach. A plain-text file that is not UTF-8 is read as ISO-8859-1
// and never reaches the formatter as such a line, but text extracted from a document can (11 of 15,791
// findings on the public corpus). One column per byte that is not part of a UTF-8 character, the count
// of the one U+FFFD per such byte that encoding/json writes into the report's snippet.
func TestBytesThatAreNotUTF8CountOneColumnEach(t *testing.T) {
	for _, tc := range []struct {
		name, line string
		wantStart  int
	}{
		{"single bytes", "Caf\xe9 \xff: " + addr1230, 9},
		{"a cut-off three-byte character", "Grüße \xe2\x82 " + addr1230, 10},
		{"stray continuation bytes", "x\x80\x80 " + addr1230, 5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if utf8.ValidString(tc.line) {
				t.Fatal("the fixture must not be valid UTF-8")
			}
			m := at1230(tc.line, addr1230, 0)
			_, got := regions(t, m)
			start, _ := intField(t, got[0], "startColumn")
			end, _ := intField(t, got[0], "endColumn")
			if start != tc.wantStart || end != tc.wantStart+len(addr1230) {
				t.Errorf("columns %d-%d, want %d-%d", start, end, tc.wantStart, tc.wantStart+len(addr1230))
			}
		})
	}
}

// TestTheLongLineIndexAgreesWithTheStandardLibrary: for every byte offset of lines long enough to be
// indexed, the index gives the UTF-16 length of the line before it when the offset starts a character,
// and refuses it otherwise. The reference is Go's own decoding (a range over the string, which reads a
// byte that is not UTF-8 as one U+FFFD) and utf16.RuneLen, not this file's walk.
func TestTheLongLineIndexAgreesWithTheStandardLibrary(t *testing.T) {
	pieces := []string{"a", "ü", "–", "\U0001F600", "\xff", "\x80", "\xe2\x82", " "}
	rng := rand.New(rand.NewSource(1230))
	for round := 0; round < 6; round++ {
		var b strings.Builder
		target := columnDirectWalkMax + 1 + rng.Intn(3*columnIndexStride)
		for b.Len() < target {
			b.WriteString(pieces[rng.Intn(len(pieces))])
		}
		line := b.String()

		want := make([]int, len(line)+1)
		starts := make([]bool, len(line)+1)
		units := 0
		for i, r := range line {
			want[i], starts[i] = units, true
			units += utf16.RuneLen(r)
		}
		want[len(line)], starts[len(line)] = units, true

		idx := newLineIndex(line)
		for off := 0; off <= len(line); off++ {
			got, ok := idx.unitsAt(off)
			if ok != starts[off] || (ok && got != want[off]) {
				t.Fatalf("round %d, offset %d of %d: index says (%d, %v), want (%d, %v)",
					round, off, len(line), got, ok, want[off], starts[off])
			}
		}
	}
}

// TestALongLineIsIndexedOnce is the linearity guard, asserted structurally rather than by time: N
// findings on one long line build one index, so the line is walked once, not N times. Short lines
// build none.
func TestALongLineIsIndexedOnce(t *testing.T) {
	var b strings.Builder
	for b.Len() < 20*columnDirectWalkMax {
		b.WriteString("Grüße \U0001F600 ")
		b.WriteString(addr1230)
		b.WriteString(" – ")
	}
	line := b.String()
	units := utf16.Encode([]rune(line)) // once: re-encoding the line per finding is what costs here
	m := NewVulnerabilityMapper(NewRuleManager())
	occurrences := 0
	for off := strings.Index(line, addr1230); off >= 0; {
		match := detector.Match{
			Text: addr1230, Type: "EMAIL", Confidence: 90, LineNumber: 3, Filename: "notes.txt",
			StartColumn: off + 1, EndColumn: off + len(addr1230) + 1,
			Context: detector.ContextInfo{FullLine: line},
		}
		result, err := m.MapToSARIFResult(match, formatters.FormatterOptions{})
		if err != nil {
			t.Fatal(err)
		}
		reg := result.Locations[0].PhysicalLocation.Region
		if reg.StartColumn < 1 || reg.EndColumn-1 > len(units) || reg.EndColumn < reg.StartColumn ||
			string(utf16.Decode(units[reg.StartColumn-1:reg.EndColumn-1])) != addr1230 {
			t.Fatalf("occurrence %d: region %d-%d does not name the address", occurrences, reg.StartColumn, reg.EndColumn)
		}
		occurrences++
		next := strings.Index(line[off+len(addr1230):], addr1230)
		if next < 0 {
			break
		}
		off += len(addr1230) + next
	}
	if occurrences < 100 {
		t.Fatalf("fixture has %d findings; it needs many on the line to mean anything", occurrences)
	}
	indexes := 0
	for _, list := range m.columns.long {
		indexes += len(list)
	}
	if indexes != 1 {
		t.Errorf("%d findings on one line built %d indexes, want 1", occurrences, indexes)
	}

	short := NewVulnerabilityMapper(NewRuleManager())
	if _, err := short.MapToSARIFResult(at1230("Grüße: "+addr1230, addr1230, 0), formatters.FormatterOptions{}); err != nil {
		t.Fatal(err)
	}
	if len(short.columns.long) != 0 {
		t.Error("a short line built an index; it is walked directly")
	}
}

// TestLinesThatShareAnIndexKeyAreToldApart: an Office package numbers lines per part, so two different
// lines of one file can share a line number, and they can share a length too.
func TestLinesThatShareAnIndexKeyAreToldApart(t *testing.T) {
	pad := strings.Repeat("x", columnDirectWalkMax)
	accented := "ü\U0001F600 " + pad + addr1230 // 7 bytes, 4 UTF-16 code units before the padding
	plain := "abcdefg" + pad + addr1230         // the same length, all ASCII
	if len(accented) != len(plain) {
		t.Fatal("the two lines must have one length")
	}
	m := NewVulnerabilityMapper(NewRuleManager())
	for _, line := range []string{accented, plain, accented} {
		result, err := m.MapToSARIFResult(at1230(line, addr1230, 0), formatters.FormatterOptions{})
		if err != nil {
			t.Fatal(err)
		}
		reg := result.Locations[0].PhysicalLocation.Region
		if text := utf16Text(line, reg.StartColumn, reg.EndColumn); text != addr1230 {
			t.Errorf("region %d-%d names %q: one line's index was used for the other", reg.StartColumn, reg.EndColumn, text)
		}
	}
}
