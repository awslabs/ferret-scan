// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package preprocessors

import (
	"strings"
	"testing"

	meta_extract_officelib "github.com/awslabs/ferret-scan/v2/internal/preprocessors/meta-extractors/meta-extract-officelib"
)

// The lines the METADATA check reads for a custom property keep its name and its value apart (#1262).
//
// The check splits a line at its first colon. A property named "Records:Owner" was written as
// "Custom_Records:Owner: Tobias Achterberg" and read as the field Custom_Records holding
// "Owner: Tobias Achterberg", a text in no part of the file, which the redactor could not replace.
// splitAtFirstColon is that split; the end-to-end test beside this one runs the check itself.
func splitAtFirstColon(line string) (name, value string) {
	name, value, _ = strings.Cut(line, ":")
	return strings.TrimSpace(name), strings.TrimSpace(value)
}

func customPropertyLines(t *testing.T, props map[string]string) []string {
	t.Helper()
	omp := NewOfficeMetadataPreprocessor()
	text := omp.formatOfficeMetadata(&meta_extract_officelib.Metadata{CustomProps: props, Properties: map[string]string{}})
	var out []string
	in := false
	for _, line := range strings.Split(text, "\n") {
		if line == "--- Custom Properties ---" {
			in = true
			continue
		}
		if in {
			out = append(out, line)
		}
	}
	return out
}

// A colon in the name is written as U+A789, so the first colon of the line is the separator, the
// value is the value and nothing else, and the name reads as written. One colon, three, and one with
// a space after it; a colon in the VALUE stays, because it comes after the separator.
func TestCustomPropertyNameColonDoesNotMoveIntoTheValue(t *testing.T) {
	for _, tc := range []struct{ name, value, wantName string }{
		{"Records:Owner", "Tobias Achterberg", "Custom_Records\uA789Owner"},
		{"urn:example:records:owner", "Delphine Aubrecht", "Custom_urn\uA789example\uA789records\uA789owner"},
		{"Records: Owner", "Delphine Aubrecht", "Custom_Records\uA789 Owner"},
		{"Notice", "Nasdaq - Internal Use: quarterly", "Custom_Notice"},
		{"RecordsOwner", "Delphine Aubrecht", "Custom_RecordsOwner"},
	} {
		lines := customPropertyLines(t, map[string]string{tc.name: tc.value})
		if len(lines) != 2 || lines[1] != "" {
			t.Fatalf("%q: lines %q, want one line", tc.name, lines)
		}
		name, value := splitAtFirstColon(lines[0])
		if name != tc.wantName || value != tc.value {
			t.Errorf("%q: the check reads name %q and value %q, want %q and %q",
				tc.name, name, value, tc.wantName, tc.value)
		}
	}
}

// A line break in a name would put the rest of the name and the value on a line of their own, read
// without the label; it is written as a space.
func TestCustomPropertyNameLineBreakStaysOnOneLine(t *testing.T) {
	lines := customPropertyLines(t, map[string]string{"Records\nOwner\r\nName\rX": "Tobias Achterberg"})
	if len(lines) != 2 || lines[0] != "Custom_Records Owner Name X: Tobias Achterberg" {
		t.Errorf("lines %q, want one labelled line", lines)
	}
}

// Every line of a value carries the label, so each is read as the custom property it is, and a blank
// line of the value stays blank, so the lines below the block keep their numbers: the count of lines
// is the one the old rendering gave ("Custom_X: " + the value, line breaks and all).
func TestCustomPropertyValueLinesAreEachLabelled(t *testing.T) {
	value := "Delphine Aubrecht\nManager: Siobhan Rourke-Vance\n\n  SSN on file  \r\nend"
	lines := customPropertyLines(t, map[string]string{"Contacts": value})
	want := []string{
		"Custom_Contacts: Delphine Aubrecht",
		"Custom_Contacts: Manager: Siobhan Rourke-Vance",
		"",
		"Custom_Contacts: SSN on file",
		"Custom_Contacts: end",
		"",
	}
	if strings.Join(lines, "|") != strings.Join(want, "|") {
		t.Errorf("lines\n  %q\nwant\n  %q", lines, want)
	}
	if old := strings.Count("Custom_Contacts: "+value+"\n", "\n"); strings.Count(strings.Join(lines, "\n"), "\n") != old {
		t.Errorf("%d lines, the old rendering gave %d: every line below the block would move", len(lines)-1, old)
	}
	for _, line := range lines {
		if line == "" {
			continue
		}
		if name, _ := splitAtFirstColon(line); name != "Custom_Contacts" {
			t.Errorf("line %q is read as field %q, want Custom_Contacts", line, name)
		}
	}
}

// Decoys: a one-line value, the property block's sorted order and its header are what they were.
func TestCustomPropertyBlockIsUnchangedForOrdinaryProperties(t *testing.T) {
	lines := customPropertyLines(t, map[string]string{"zeta": "1", "Client": "Okonkwo Brandt Holdings", "alpha": "two"})
	want := []string{"Custom_Client: Okonkwo Brandt Holdings", "Custom_alpha: two", "Custom_zeta: 1", ""}
	if strings.Join(lines, "|") != strings.Join(want, "|") {
		t.Errorf("lines %q, want %q", lines, want)
	}
}
