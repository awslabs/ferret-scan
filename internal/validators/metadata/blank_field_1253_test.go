// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package metadata

import (
	"fmt"
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/detector"
	"github.com/awslabs/ferret-scan/v2/internal/router"
)

// #1253: a metadata field with no value was reported with its label as the value. A Word file whose
// Manager property held one space gave MANAGER_INFO 100 HIGH with the text "Manager:", while the
// same property holding a name gave 65. The tests below pin the rule (isBlankValue), the one place
// that applies it to a line (fieldHasValue), and every path of the check that reports a field.

// blankForms are the values isBlankValue must call blank, each with what it stands for.
var blankForms = []struct{ value, what string }{
	{"", "empty"},
	{" ", "one space, as the OOXML, MP3, WAV and PNG readers hand it over"},
	{"\t", "a tab"},
	{"\t \t", "tabs and a space"},
	{"\u00a0", "a no-break space"},
	{"\u3000", "an ideographic space"},
	{`""`, "a pair of double quotes"},
	{`''`, "a pair of single quotes"},
	{`" "`, "the Exif reader's quoted space"},
	{`"'`, "mixed quote marks"},
	{` " " `, "quotes inside white space"},
}

// valueForms are values that are NOT blank, each with the reason it stays a value.
var valueForms = []struct{ value, why string }{
	{"Tobias Achterberg", "an ordinary value"},
	{" a ", "one letter inside white space"},
	{`"x"`, "a quoted letter"},
	{"-", "a placeholder: whether it discloses anything is a separate question"},
	{"N/A", "a placeholder"},
	{"none", "a placeholder"},
	{"unknown", "a placeholder"},
	{":", "only the separator again (Author: :)"},
	{"=", "only the other separator again"},
	{"\u200b", "a zero-width space is not white space; a run of them can encode text"},
	{"\ufeff", "a byte order mark"},
	{"\u2060", "a word joiner"},
	{"\u00ad", "a soft hyphen"},
	{`"` + "\u200b" + `"`, "a quoted zero-width space"},
	{"\u201c\u201d", "curly quotes are not the ASCII quote marks the check trims"},
}

func TestIsBlankValueEdges(t *testing.T) {
	for _, c := range blankForms {
		if !isBlankValue(c.value) {
			t.Errorf("isBlankValue(%q) = false, want true: %s holds nothing to disclose", c.value, c.what)
		}
	}
	for _, c := range valueForms {
		if isBlankValue(c.value) {
			t.Errorf("isBlankValue(%q) = true, want false: %s", c.value, c.why)
		}
	}
}

func TestFieldHasValue(t *testing.T) {
	cases := []struct {
		line string
		want bool
		why  string
	}{
		{"Manager:", false, "a label and nothing else"},
		{"Manager:  ", false, "what the OOXML reader writes for a property holding one space"},
		{`Manager: ""`, false, "a pair of quotes"},
		{`UserComment: "   "`, false, "the Exif reader's quoted white space"},
		{"Author = ", false, "the = separator with nothing after it"},
		{"Reviewer's Comments:", false, "a form line of a legacy file"},
		{"Manager: Tobias Achterberg", true, "a value"},
		{"Author: :", true, "a value made of the separator stays a value"},
		{"Comments: N/A", true, "a placeholder stays a value"},
		{"The author of these notes is the facilities manager", true,
			"a line with no separator is all value (a second line of a Description, a legacy file's text)"},
		// The split is on the FIRST separator, so a name that holds one is split inside the name.
		// That is how the check has always read such a line, and it is kept: these read as having a
		// value although nothing follows the name.
		{"Custom_Owner:Name: ", true, "custom property named Owner:Name, split inside the name"},
		{"PNG_XML:com.adobe.xmp: ", true, "PNG iTXt keyword XML:com.adobe.xmp, split inside the name"},
	}
	for _, c := range cases {
		if got := fieldHasValue(c.line); got != c.want {
			t.Errorf("fieldHasValue(%q) = %v, want %v: %s", c.line, got, c.want, c.why)
		}
	}
}

// TestExtractSensitiveValueNeverReturnsTheLabel pins the removal of the fallback that turned a blank
// value into the whole line. Every caller now skips such a field first (fieldHasValue), so this
// result is never reported; it must still never be the label, so a caller that forgets the test
// reports an empty text rather than a field name at the field's boost.
func TestExtractSensitiveValueNeverReturnsTheLabel(t *testing.T) {
	v := NewValidator()
	for _, line := range []string{"Manager:", "Manager:  ", `Manager: ""`, "Author = ", `Comments: ''`} {
		got := v.extractSensitiveValue(line, "MANAGER_INFO")
		if strings.TrimSpace(got) != "" {
			t.Errorf("extractSensitiveValue(%q) = %q, want a blank result: the line's text is the field's label", line, got)
		}
	}
	// A line with no separator is all value and is still returned whole, as before.
	const prose = "The author of these notes is the facilities manager"
	if got := v.extractSensitiveValue("  "+prose+" ", "AUTHOR_INFO"); got != prose {
		t.Errorf("extractSensitiveValue(no separator) = %q, want the whole line %q", got, prose)
	}
	// A value keeps the text it had: quotes around it are dropped, nothing else changes.
	if got := v.extractSensitiveValue(`Manager: "Tobias Achterberg"`, "MANAGER_INFO"); got != "Tobias Achterberg" {
		t.Errorf("extractSensitiveValue(quoted value) = %q, want %q", got, "Tobias Achterberg")
	}
}

// metadataFindings runs the preprocessor-rule path, the one every registered reader's output takes.
func metadataFindings(t *testing.T, preprocessorType, content string) []detector.Match {
	t.Helper()
	ms, err := NewValidator().ValidateMetadataContent(router.MetadataContent{
		Content:          content,
		SourceFile:       "probe.bin",
		PreprocessorType: preprocessorType,
		PreprocessorName: "probe",
	})
	if err != nil {
		t.Fatalf("ValidateMetadataContent(%s, %q): %v", preprocessorType, content, err)
	}
	return ms
}

// fieldsByReader holds, per registered preprocessor type, field names its rule set reports. The
// names are the ones that reader writes.
var fieldsByReader = map[string][]string{
	PreprocessorTypeOfficeMetadata:   {"Author", "Manager", "Company", "Description", "Keywords", "Subject", "Comments", "LastModifiedBy", "Template", "Application", "Custom_Classification"},
	PreprocessorTypeDocumentMetadata: {"Author", "Creator", "Subject", "Keywords"},
	PreprocessorTypeImageMetadata:    {"Artist", "Copyright", "Software", "UserComment", "PNG_Copyright", "Camera_Make"},
	PreprocessorTypeAudioMetadata:    {"Artist", "Composer", "Conductor", "Publisher"},
	PreprocessorTypeVideoMetadata:    {"Director", "Producer", "Recorded_By", "Studio"},
}

func TestBlankFieldIsNotReportedOnThePreprocessorPath(t *testing.T) {
	for pt, fields := range fieldsByReader {
		for _, field := range fields {
			for _, b := range blankForms {
				line := field + ": " + b.value
				if ms := metadataFindings(t, pt, line); len(ms) != 0 {
					t.Errorf("%s %q (%s): reported %d finding(s), first %s %.0f %q; a field with no value discloses nothing",
						pt, line, b.what, len(ms), ms[0].Type, ms[0].Confidence, ms[0].Text)
				}
			}
			// Decoy: the same field with a value is reported, with the value as its text.
			line := field + ": Ingrid Vasquez-Holm"
			ms := metadataFindings(t, pt, line)
			if len(ms) != 1 || ms[0].Text != "Ingrid Vasquez-Holm" {
				t.Errorf("%s %q: got %d finding(s) %v, want one finding whose text is the value", pt, line, len(ms), texts(ms))
			}
		}
	}
}

// TestBlankNeighboursDoNotMoveAFindingWithAValue: a field with a value reports the same type, text
// and confidence whether or not blank fields surround it.
func TestBlankNeighboursDoNotMoveAFindingWithAValue(t *testing.T) {
	const real = "Manager: Tobias Achterberg"
	alone := metadataFindings(t, PreprocessorTypeOfficeMetadata, real)
	mixed := metadataFindings(t, PreprocessorTypeOfficeMetadata, "Author:  \nCompany: \"\"\n"+real+"\nDescription:\t\nKeywords: \u00a0")
	if len(alone) != 1 || len(mixed) != 1 {
		t.Fatalf("got %d finding(s) alone %v and %d with blank neighbours %v, want one each", len(alone), texts(alone), len(mixed), texts(mixed))
	}
	a, m := alone[0], mixed[0]
	if a.Type != m.Type || a.Text != m.Text || a.Confidence != m.Confidence {
		t.Errorf("blank neighbours changed the finding: alone %s %.2f %q, with them %s %.2f %q", a.Type, a.Confidence, a.Text, m.Type, m.Confidence, m.Text)
	}
	if m.LineNumber != 3 {
		t.Errorf("line number %d, want 3: the blank lines still count as lines", m.LineNumber)
	}
}

// TestBlankManagerDoesNotOutrankARealOne is the inversion the issue reported: the empty field scored
// 100 because its label collected the manager boost, and the full one 65.
func TestBlankManagerDoesNotOutrankARealOne(t *testing.T) {
	if ms := metadataFindings(t, PreprocessorTypeOfficeMetadata, "Manager:  "); len(ms) != 0 {
		t.Fatalf("a blank Manager property is reported: %s %.0f %q", ms[0].Type, ms[0].Confidence, ms[0].Text)
	}
	ms := metadataFindings(t, PreprocessorTypeOfficeMetadata, "Manager: Tobias Achterberg")
	if len(ms) != 1 || ms[0].Type != "MANAGER_INFO" || ms[0].Confidence != 65 {
		t.Errorf("Manager with a name: got %v, want MANAGER_INFO 65 as before", describe(ms))
	}
}

// TestValuesThatAreNotBlankKeepTheirFinding: placeholders and invisible characters are values and are
// reported as before, with the value as the text.
func TestValuesThatAreNotBlankKeepTheirFinding(t *testing.T) {
	for _, c := range valueForms {
		line := "Manager: " + c.value
		ms := metadataFindings(t, PreprocessorTypeOfficeMetadata, line)
		want := strings.Trim(strings.TrimSpace(c.value), `"'`)
		if len(ms) != 1 || ms[0].Text != want {
			t.Errorf("%q (%s): got %v, want one finding with text %q", line, c.why, describe(ms), want)
		}
	}
}

// TestLineWithNoSeparatorKeepsTheWholeLine: the fallback that turned a blank value into the line also
// served a line with no separator. That case is kept: the line is all value (here the second line of
// a multi-line Description, as the OOXML reader hands it over).
func TestLineWithNoSeparatorKeepsTheWholeLine(t *testing.T) {
	const second = "The author of these notes is the facilities manager"
	ms := metadataFindings(t, PreprocessorTypeOfficeMetadata, "Description: Site visit notes\n"+second)
	var got *detector.Match
	for i := range ms {
		if ms[i].LineNumber == 2 {
			got = &ms[i]
		}
	}
	if got == nil || got.Text != second || got.Type != "AUTHOR_INFO" {
		t.Fatalf("line 2 with no separator: got %v, want AUTHOR_INFO with the whole line as its text", describe(ms))
	}
}

// TestBlankCustomPropertyIsNotReported: isValuelessProperty was said to refuse a blank custom
// property, but it was handed the fallback's label ("Custom_Classification: \"\"") and reported it at
// CUSTOM_PROPERTY 100 HIGH.
func TestBlankCustomPropertyIsNotReported(t *testing.T) {
	if ms := metadataFindings(t, PreprocessorTypeOfficeMetadata, `Custom_Classification: ""`); len(ms) != 0 {
		t.Errorf("a blank custom property is reported: %v", describe(ms))
	}
	ms := metadataFindings(t, PreprocessorTypeOfficeMetadata, "Custom_Classification: Internal - Project Nightjar")
	if len(ms) != 1 || ms[0].Type != "CUSTOM_PROPERTY" || ms[0].Text != "Internal - Project Nightjar" {
		t.Errorf("a custom property with a value: got %v, want CUSTOM_PROPERTY with the value", describe(ms))
	}
}

// TestValidateContentSkipsBlankFields covers the other path, ValidateContent, which the bridge takes
// when routing fails and which also serves an unregistered preprocessor type. Each line reached a
// check that reported it before; each decoy must still be reported.
func TestValidateContentSkipsBlankFields(t *testing.T) {
	v := NewValidator()
	cases := []struct{ blank, decoy, check string }{
		{"Company:  ", "Company: Northwind Facilities Ltd", "checkOfficeMetadataFields company"},
		{`Application: ""`, "Application: Northwind Writer", "checkOfficeMetadataFields application"},
		{"Template: \t", `Template: \\fs01\templates\board.dotx`, "checkOfficeMetadataFields template"},
		{"Custom_Reviewer: ''", "Custom_Reviewer: Ingrid Vasquez-Holm", "checkOfficeMetadataFields custom_"},
		{"Private serial number:  ", "Private serial number: NW-100-4471", "containsSensitiveMetadata DEVICE_INFO"},
		{"GPSAltitude: \u00a0", "GPSAltitude: 120 m", "GPS, a field that is not a coordinate"},
		{`Manager: " "`, "Manager: Tobias Achterberg", "checkHighPrioritySensitive manager (hasNonEmptyValue)"},
		{`Comments: " "`, "Comments: the roof needs work", "checkHighPrioritySensitive comments (hasNonEmptyValue)"},
		{`Author: " "`, "Author: Marisol Okonkwo-Brandt", "checkHighPrioritySensitive author (hasNonEmptyValue)"},
		{`Artist: " "`, "Artist: Marisol Okonkwo-Brandt", "checkAudioMetadata artist (hasNonEmptyValue)"},
		{`Director: " "`, "Director: Ravi Thorsen-Lund", "checkVideoMetadata director (hasNonEmptyValue)"},
		{"Author = ", "Author = Marisol Okonkwo-Brandt", "an = line: the per-field checks need a colon; nothing reports either"},
	}
	for _, c := range cases {
		ms, err := v.ValidateContent(c.blank, "probe.bin")
		if err != nil {
			t.Fatalf("ValidateContent(%q): %v", c.blank, err)
		}
		if len(ms) != 0 {
			t.Errorf("ValidateContent(%q) [%s]: reported %v; a field with no value discloses nothing", c.blank, c.check, describe(ms))
		}
		ms, err = v.ValidateContent(c.decoy, "probe.bin")
		if err != nil {
			t.Fatalf("ValidateContent(%q): %v", c.decoy, err)
		}
		if strings.Contains(c.decoy, ":") && len(ms) == 0 {
			t.Errorf("ValidateContent(%q) [%s]: reported nothing, want the value reported as before", c.decoy, c.check)
		}
	}
}

// TestValidateContentLegacyBlocksUseTheSameRule pins the six legacy inline blocks of ValidateContent
// (containsLastModifiedBy, containsManager, containsComments, containsDescription, containsKeywords,
// containsAuthorInfo) and hasNonEmptyValue to isBlankValue: a quoted space is blank for each.
func TestValidateContentLegacyBlocksUseTheSameRule(t *testing.T) {
	v := NewValidator()
	checks := map[string]func(string) bool{
		"hasNonEmptyValue":       v.hasNonEmptyValue,
		"containsLastModifiedBy": v.containsLastModifiedBy,
		"containsManager":        v.containsManager,
		"containsComments":       v.containsComments,
		"containsDescription":    v.containsDescription,
		"containsKeywords":       v.containsKeywords,
		"containsAuthorInfo":     v.containsAuthorInfo,
	}
	field := map[string]string{
		"hasNonEmptyValue": "Manager", "containsLastModifiedBy": "LastModifiedBy", "containsManager": "Manager",
		"containsComments": "Comments", "containsDescription": "Description", "containsKeywords": "Keywords",
		"containsAuthorInfo": "Author",
	}
	for name, check := range checks {
		for _, b := range blankForms {
			if check(field[name] + ": " + b.value) {
				t.Errorf("%s(%q) = true, want false (%s)", name, field[name]+": "+b.value, b.what)
			}
		}
		if !check(field[name] + ": Tobias Achterberg") {
			t.Errorf("%s(%q) = false, want true", name, field[name]+": Tobias Achterberg")
		}
	}
	// The colon-less form containsLastModifiedBy also reads.
	if v.containsLastModifiedBy(`last modified by " "`) || !v.containsLastModifiedBy("last modified by Tobias Achterberg") {
		t.Error(`containsLastModifiedBy without a colon: want false for a quoted space and true for a name`)
	}
}

func texts(ms []detector.Match) []string {
	out := make([]string, 0, len(ms))
	for _, m := range ms {
		out = append(out, m.Text)
	}
	return out
}

func describe(ms []detector.Match) []string {
	out := make([]string, 0, len(ms))
	for _, m := range ms {
		out = append(out, fmt.Sprintf("%s %.0f %q", m.Type, m.Confidence, m.Text))
	}
	return out
}
