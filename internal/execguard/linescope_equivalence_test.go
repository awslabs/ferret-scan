// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package execguard_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/core"
	"github.com/awslabs/ferret-scan/v2/internal/detector"
	"github.com/awslabs/ferret-scan/v2/internal/execguard"
	"github.com/awslabs/ferret-scan/v2/internal/goldencorpus"
	"github.com/awslabs/ferret-scan/v2/internal/validators"
)

// TestLineScopedPassEqualsWholeDocumentPass is the proof behind every entry of the line-scope table in
// internal/validators/linescope.go (#1114): for each validator given a reach, the line-scoped second
// pass must report exactly what the whole-document second pass reports, finding for finding, on every
// document of the sweep.
//
// The sweep is the golden corpus inputs plus documents crafted for the reach of each entry (a label on
// the line above its value, an address spread over three lines, a security code three lines from its
// card, a table whose header or sampled rows the normalization touches), and, for each golden input, one
// variant per line in which that line alone is rewritten with the characters ordinary software
// substitutes, so that every line of the corpus is the changed line once. A trigger line is appended so
// the pass runs whatever the rewritten line holds.
//
// Equal means the same multiset of (Type, LineNumber, Text, Confidence, FullLine, BeforeText, AfterText):
// everything a suppression hash of any version reads, and the confidence a report prints.
//
// FERRET_LINESCOPE_SWEEP=all rewrites every line of every golden input; the default rewrites up to
// sweepLinesPerInput lines of each, spread over the input, so the test stays a few seconds under -race.
func TestLineScopedPassEqualsWholeDocumentPass(t *testing.T) {
	isolateConfigDirs(t)
	scoped := lineScopedValidators(t)

	perInput := sweepLinesPerInput
	if os.Getenv("FERRET_LINESCOPE_SWEEP") == "all" {
		perInput = -1
	}
	inputs := append(craftedSweepInputs(), goldenSweepInputs(perInput)...)

	ctx := context.Background()
	compared, added := 0, map[string]int{}
	for _, in := range inputs {
		for _, s := range scoped {
			whole, werr := execguard.ValidateDocument(ctx, s.name, s.v, execguard.NewDocument(in.text), in.path, nil)
			got, gerr := execguard.ValidateDocument(ctx, s.name, s.v, execguard.NewDocument(in.text), in.path, s.reach)
			if (werr == nil) != (gerr == nil) {
				t.Fatalf("%s on %s: whole-document error %v, line-scoped error %v", s.name, in.name, werr, gerr)
			}
			if diff := diffFindings(whole, got); diff != "" {
				t.Errorf("%s (reach %+v) on %s: the line-scoped pass differs from the whole-document pass:\n%s",
					s.name, *s.reach, in.name, diff)
			}
			compared++
			// What the second pass added: the whole-document result minus the first pass alone.
			first, _ := s.v.ValidateContent(in.text, in.path)
			added[s.name] += len(whole) - len(first)
			if n := len(whole) - len(first); n > 0 && os.Getenv("FERRET_LINESCOPE_SWEEP_LOG") != "" {
				t.Logf("%s: %s added %d", in.name, s.name, n)
			}
		}
	}

	// Non-vacuity: the second pass must actually have added findings for every entry, or that entry's
	// comparisons are its first pass compared with itself.
	total := 0
	for _, s := range scoped {
		total += added[s.name]
		if added[s.name] == 0 {
			t.Errorf("%s: the whole-document second pass added nothing on the whole sweep, so its line reach "+
				"is untested; add a crafted document it reports only through the normalized copy", s.name)
		}
	}
	t.Logf("%d documents x %d validators = %d comparisons; the whole-document second pass added %d findings: %v",
		len(inputs), len(scoped), compared, total, added)
}

// The dual-path bridge hands each built-in validator its reach. With one en dash between digits in a
// 5,000-line document, the second pass of line-scoped validators re-runs three lines, so the scan
// allocates about what the document without the en dash allocates; before #1114 it re-ran the whole
// document and allocated about twice as much. Counted in allocations, not time, so the guard does not
// depend on the machine.
func TestBridgeScopesTheSecondPassOfLineScopedValidators(t *testing.T) {
	isolateConfigDirs(t)
	d := validators.NewDetector(nil)
	if err := d.SetupValidators(core.BuildValidatorSet(core.ParseChecksToRun([]string{"EMAIL", "PHONE", "SSN"}), nil, nil)); err != nil {
		t.Fatalf("SetupValidators: %v", err)
	}
	lines := make([]string, 5000)
	for i := range lines {
		lines[i] = fmt.Sprintf("Contact user%d@corp.example or 206-555-01%02d about item %d.", i, i%100, i)
	}
	plain := strings.Join(lines, "\n") + "\n"
	lines[2500] = triggerLine
	dashed := strings.Join(lines, "\n") + "\n"

	allocs := func(content string) float64 {
		return testing.AllocsPerRun(2, func() {
			if _, err := d.ValidateContent(content, "doc.txt"); err != nil {
				t.Fatalf("ValidateContent: %v", err)
			}
		})
	}
	a, b := allocs(plain), allocs(dashed)
	t.Logf("allocations per scan: %.0f without the en dash, %.0f with it (%.2fx)", a, b, b/a)
	if b > 1.25*a {
		t.Errorf("one en dash raised a scan's allocations from %.0f to %.0f (%.2fx): the second pass is "+
			"re-running the whole document, not the changed lines", a, b, b/a)
	}
}

// sweepLinesPerInput bounds how many lines of each golden input the default sweep rewrites. Two keeps the
// test near 40 s under -race; FERRET_LINESCOPE_SWEEP=all is the exhaustive run.
const sweepLinesPerInput = 2

// sweepMaxInput skips the golden inputs built to be large (the adversarial ones): rewriting each of their
// lines would be quadratic in their size and adds no shape the smaller inputs lack.
const sweepMaxInput = 16 << 10

// triggerLine opens the second pass on a document whatever its rewritten line holds: an en dash between
// two digits.
const triggerLine = "See pages 10\u201312 of the appendix."

type scopedValidator struct {
	name  string
	v     detector.Validator
	reach *execguard.LineReach
}

// lineScopedValidators builds every built-in validator with no configuration and keeps those the table
// gives a reach, in check-name order.
func lineScopedValidators(t *testing.T) []scopedValidator {
	t.Helper()
	var out []scopedValidator
	for name, v := range core.BuildValidatorSet(core.ParseChecksToRun([]string{"all"}), nil, nil) {
		if r := validators.NormalizedPassReach(v); r != nil {
			out = append(out, scopedValidator{name: name, v: v, reach: r})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	if len(out) != 16 {
		names := make([]string, 0, len(out))
		for _, s := range out {
			names = append(names, s.name)
		}
		t.Fatalf("%d validators have a line reach (%v); the table in internal/validators/linescope.go lists 16", len(out), names)
	}
	return out
}

type sweepInput struct{ name, path, text string }

// craftedSweepInputs are documents built for the reach of the table's entries. Each holds a finding the
// second pass adds only through a line other than the value's own, or a table the normalization touches.
func craftedSweepInputs() []sweepInput {
	nb := "\u00a0"
	en := "\u2013"
	var csvRows strings.Builder
	csvRows.WriteString("Full Name,Email,Passport Number,Phone,Country\n")
	for i := 0; i < 40; i++ {
		fmt.Fprintf(&csvRows, "Jane Roe %d,jane%d@corp.example,98765%04d,206-555-01%02d,US\n", i, i, i, i%100)
	}
	csv := csvRows.String()
	csvLines := strings.Split(csv, "\n")
	rowChanged := func(idx int, sub func(string) string) string {
		ls := append([]string(nil), csvLines...)
		ls[idx] = sub(ls[idx])
		return strings.Join(ls, "\n")
	}
	dashes := func(s string) string { return strings.ReplaceAll(s, "-", en) }
	spaces := func(s string) string { return strings.ReplaceAll(s, " ", nb) }

	return []sweepInput{
		// The NBSP demo of #1114: the trigger is on another line than the values it lets the pass see.
		{"nbsp-demo", "nbsp.txt", "The quarterly review covered the usual topics in some detail.\nMember" + nb + "ID: W123456780\n" +
			"Account" + nb + "Number: 123456789012\n" + triggerLine + "\n"},
		// A label on the line above a value (Before: 1): the label line changed, or the value line.
		{"label-above-member", "label.txt", "Notes for the file.\nMember" + nb + "ID:\nW123456780\n" + triggerLine + "\n"},
		{"label-above-member-value", "label.txt", "Member ID:\nW" + fullwidthDigits("123") + "456780\n"},
		{"label-above-passport", "label.txt", "Traveller record\nPassport Number:\n" + fullwidthDigits("987654321") + "\nIssued in 2019\n"},
		{"label-above-dl", "label.txt", "Driver License Number:\nD" + fullwidthDigits("1234567") + "\n"},
		{"label-above-ssn", "label.txt", "Employee record\nSSN:\n449" + en + "87" + en + "4100\nend\n"},
		{"label-above-vin", "label.txt", "VIN:\n1HGCM8" + fullwidthDigits("2") + "633A004352\n"},
		// An address whose confidence reads the city, state and ZIP two lines below (Before/After: 2).
		{"address-street-changed", "addr.txt", "123" + nb + "Main" + nb + "St\nApt 4\nSpringfield, IL 62701\n"},
		{"address-city-changed", "addr.txt", "Ship to:\n123 Main Street\nApt 4\nSpringfield," + nb + "IL" + nb + "62701\n" + triggerLine + "\n"},
		{"address-po-box", "addr.txt", "PO" + nb + "Box 1234\nnotes\nSeattle, WA 98101\n" + triggerLine + "\n"},
		// Line-local validators the golden variants do not reach: recovery codes and a patent number.
		{"otp-recovery-codes", "codes.txt", "Recovery codes: 4F7K" + en + "9Q2M 8X3P" + en + "6R1T\n"},
		{"otp-csv-row-beyond-sample", "codes.csv", otpCSV(25)},
		{"ip-patent", "ip.txt", "Patent No. US" + nb + "10,123,456 B2\n" + triggerLine + "\n"},
		{"ip-address", "hosts.txt", "Server address: 52.94." + fullwidthDigits("236") + ".248\n"},
		{"ip-address-column", "trail.csv", ipCSV(30)},
		// A security code paired with a card three lines away (Before/After: 3).
		{"card-code-three-lines", "card.txt", "Card number: 4111" + nb + "1111" + nb + "1111" + nb + "1111\nExpiry 12/29\nName Jane Roe\ncvv: 123\n"},
		{"card-code-label-changed", "card.txt", "Card number: 4111 1111 1111 1111\nline two\nline three\nsecurity" + nb + "code: 123\n" + triggerLine + "\n"},
		// Tables: a data row beyond the rows tabular samples, a sampled row, the header itself (whole
		// document), a first row, and a header that only the normalization makes the first line.
		{"csv-row-beyond-sample", "data.csv", rowChanged(30, dashes) + triggerLine + "\n"},
		{"csv-sample-row", "data.csv", rowChanged(3, dashes) + triggerLine + "\n"},
		{"csv-header-spaces", "data.csv", rowChanged(0, spaces) + triggerLine + "\n"},
		{"csv-header-zero-width", "data.csv", rowChanged(0, func(s string) string {
			return strings.Replace(s, "Passport", "Pass\u200bport", 1)
		}) + triggerLine + "\n"},
		{"csv-first-row-fullwidth", "data.csv", rowChanged(1, fullwidthDigits)},
		{"zero-width-only-line-before-header", "data.csv", "\u200b\n" + csv + triggerLine + "\n"},
	}
}

// otpCSV is a table of recovery codes whose column header is the codes' only label, with the dashes of
// data row changed (1-based) rewritten as en dashes.
func otpCSV(changed int) string {
	var b strings.Builder
	b.WriteString("user,backup codes,notes\n")
	for i := 1; i <= 30; i++ {
		row := fmt.Sprintf("jane%d,4F7K-9Q%02d,ok\n", i, i)
		if i == changed {
			row = strings.ReplaceAll(row, "-", "\u2013")
		}
		b.WriteString(row)
	}
	return b.String()
}

// ipCSV is a CloudTrail-style export whose "Source IP address" column header is the addresses' only
// label, with data row changed (1-based) written in fullwidth digits.
func ipCSV(changed int) string {
	var b strings.Builder
	b.WriteString("eventTime,eventName,Source IP address,userAgent\n")
	for i := 1; i <= 40; i++ {
		row := fmt.Sprintf("2026-01-%02dT10:00:00Z,GetObject,52.94.%d.%d,aws-cli\n", i%28+1, i, 200+i)
		if i == changed {
			row = fullwidthDigits(row)
		}
		b.WriteString(row)
	}
	return b.String()
}

// goldenSweepInputs rewrites lines of every golden input: up to perInput lines of each, spread over it, or
// every line when perInput is negative.
func goldenSweepInputs(perInput int) []sweepInput {
	var out []sweepInput
	for _, c := range goldencorpus.Cases {
		if len(c.Input) > sweepMaxInput {
			continue
		}
		lines := strings.Split(c.Input, "\n")
		var candidates []int
		for i, l := range lines {
			if substitute(i, l) != l {
				candidates = append(candidates, i)
			}
		}
		if perInput >= 0 && len(candidates) > perInput {
			picked := make([]int, 0, perInput)
			for k := 0; k < perInput; k++ {
				picked = append(picked, candidates[k*len(candidates)/perInput])
			}
			candidates = picked
		}
		for _, i := range candidates {
			ls := append([]string(nil), lines...)
			ls[i] = substitute(i, ls[i])
			text := strings.Join(ls, "\n")
			if !strings.HasSuffix(text, "\n") {
				text += "\n"
			}
			out = append(out, sweepInput{
				name: fmt.Sprintf("golden %s line %d", c.Name, i+1),
				path: "<golden:" + c.Name + ">",
				text: text + triggerLine + "\n",
			})
		}
	}
	return out
}

// substitute rewrites a line with the characters ordinary software substitutes, a different family by
// line so the sweep covers each: dashes and spaces together, non-breaking spaces alone, fullwidth digits.
func substitute(i int, line string) string {
	switch i % 3 {
	case 0:
		return strings.ReplaceAll(strings.ReplaceAll(line, "-", "\u2013"), " ", "\u00a0")
	case 1:
		return strings.ReplaceAll(line, " ", "\u00a0")
	default:
		return fullwidthDigits(line)
	}
}

func fullwidthDigits(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= '0' && r <= '9' {
			b.WriteRune('\uff10' + (r - '0'))
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// findingKey is everything about a finding the comparison holds equal.
func findingKey(m detector.Match) string {
	return fmt.Sprintf("%s|%d|%q|%.4f|%q|%q|%q", m.Type, m.LineNumber, m.Text, m.Confidence,
		m.Context.FullLine, m.Context.BeforeText, m.Context.AfterText)
}

// diffFindings returns the findings one side has and the other lacks, or "" when the multisets agree.
func diffFindings(whole, scoped []detector.Match) string {
	count := map[string]int{}
	for _, m := range whole {
		count[findingKey(m)]++
	}
	for _, m := range scoped {
		count[findingKey(m)]--
	}
	var lines []string
	for k, n := range count {
		switch {
		case n > 0:
			lines = append(lines, fmt.Sprintf("  only whole-document (x%d): %s", n, k))
		case n < 0:
			lines = append(lines, fmt.Sprintf("  only line-scoped (x%d):    %s", -n, k))
		}
	}
	sort.Strings(lines)
	return strings.Join(lines, "\n")
}

// isolateConfigDirs points every directory a configuration lookup could read at empty directories under
// the test's own temporary directory, so building the validators cannot reach the developer's files.
func isolateConfigDirs(t *testing.T) {
	t.Helper()
	base := t.TempDir()
	for _, name := range []string{"HOME", "USERPROFILE", "XDG_CONFIG_HOME", "APPDATA", "FERRET_CONFIG_DIR"} {
		dir := filepath.Join(base, strings.ToLower(name))
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
		t.Setenv(name, dir)
	}
}
