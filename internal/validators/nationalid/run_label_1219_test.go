// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package nationalid_test

import (
	"fmt"
	"math/rand"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/validators/nationalid"
)

// Chile's RUN beside the value (#1219). "run" is an everyday word, so it labels a RUT only as a word
// of its own (not the tail of last_run or LAST_RUN), and, unless written in capitals, only before a
// colon, '=', '#' or an ordinal sign and a RUT printed with its dots. Values are drawn at test time
// until Valid accepts them, as the other tests here do, so no source line holds a label beside one.

// dottedRUT prints a RUT with its dots: 12.345.678-5.
func dottedRUT(v string) string {
	body, dv := v[:len(v)-1], v[len(v)-1:]
	return body[:len(body)-6] + "." + body[len(body)-6:len(body)-3] + "." + body[len(body)-3:] + "-" + dv
}

// dashedRUT prints a RUT with only its dash: 12345678-5.
func dashedRUT(v string) string { return v[:len(v)-1] + "-" + v[len(v)-1:] }

// TestRunKeyNamesNoRUT is the issue's table: the forms where "run" ends a key or is the word "run"
// in lower or mixed case before a bare digit run. Each line is tried with values that pass the RUT
// check digit and with values that fail it, since main reported both (HIGH and LOW 40).
func TestRunKeyNamesNoRUT(t *testing.T) {
	rng := rand.New(rand.NewSource(12190))
	forms := []string{
		"last_run: %s",
		"dry_run=%s",
		`{"job": "nightly", "last_run": %s}`,
		"run: %s",
		"test_run: %s",
		"run=%s",
		`{"run": %s}`,
		`"run": "%s",`,
		"Run: %s",
		"Build run #%s passed",
		"Test run: %s passed",
		"run nº %s",
		"last-run: %s",
		"--dry-run=%s",
		// capitals ending a snake_case name: an environment variable, not the label
		"LAST_RUN=%s",
		"BUILD_RUN=%s",
		"TEST_RUN: %s",
		"export LAST_RUN=%s",
	}
	for i := 0; i < 4; i++ {
		v := draw(t, rng, nationalid.TypeCLRUT, "1########")
		for _, value := range []string{v, failing(v)} {
			for _, f := range forms {
				line := fmt.Sprintf(f, value)
				if got := scanOne(t, line); len(got) != 0 {
					t.Errorf("%q: got %v, want nothing", line, describe(got))
				}
			}
		}
	}
}

// TestRunLabelNeedsTheDotsInLowerCase: a lower- or mixed-case run before a strong separator names a
// RUT printed with its dots, and nothing else. The dashed form is refused because a run named by its
// date and a sequence number (run: 20241211-3) has the same shape; an identifier ending in run is
// refused whatever the value looks like.
func TestRunLabelNeedsTheDotsInLowerCase(t *testing.T) {
	rng := rand.New(rand.NewSource(12191))
	v := draw(t, rng, nationalid.TypeCLRUT, "1########")
	dot := dottedRUT(v)
	found := []struct {
		line string
		conf float64
	}{
		{"run: " + dot, 95},
		{"Run: " + dot, 95},
		{`{"run": "` + dot + `"}`, 95},
		{"run nº " + dot, 95},
		{"run # " + dot, 95},
		{"run: " + dottedRUT(failing(v)), 40}, // a mistyped RUT is still someone's RUT
	}
	for _, c := range found {
		got := only(scanOne(t, c.line), nationalid.TypeCLRUT)
		if len(got) != 1 || got[0].Confidence != c.conf {
			t.Errorf("%q: got %v, want one CL_RUT at %v", c.line, describe(got), c.conf)
		}
	}
	silent := []string{
		// the dashed form: a date-stamped run id has it
		"run: " + dashedRUT(v),
		"Run: " + dashedRUT(v),
		// no strong separator: "run" is a verb here
		"run " + dot,
		"run " + dot + " times",
		// the tail of a snake_case name, in any case
		"last_run: " + dot,
		"LAST_RUN: " + dot,
		"cliente_run: " + dot,
		`{"last_run": "` + dot + `"}`,
		// the tail of a camelCase key (keylabels.go names nothing for run)
		"lastRun: " + dot,
	}
	for _, line := range silent {
		if got := scanOne(t, line); len(got) != 0 {
			t.Errorf("%q: got %v, want nothing", line, describe(got))
		}
	}
}

// TestRUNInCapitalsIsUnchanged: the capitalised acronym is the label Chilean documents print, and it
// counts as before in every printed form: 95 after a separator, 90 directly before the value, LOW 40
// when the check digit fails. rut, which is no everyday word, keeps its lower case and its snake_case
// keys.
func TestRUNInCapitalsIsUnchanged(t *testing.T) {
	rng := rand.New(rand.NewSource(12192))
	v := draw(t, rng, nationalid.TypeCLRUT, "1########")
	cases := []struct {
		line, text string
		conf       float64
	}{
		{"RUN: " + v, v, 95},
		{"RUN " + v, v, 90},
		{"RUN=" + v, v, 95},
		{"export RUN=" + v, v, 95},
		{"RUN: " + dottedRUT(v), dottedRUT(v), 95},
		{"RUN " + dottedRUT(v), dottedRUT(v), 90},
		{"RUN " + dashedRUT(v), dashedRUT(v), 90},
		{"RUN: " + failing(v), failing(v), 40},
		{"RUT: " + dottedRUT(v), dottedRUT(v), 95},
		{"rut: " + v, v, 95},
		{"cliente_rut: " + dottedRUT(v), dottedRUT(v), 95},
		{"Rol Único Nacional: " + dottedRUT(v), dottedRUT(v), 95},
	}
	for _, c := range cases {
		got := only(scanOne(t, c.line), nationalid.TypeCLRUT)
		if len(got) != 1 || got[0].Text != c.text || got[0].Confidence != c.conf {
			t.Errorf("%q: got %v, want one CL_RUT %s at %v", c.line, describe(got), c.text, c.conf)
		}
	}
}

// TestSINKeepsItsLowerCaseLabel records the decision #1219 left for sin: unchanged. A lower-case sin
// before a separator, a sin key and an employee_sin key still name a SIN, because the key path of
// #1217 reads every one of them (TestSINAndRUTStillNameKeysAndColumns) and no reference corpus has a
// sin key before a nine-digit value (see the pull request for #1219).
func TestSINKeepsItsLowerCaseLabel(t *testing.T) {
	rng := rand.New(rand.NewSource(12193))
	ca := draw(t, rng, nationalid.TypeCASIN, "1########")
	for _, line := range []string{
		"sin: " + ca,
		`{"sin": "` + ca + `"}`,
		"employee_sin: " + groupSINDisplay(ca),
		"SIN: " + ca,
	} {
		got := only(scanOne(t, line), nationalid.TypeCASIN)
		if len(got) != 1 || got[0].Confidence != 95 {
			t.Errorf("%q: got %v, want one CA_SIN at 95", line, describe(got))
		}
	}
}
