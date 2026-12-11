// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package goldencorpus

import (
	"math/rand"

	"github.com/awslabs/ferret-scan/v2/internal/validators/nationalid"
)

// The #1219 cases: Chile's RUN beside the value, where "run" is an everyday word. They live in their
// own file and append to Cases from an init, as cases_1115.go does. Every value passes the RUT check
// digit and is drawn at init from a fixed seed (europeValue), so no source line holds a label beside
// a value the validator would report (the self-scan reads this file).
func init() {
	rng := rand.New(rand.NewSource(1219))
	v := func() string { return europeValue(europeRow{typ: nationalid.TypeCLRUT, tmpl: "1########"}, rng) }
	r1, r2, r3, r4, r5, r6 := v(), v(), v(), v(), v(), v()
	dotted := func(s string) string { return s[:2] + "." + s[2:5] + "." + s[5:8] + "-" + s[8:] }
	dashed := func(s string) string { return s[:8] + "-" + s[8:] }
	Cases = append(Cases,
		Case{
			Name: "nationalid_run_key_decoys",
			Description: "#1219 decoys that must stay EMPTY: a nine-digit number that passes the RUT check " +
				"digit after a key that ends in run (last_run:, dry_run=, test_run:, a JSON last_run, the " +
				"environment variable LAST_RUN=), after run: in lower case, and a RUT printed with only its " +
				"dash after run: (a date-stamped run id has that shape). Before #1219 every line was CL_RUT " +
				"HIGH. A snake_case name ending in run names nothing even before a RUT with its dots.",
			Checks: []string{"NATIONAL_ID"},
			Input: "last_run: " + r1 + "\n" +
				"dry_run=" + r2 + "\n" +
				"test_run: " + r3 + "\n" +
				"run: " + r4 + "\n" +
				`{"job": "nightly", "last_run": ` + r5 + `}` + "\n" +
				"LAST_RUN=" + r6 + "\n" +
				"run: " + dashed(r1) + "\n" +
				"last_run: " + dotted(r2) + "\n",
		},
		Case{
			Name: "nationalid_run_label",
			Description: "#1219 positives: the label RUN in capitals before a RUT with its dots, a bare RUT " +
				"(90 with no separator) and after '='; RUT; and run in lower or mixed case before a colon " +
				"and a RUT printed with its dots. Each line is CL_RUT HIGH, as before #1219.",
			Checks: []string{"NATIONAL_ID"},
			Input: "RUN: " + dotted(r1) + "\n" +
				"RUT: " + dotted(r2) + "\n" +
				"RUN " + r3 + "\n" +
				"RUN=" + r4 + "\n" +
				"run: " + dotted(r5) + "\n" +
				"Run: " + dotted(r6) + "\n",
		},
	)
}
