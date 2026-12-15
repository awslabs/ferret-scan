// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package goldencorpus

import (
	"encoding/json"
	"strings"
)

// The #1230 cases (leftovers 2 and 3 of #1126), in their own file as cases_1115.go is. The addresses
// are assembled at init, so no source line holds one.
//
//   - sarif_columns_non_ascii_1230: SARIF counts columns in UTF-16 code units (run.columnKind), so a
//     line with a two-, three- or four-byte UTF-8 character before an address has a SARIF column that
//     differs from the byte column every other format prints. The four-byte character is outside the
//     Basic Multilingual Plane, where UTF-16 code units and code points differ. The last two lines are
//     the decoys: an ASCII line, and non-ASCII text after the address only, whose columns are bytes.
//   - long_line_repeated_value_1230: the issue's one-line JSON with one address at bytes 107 and
//     2,302. Each sarif and gitlab-sast snippet of a line over shared.ContextSnippetCap is centred on
//     its own finding's column, so the second one shows the second occurrence.
func init() {
	addr := func(user string) string { return user + "@" + "example" + ".com" }
	first, second := addr("user007"), addr("user008")

	columns := strings.Join([]string{
		"Grüße: " + first,
		"Kontakt – " + first,
		"Notiz \U0001F600 " + first,
		"ü – \U0001F600 \U0001D11E: " + first + " and ü \U0001F600 " + second,
		"Ansprechpartnerin für Rückfragen – Büro München: " + first,
		"Contact: " + first + " today",
		"Contact " + first + " – Grüße \U0001F600",
	}, "\n") + "\n"

	// The issue's fixture, built the way its reproduction builds it.
	type event struct {
		ID     int               `json:"id"`
		Note   string            `json:"note"`
		Actor  map[string]string `json:"actor,omitempty"`
		Target map[string]string `json:"target,omitempty"`
	}
	events := make([]event, 60)
	for i := range events {
		events[i] = event{ID: i, Note: strings.Repeat("x", 20)}
	}
	shared := addr("shared002")
	events[1].Actor = map[string]string{"email": shared}
	events[55].Target = map[string]string{"email": shared}
	long, err := json.Marshal(map[string][]event{"events": events})
	if err != nil {
		panic(err)
	}

	Cases = append(Cases,
		Case{
			Name: "sarif_columns_non_ascii_1230",
			Description: "#1230 leftover 2: SARIF regions in UTF-16 code units, declared by run.columnKind. " +
				"A two-, three- and four-byte character before an address, all three with two addresses on " +
				"one line, and the issue's line, whose address starts at byte 56 and at character 50. " +
				"The ASCII line and the line with non-ASCII text only after the address keep their byte " +
				"columns. The other formats print byte columns and do not change.",
			Checks: []string{"EMAIL"},
			Input:  columns,
		},
		Case{
			Name: "long_line_repeated_value_1230",
			Description: "#1230 leftover 3: one 2,487-byte line holding one address at bytes 107 and 2,302. " +
				"The sarif region snippet and contextRegion, and the gitlab-sast context window, of each " +
				"finding hold its own occurrence: bytes 1 to 1,024 for the first and the last 1,024 bytes " +
				"for the second, which main showed as bytes 1 to 1,024 too.",
			Checks: []string{"EMAIL"},
			Input:  string(long) + "\n",
		},
	)
}
