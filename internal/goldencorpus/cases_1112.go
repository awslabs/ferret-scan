// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package goldencorpus

import (
	"fmt"
	"math/rand"
	"strings"
)

// The quoted SECRETS values of #1112 (Resolution 4), in their own file as cases_1115.go is. The
// values are drawn at init from a fixed seed, so no source line holds a key beside a value.

// quotedSecretPart draws n bytes of consonants and digits that start with an upper-case letter, a
// digit and a lower-case letter. With no vowel, no word and no test or example marker is spelt.
func quotedSecretPart(rng *rand.Rand, n int) string {
	const upper, digits, alpha = "BCDFGHJKLMNPQRSTVWXZ", "23456789", "BCDFGHJKLMNPQRSTVWXZbcdfghjkmnpqrstvwxz23456789"
	b := make([]byte, n)
	for i := range b {
		switch i {
		case 0:
			b[i] = upper[rng.Intn(len(upper))]
		case 1:
			b[i] = digits[rng.Intn(len(digits))]
		case 2:
			b[i] = "bcdfghjkmnpqrstvwxz"[rng.Intn(19)]
		default:
			b[i] = alpha[rng.Intn(len(alpha))]
		}
	}
	return string(b)
}

func init() {
	rng := rand.New(rand.NewSource(1112))
	part := func(n int) string { return quotedSecretPart(rng, n) }
	whole := strings.Join([]string{
		fmt.Sprintf(`{"password": "%s\"%s"}`, part(10), part(11)),
		fmt.Sprintf(`password = "ab\"%s"`, part(16)),
		fmt.Sprintf(`api_key = "\"%s%s\""`, part(10), part(10)),
		fmt.Sprintf(`password: "%s'%s"`, part(10), part(11)),
		fmt.Sprintf(`secret = '%s"%s'`, part(10), part(11)),
		fmt.Sprintf(`{"headers": {"x-api-key": "%s\"%s"}}`, part(10), part(11)),
	}, "\n") + "\n"
	kept := strings.Join([]string{
		fmt.Sprintf(`token = "%s\\%s"`, part(10), part(11)),
		fmt.Sprintf(`password = "%s'`, part(12)),
		fmt.Sprintf(`secret = "%s\"`, part(12)),
		fmt.Sprintf(`password = "%s", token = "%s"`, part(12), part(13)),
	}, "\n") + "\n"
	// Drawn after the two cases above, so their values do not move.
	twice := strings.Join([]string{
		fmt.Sprintf(`token = "%s\", token = "%s"`, part(10), part(14)),
		fmt.Sprintf(`$cred1 = @{ password = "%s\" }; $cred2 = @{ password = "%s" }`, part(10), part(14)),
		fmt.Sprintf(`{"token": "%s\", "token": "%s"}`, part(10), part(14)),
		fmt.Sprintf(`password = "%s', password = "%s"`, part(10), part(14)),
		fmt.Sprintf(`secret = '%s", secret = '%s'`, part(10), part(14)),
	}, "\n") + "\n"
	// Drawn after the case above, so its values do not move.
	lone := strings.Join([]string{
		fmt.Sprintf(`password = "%s\", note = "see the wiki"`, part(14)),
		fmt.Sprintf(`$password = "%s\" # "prod" account`, part(14)),
		fmt.Sprintf(`password = "%s\"   ; "old" one`, part(14)),
		fmt.Sprintf(`creds: {password: "%s\", user: "bob"}`, part(14)),
	}, "\n") + "\n"
	Cases = append(Cases,
		Case{
			Name: "secrets_quoted_value_holds_quote",
			Description: "#1112 Resolution 4: quoted SECRETS values that hold a quote, each reported whole as " +
				"its raw bytes: an escaped double quote in a JSON value, the same after only two bytes " +
				"(which reported nothing before), escaped quotes around a value, a single quote inside " +
				"double quotes, a double quote inside single quotes, and an escaped quote in an x-api-key " +
				"header value. Before #1112 each value stopped at its inner quote and redaction left the " +
				"rest of it in cleartext. Values drawn at init from seed 1112.",
			Checks: []string{"SECRETS"},
			Input:  whole,
		},
		Case{
			Name: "secrets_quoted_value_kept_span",
			Description: "#1112 controls that report the span the quoted pattern reported before: an escaped " +
				"backslash inside a value, mixed quotes and a value that ends in an odd backslash at the " +
				"end of the line (both taken by the fallback), and two quoted values on one line, each " +
				"its own finding.",
			Checks: []string{"SECRETS"},
			Input:  kept,
		},
		Case{
			Name: "secrets_quoted_value_same_key_twice",
			Description: "#1112: a first value whose inner quote really closed it (a backslash before the " +
				"quote, as PowerShell and a single-quoted string write it, or a mixed quote), then a second " +
				"assignment to the same key on the line. The long reading runs into the second value's " +
				"opening quote; the value the grammar before #1112 finds after it is still reported, and " +
				"redaction covers it. The first value up to its inner quote is reported as before #1112, " +
				"next to the long reading, where the long reading scores lower (85 against 100 on lines 1, " +
				"2 and 4) or, on the JSON-style line 3, under the threshold. On line 5 the long reading " +
				"scores 85 against the old reading's 75 and holds its bytes at least as high, so it is the " +
				"one finding there.",
			Checks: []string{"SECRETS"},
			Input:  twice,
		},
		Case{
			Name: "secrets_quoted_value_backslash_then_quote",
			Description: "#1112: one secret whose value ends in a backslash, then another quoted word on the " +
				"line (a note, a PowerShell or INI comment, a YAML flow mapping). Where the backslash is a " +
				"literal the value ends there, as the grammar before #1112 reads it. The long reading runs " +
				"on to the next quote and scores lower, so the finding before #1112 is reported with its Text " +
				"and Confidence, and the long reading, where it clears the threshold, next to it.",
			Checks: []string{"SECRETS"},
			Input:  lone,
		},
	)
}
