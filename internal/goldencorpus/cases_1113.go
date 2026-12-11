// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package goldencorpus

import "strings"

// The SSN cases of #1113 part F: a positive label written as a camelCase or concatenated key. Each value
// is joined from its groups at init, so no source line holds a label beside a value the validator would
// report (this file is scanned by scripts/self-scan.sh, unlike corpus.go).

func init() {
	ssn := func(area, group, serial string) (dashed, bare string) {
		return strings.Join([]string{area, group, serial}, "-"), area + group + serial
	}
	d1, b1 := ssn("234", "56", "7801")
	d2, b2 := ssn("130", "07", "5728")
	d3, b3 := ssn("449", "87", "4100")
	_, b4 := ssn("526", "33", "8210")

	labelled := []string{
		"socialSecurityNumber: " + d1,
		`{"socialSecurityNumber": "` + b2 + `"}`,
		`{"SocialSecurityNumber": "` + b3 + `"}`,
		"SOCIALSECURITYNUMBER=" + b4,
		"employeeId " + b1,
		"taxId " + b2,
		"taxpayerId: " + d3,
		`{"social_security_number": "` + b4 + `"}`,
	}
	decoys := []string{
		"fakeSocialSecurityNumber: " + d1,
		"socialSecurityNumberTest: " + d2,
		`testSSN := "` + d3 + `"`,
		"className: " + b1,
		"assnId: " + b2,
		"partNumber: " + d1,
		"x" + b3,
		d2 + "card",
		"IMG_" + b4 + ".jpg",
	}
	Cases = append(Cases,
		Case{
			Name: "ssn_camelcase_labels",
			Description: "#1113 part F: an SSN positive label written as a camelCase, PascalCase or concatenated " +
				"key (socialSecurityNumber, SOCIALSECURITYNUMBER, employeeId, taxId, taxpayerId) scores what " +
				"its spaced spelling scores, 100, where main held it to the no-keyword cap (60 dashed, 50 " +
				"bare). The snake_case key on the last line scored 100 on main too.",
			Checks: []string{"SSN"},
			Input:  strings.Join(labelled, "\n") + "\n",
		},
		Case{
			Name: "ssn_camelcase_label_decoys",
			Description: "#1113 part F decoys that report what main reports: a key must BE the label, so a word " +
				"glued to it (fakeSocialSecurityNumber, socialSecurityNumberTest, testSSN) and a key that only " +
				"contains a keyword's letters (className, assnId) stay at the no-keyword cap (60 dashed, 50 " +
				"bare); a camelCase suppressor (partNumber) lowers nothing, as on main; and a value glued to " +
				"a letter or '_' (x..., ...card, IMG_....jpg) is not a candidate at all.",
			Checks: []string{"SSN"},
			Input:  strings.Join(decoys, "\n") + "\n",
		},
	)
}
