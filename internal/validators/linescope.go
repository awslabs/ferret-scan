// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package validators

import (
	"reflect"

	"github.com/awslabs/ferret-scan/v2/internal/detector"
	"github.com/awslabs/ferret-scan/v2/internal/execguard"
)

// validatorsPkg is the import path the built-in validator packages live under.
const validatorsPkg = "github.com/awslabs/ferret-scan/v2/internal/validators/"

// lineScoped lists the built-in validators whose normalized second pass re-runs only the lines the
// normalization changed (#1114), with how far each one's decision about a line reads (execguard.LineReach).
// A validator missing from it keeps the whole-document re-run.
//
// It is keyed by the validator's Go type, not by its check name, so a different implementation
// registered under a built-in's name (a test double, an embedder's own) keeps the whole-document re-run:
// the reach is a fact about this code, read off it. Each reach below is what the validator's line loop
// reads; the document-level analysis they share is tabular.Analyze, and the scoped copy of a table keeps
// its header and sampled rows. TestLineScopedPassEqualsWholeDocumentPass in internal/execguard re-runs
// every entry both ways over the golden corpus and substitution variants of it, and requires the same
// findings.
//
// Not listed, so still re-run over the whole document:
//   - SECRETS: its findings read the whole document: a context analysis of all of it, the shell-script
//     and environment detection, the #753 lexical gate (a whole-document lex), the YAML sequence state
//     (a key line any distance above its items), and the private-key containers and JWK objects. Scoping
//     it needs those read from the whole document while the per-line work runs on the line set, which
//     is a change inside internal/validators/secrets.
//   - CLOUD_RESOURCES: one pattern pass over the whole content, with a cap of 5,000 matches per pattern
//     counted over the whole document, so a scoped copy reports what the cap cut from the whole one.
//   - SOCIAL_MEDIA: clusters handles up to 16 lines apart and caps the clustering at 1,000 matches per
//     document.
//   - METADATA: dispatched per metadata section, never as a document validator.
var lineScoped = map[string]execguard.LineReach{
	// Line-local: every decision reads its own line (and the column header).
	validatorsPkg + "bankaccount.Validator":          {},
	validatorsPkg + "dob.Validator":                  {},
	validatorsPkg + "email.Validator":                {},
	validatorsPkg + "intellectualproperty.Validator": {},
	validatorsPkg + "ipaddress.Validator":            {},
	validatorsPkg + "nationalid.Validator":           {},
	validatorsPkg + "otp.Validator":                  {},
	validatorsPkg + "personname.Validator":           {},
	validatorsPkg + "phone.Validator":                {},

	// A label on the line above the value (kwmatch.LooksLikeFieldLabel on lines[lineNum-1]).
	validatorsPkg + "driverslicense.Validator": {Before: 1},
	validatorsPkg + "medicalid.Validator":      {Before: 1},
	validatorsPkg + "passport.Validator":       {Before: 1},
	validatorsPkg + "ssn.Validator":            {Before: 1},
	validatorsPkg + "vin.Validator":            {Before: 1},

	// getAdjacentLines(lines, lineNum, 2): city, state and ZIP up to two lines either side.
	validatorsPkg + "address.Validator": {Before: 2, After: 2},

	// A card security code is paired with a card up to codeWindow (3) lines either side.
	validatorsPkg + "creditcard.Validator": {Before: 3, After: 3},
}

// NormalizedPassReach returns the line reach of v's normalized second pass, or nil when v re-runs over
// the whole normalized document.
func NormalizedPassReach(v detector.Validator) *execguard.LineReach {
	t := reflect.TypeOf(v)
	if t == nil {
		return nil
	}
	if t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	r, ok := lineScoped[t.PkgPath()+"."+t.Name()]
	if !ok {
		return nil
	}
	return &r
}
