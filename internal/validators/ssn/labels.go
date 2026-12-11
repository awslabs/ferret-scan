// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package ssn

import (
	"strings"

	"github.com/awslabs/ferret-scan/v2/internal/validators/kwmatch"
)

// wholeWordLists are the keyword lists newLineContext caches with the whole-word match of
// containsKeyword: the two that lower a finding (negativeKeywords, globalTestPatterns) and the ITIN
// keywords, which the ITIN form gate and an ITIN candidate's context score read (itinLabels is a subset
// of itinKeywords, so this caches both). They are cached before the positive lists.
func (v *Validator) wholeWordLists() [3][]string {
	return [3][]string{v.negativeKeywords, v.globalTestPatterns, itinKeywords}
}

// positiveLists are the keyword lists that raise a finding or keep it: the scored positive keywords,
// the three domain boosts, and urlVetoLabels, which lift the URL veto in labelsTheIdentifier.
func (v *Validator) positiveLists() [5][]string {
	return [5][]string{v.positiveKeywords, v.hrKeywords, v.taxKeywords, v.healthcareKeywords, urlVetoLabels}
}

// cacheLabels records in lc.keywordOnLine, for every keyword of the positive lists, whether the line
// carries it as a LABEL (#1113, part F).
//
// The match is kwmatch.ContainsLabelLower, the per-keyword form of kwmatch.ContainsAnyLabel: the spaces
// of a keyword of several words may match no separator at all, so "social security number" finds the
// camelCase key socialSecurityNumber and the concatenated SOCIALSECURITYNUMBER, "tax id" finds taxId
// and "employee id" finds employeeId. Those are the default key styles of JSON, REST payloads and ORM
// exports. With the whole-word match a positive keyword never saw them, so a labelled value was held to
// the cap ValidateContentCtx puts on a value with no keyword. Measured on main 58aebb1a, one line per
// file, label then value (the values are in camelcase_label_test.go; a non-test file holding a label
// beside a value fails the repository's self-scan):
//
//	label                                           spaced   key   value
//	social security number / socialSecurityNumber   100      60    dashed
//	employee id / employeeId                        100      50    nine bare digits
//	tax id / taxId                                  100      50    nine bare digits
//
// snake_case needed nothing: '_' already matches a keyword's space and is a word boundary.
//
// A key that spells a keyword with no separator also counts the shorter positive keywords inside that
// keyword: "social" and "social security" for "social security number", "tax" for "tax id", "employee"
// for "employee id". The spaced spelling of the same key is matched by every one of them and each adds
// to the score, so without that the key would score 95 where its spaced spelling scores 100.
//
// Only positive lists are widened. A suppressor matched as a label would lower or veto real values on
// every line that holds the key, and a value that is not reported is not redacted (kwmatch.ContainsLabel
// explains the case that shipped once). The whole-word rule still holds at both ends of the key, which
// keeps the widening narrow: the key must BE the label, so a word glued in front of it or behind it
// ("fakeSocialSecurityNumber", "socialSecurityNumberTest") matches nothing, as on main. For the same
// reason a one-word keyword is not found inside a longer key: "employeeSsn" and "testSSN" score what
// they score on main.
//
// The whole-word lists are cached first and a keyword already cached is left as it is, so a keyword that
// is ever in lists of both kinds keeps the whole-word match for both, and is never counted for a key.
func (v *Validator) cacheLabels(lc *lineContext) {
	var joined []string // keywords of several words found only with no separator
	for _, list := range v.positiveLists() {
		for _, kw := range list {
			if _, ok := lc.keywordOnLine[kw]; ok {
				continue
			}
			// ToLower returns a lower-case keyword as it is, without allocating.
			lowerKW := strings.ToLower(kw)
			found := kwmatch.ContainsLabelLower(lc.lower, lowerKW)
			lc.keywordOnLine[kw] = found
			if found && strings.IndexByte(lowerKW, ' ') >= 0 && !kwmatch.ContainsLower(lc.lower, lowerKW) {
				joined = append(joined, lowerKW)
			}
		}
	}
	for _, kw := range joined {
		for _, list := range v.positiveLists() {
			for _, part := range list {
				if !lc.keywordOnLine[part] && kwmatch.ContainsLower(kw, strings.ToLower(part)) &&
					!v.inWholeWordList(part) {
					lc.keywordOnLine[part] = true
				}
			}
		}
	}
}

// inWholeWordList reports whether kw is in one of wholeWordLists.
func (v *Validator) inWholeWordList(kw string) bool {
	for _, list := range v.wholeWordLists() {
		for _, k := range list {
			if k == kw {
				return true
			}
		}
	}
	return false
}
