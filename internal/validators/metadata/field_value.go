// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package metadata

import (
	"strings"
	"unicode"
)

// fieldHasValue reports whether the field on a metadata line holds a value. It is this check's one
// answer to that question, on both of its paths: validateWithPreprocessorRules, which every
// registered reader's output takes, and the per-field checks of ValidateContent.
//
// The line is split by splitMetadataField, the split every other step of the check uses, so the
// answer is about the same field name and value that the finding would be typed and scored by:
//
//   - a line with no separator is all value, so it has one;
//   - a line with a separator has one when something other than white space and quote marks
//     follows the separator (isBlankValue).
//
// A field with no value discloses nothing. Before #1253 the preprocessor-rule path did not ask:
// extractSensitiveValue handed back the whole line when the value was blank, so a Word file whose
// Manager property held one space was reported as MANAGER_INFO 100 HIGH with the text "Manager:".
// The label then collected the manager field's boost in applyPreprocessorConfidenceBoosts, which a
// real name in the same field (65, MEDIUM) does not, so the empty field outranked the full one.
//
// The split happens on the FIRST separator, so a field whose name holds one (the PNG iTXt keyword
// "XML:com.adobe.xmp", a custom property named "Ref:Code") is split inside its name and reads as
// having a value even when nothing follows the name. That is how the check has always split such a
// line, and it is left as it is here.
func fieldHasValue(line string) bool {
	_, value, ok := splitMetadataField(line)
	return !ok || !isBlankValue(value)
}

// isBlankValue reports whether a field value is nothing but white space and ASCII quote marks: an
// empty string, one space, a tab, a no-break space, an ideographic space, a pair of double or single
// quotes, or `" "`. The Exif reader writes a value in quotes, so one space there arrives as `" "`.
//
// White space is unicode.IsSpace, the set strings.TrimSpace removes. A zero-width space, a word
// joiner or a byte order mark is not in that set and stays a value, as before: a run of zero-width
// characters can encode text, so a field holding only those is still reported and still redacted.
// A placeholder such as "-", "N/A", "none" or "unknown" is a value too; whether a placeholder
// discloses anything is a separate question from whether the field is empty.
func isBlankValue(value string) bool {
	return strings.TrimFunc(value, isBlankValueRune) == ""
}

// isBlankValueRune is the rune set isBlankValue trims.
func isBlankValueRune(r rune) bool {
	return r == '"' || r == '\'' || unicode.IsSpace(r)
}
