// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package formatters

import (
	"regexp"
	"strings"
)

// MaskSensitivePath replaces sensitive values embedded in a file or directory
// name with [HIDDEN], so a report that hides matched content does not re-leak
// the same value through the path it prints beside the finding.
//
// Measured before this: a file named 449-87-4100_export.txt containing an SSN
// produced a report whose matched text was [HIDDEN] while the filename field
// carried the SSN verbatim — 4 occurrences in json, 6 in sarif. The report is
// the artifact people attach to tickets and commit; the path is part of it.
//
// The recognizers here are deliberately narrow and high-precision (SSN with
// SSA range rules, email, Luhn-valid card numbers, AWS access key IDs, and
// formatted NANP phone numbers). They are a display-sink guard, not a second
// detection engine: detection of filename values themselves is the scanner's
// job (the filename scan in internal/parallel). A false positive here only
// masks a path segment in a report; a false negative is bounded by the types
// above. Callers must not apply this when the operator passed --show-match:
// that flag is the explicit opt-in to seeing values.
func MaskSensitivePath(path string) string {
	if path == "" {
		return path
	}
	out := path
	out = maskWith(out, emailInPath, nil)
	out = maskWith(out, awsKeyInPath, nil)
	out = maskWith(out, ssnInPath, validSSNText)
	out = maskWith(out, cardInPath, luhnValidText)
	out = maskWith(out, phoneInPath, nil)
	return out
}

var (
	emailInPath  = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)
	awsKeyInPath = regexp.MustCompile(`(?:AKIA|ASIA)[0-9A-Z]{16}`)
	ssnInPath    = regexp.MustCompile(`\d{3}-\d{2}-\d{4}`)
	// 13-19 digits, optionally grouped by single spaces or hyphens.
	cardInPath  = regexp.MustCompile(`\d(?:[ \-]?\d){12,18}`)
	phoneInPath = regexp.MustCompile(`\d{3}[-.]\d{3}[-.]\d{4}`)
)

// maskWith replaces every match of re that is not glued to other alphanumeric
// characters (so an SSN-shaped substring of a longer identifier is left
// alone, while _449-87-4100_ and /449-87-4100/ are masked) and that passes
// the optional validator.
func maskWith(s string, re *regexp.Regexp, valid func(string) bool) string {
	locs := re.FindAllStringIndex(s, -1)
	if len(locs) == 0 {
		return s
	}
	var b strings.Builder
	last := 0
	changed := false
	for _, loc := range locs {
		start, end := loc[0], loc[1]
		if start < last {
			continue
		}
		if start > 0 && isAlnum(s[start-1]) {
			continue
		}
		if end < len(s) && isAlnum(s[end]) {
			continue
		}
		if valid != nil && !valid(s[start:end]) {
			continue
		}
		b.WriteString(s[last:start])
		b.WriteString("[HIDDEN]")
		last = end
		changed = true
	}
	if !changed {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}

func isAlnum(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// validSSNText applies the SSA assignment rules: area 001-665 or 667-899,
// group 01-99, serial 0001-9999.
func validSSNText(s string) bool {
	if len(s) != 11 {
		return false
	}
	area := atoi3(s[0:3])
	group := atoi3(s[4:6])
	serial := atoi3(s[7:11])
	if area == 0 || area == 666 || area >= 900 {
		return false
	}
	return group != 0 && serial != 0
}

func atoi3(s string) int {
	n := 0
	for i := 0; i < len(s); i++ {
		n = n*10 + int(s[i]-'0')
	}
	return n
}

// luhnValidText reports whether the digits in s (13-19 of them) pass Luhn.
func luhnValidText(s string) bool {
	sum, digits, alt := 0, 0, false
	for i := len(s) - 1; i >= 0; i-- {
		c := s[i]
		if c < '0' || c > '9' {
			continue
		}
		d := int(c - '0')
		digits++
		if alt {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		alt = !alt
	}
	return digits >= 13 && digits <= 19 && sum%10 == 0
}
