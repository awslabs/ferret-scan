// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package phone

import (
	"context"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/validators/patterngate"
)

// Every pattern the validator matches per line, and every regexp the wide-reading scan applies,
// needs an ASCII digit; the gate is derived from them, nothing is asserted by hand.
func TestLineGateIsDerivedFromThePatterns(t *testing.T) {
	v := NewValidator()
	if g, ok := lineGate(v.patterns); !ok || g.Name() != patterngate.Digits.Name() {
		t.Fatalf("no digit gate derived (ok=%v)", ok)
	}
	res := append(patternRegexes(v.patterns), reUSParenAt, reUSParenExtAt, reUSTollFreeParenAt, reUKParenAt, reIntlExtension)
	if unmet := patterngate.Unmet(res, patterngate.Digits); len(unmet) != 0 {
		for _, i := range unmet {
			t.Errorf("pattern %q can match a line with no digit", res[i])
		}
	}
}

// A pattern that can match a digit-free line switches the gate off, and the failure names it.
func TestLineGateSwitchesOffForADigitFreePattern(t *testing.T) {
	v := NewValidator()
	extra := phonePattern{name: "Vanity", regex: regexp.MustCompile(`\bcall-[A-Z]{7}\b`)}
	patterns := append(append([]phonePattern{}, v.patterns...), extra)
	if _, ok := lineGate(patterns); ok {
		t.Fatal("gate kept although pattern Vanity matches a line with no digit")
	}
	unmet := patterngate.Unmet(patternRegexes(patterns), patterngate.Digits)
	if len(unmet) != 1 || patterns[unmet[0]].name != "Vanity" {
		t.Fatalf("unmet = %v, want only Vanity", unmet)
	}
	// And the validator then matches the line.
	v.patterns = patterns
	if _, ok := lineGate(v.patterns); ok {
		t.Fatal("validator kept a gate")
	}
}

const gateInput = "" +
	"no digits here at all\n" +
	"call me on +  or ( ) or 00 or ext x\n" +
	"no digit, but every opener of a wide reading: + (+ ( ) ext x\n" +
	"\n" +
	"Phone: (212) 867-5309\n" +
	"Ｐｈｏｎｅ ０１２ ３４５ ６７８９ and ٠١٢ ٣٤٥ ٦٧٨٩\n" +
	"1-800-FLOWERS and 1-800-GOT-JUNK\n" +
	"Tel\u00a0020\u00a07946\u00a00958 and 020–7946–0958\r\n" +
	"+44 20 7946 0958\n" +
	"split 212-867-\n5309 across a break\n" +
	"5551234567\n" +
	"+++((( 00 00\n" +
	"\xff\xfe\n"

func TestLineGateChangesNoFinding(t *testing.T) {
	long := strings.Repeat("lorem ipsum dolor ", 50000)
	for _, content := range []string{gateInput, gateInput + long + "\nPhone: 212 867 5309\n", long, ""} {
		on, off := NewValidator(), NewValidator()
		off.patterns = append(off.patterns, phonePattern{name: "NoDigit", regex: regexp.MustCompile(`\bnodigitpatternnevermatches\b`)})
		a, errA := on.ValidateContent(content, "t.txt")
		b, errB := off.ValidateContent(content, "t.txt")
		if errA != nil || errB != nil {
			t.Fatal(errA, errB)
		}
		if !reflect.DeepEqual(a, b) {
			t.Fatalf("gate changed the findings:\n on: %v\noff: %v", a, b)
		}
	}
}

// The gate is derived once per pattern set, not once per file. Deriving it parses every pattern
// (about 750 allocations); a cached answer costs the key and nothing else. The bound is on
// allocations, not on time, with room on both sides: 2 measured, 8 allowed, 746 when it derives again.
func TestLineGateIsDerivedOncePerPatternSet(t *testing.T) {
	v := NewValidator()
	lineGate(v.patterns)
	if allocs := testing.AllocsPerRun(200, func() { lineGate(v.patterns) }); allocs > 8 {
		t.Fatalf("lineGate allocates %.0f times per call on a pattern set it has seen: it derives the gate again for every file", allocs)
	}
}

// The cached gate follows the patterns: one replaced in place, in the same slice at the same length,
// switches the gate off, and putting the original back switches it on again.
func TestLineGateFollowsAPatternReplacedInPlace(t *testing.T) {
	v := NewValidator()
	if _, ok := lineGate(v.patterns); !ok {
		t.Fatal("no gate for the validator's own patterns")
	}
	original := v.patterns[0].regex
	v.patterns[0].regex = regexp.MustCompile(`\bcall-[A-Z]{7}\b`)
	if _, ok := lineGate(v.patterns); ok {
		t.Fatal("the gate of the earlier pattern set was served after a pattern was replaced in place")
	}
	v.patterns[0].regex = original
	if _, ok := lineGate(v.patterns); !ok {
		t.Fatal("the gate did not come back with the original pattern")
	}
}

func TestLineGateKeepsPollingCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := NewValidator().ValidateContentCtx(ctx, strings.Repeat("no digits\n", 5000), "t.txt")
	if err == nil {
		t.Fatal("a cancelled context was not seen on digit-free lines")
	}
}
