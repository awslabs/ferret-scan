// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package creditcard

import (
	"fmt"
	"math/rand"
	"reflect"
	"strings"
	"testing"
)

// #1113 part E1: a card number next to sentence punctuation. The PAN pattern accepts '#' before the
// number, '&' after it, and '.', '!' or '?' after it when the line ends there or whitespace and then a
// letter or a quotation mark follow (panSentenceEnd). '-', '.', '/' and '_' before the number and '/'
// after it stay refused: the issue measured what each of them admits (its table, rows 5 to 11), and
// the decoys below rebuild those shapes.

// e1Finding is what a scan reports about one finding, minus the context that legitimately differs
// between a shape and its twin.
type e1Finding struct {
	Type       string
	Text       string
	Confidence float64
}

func e1Scan(t *testing.T, v *Validator, content string) []e1Finding {
	t.Helper()
	matches, err := v.ValidateContent(content, "e1.txt")
	if err != nil {
		t.Fatalf("ValidateContent(%q): %v", content, err)
	}
	out := make([]e1Finding, 0, len(matches))
	for _, m := range matches {
		out = append(out, e1Finding{Type: m.Type, Text: m.Text, Confidence: m.Confidence})
	}
	return out
}

// withLuhnCheckDigit appends the digit that makes digits pass the Luhn check.
func withLuhnCheckDigit(digits string) string {
	for d := byte('0'); d <= '9'; d++ {
		if s := digits + string(d); NewValidator().luhnCheck(s) {
			return s
		}
	}
	panic("unreachable: one of ten check digits always passes")
}

// e1Shape puts a card number in a line twice: as the shape under test, and as its twin, the same line
// with the punctuation next to the number replaced by a space or dropped.
type e1Shape struct {
	name        string
	shape, twin string // fmt formats with one %s, the card number
}

// e1Accepted are the shapes E1 makes the PAN pattern accept, each from the issue's section 5 or the
// orchestrator's spot check, plus the variants of a sentence end the rule names (CRLF, trailing
// whitespace, a quotation mark, a non-ASCII letter).
var e1Accepted = []e1Shape{
	{"dot at the end of the line", "Paid with card %s.", "Paid with card %s"},
	{"bang at the end of the line", "Paid with card %s!", "Paid with card %s"},
	{"question mark at the end of the line", "Is the card %s?", "Is the card %s"},
	{"dot after 'my card is'", "My card is %s.", "My card is %s"},
	{"question mark then a word", "Is the card %s? yes", "Is the card %s yes"},
	{"question mark after key=value, not a Track 2 tail", "Was it card=%s? yes", "Was it card=%s yes"},
	{"bang then a capitalised word", "Card: %s! Thanks", "Card: %s Thanks"},
	{"dot then an ASCII quote", "Card %s. \"Charged\" was the reply.", "Card %s \"Charged\" was the reply."},
	{"dot then a single quote", "Card %s. 'Charged' was the reply.", "Card %s 'Charged' was the reply."},
	{"dot then a typographic quote", "Card %s. \u201cCharged\u201d was the reply.", "Card %s \u201cCharged\u201d was the reply."},
	{"dot then a guillemet", "Carte %s. \u00abPay\u00e9e\u00bb", "Carte %s \u00abPay\u00e9e\u00bb"},
	{"dot then a non-ASCII letter", "Kartennummer %s. \u00dcberwiesen am Montag.", "Kartennummer %s \u00dcberwiesen am Montag."},
	{"dot before the CR of a CRLF line", "Card %s.\r\nnext line", "Card %s\r\nnext line"},
	{"dot then trailing whitespace", "Card %s. \t", "Card %s \t"},
	{"hash before, CC#", "Paid with CC#%s yesterday", "Paid with CC# %s yesterday"},
	{"hash before a bare reference", "see #%s above", "see # %s above"},
	{"ampersand in a query string", "GET /pay?card=%s&lang=en", "GET /pay?card=%s lang=en"},
	{"ampersand of an HTML entity", "<td>%s&nbsp;</td>", "<td>%s </td>"},
	{"ampersand of an XML-escaped newline", "card=%s&#xA;", "card=%s "},
}

// e1Refused stay refused. The first seven rebuild the issue's measured decoys (table rows 5, 6, 7, 10
// and 11): what the issue found each widening would admit in source code and documentation.
var e1Refused = []e1Shape{
	{"row 5: a negative integer literal", "x := -%s", "x :=  %s"},
	{"row 6: a decimal fraction", "ratio = 0.%s", "ratio = 0 %s"},
	{"row 6: a path segment", "GET /cards/%s/charge", "GET /cards %s charge"},
	{"row 6: a path that ends in the number", "open /var/spool/%s", "open /var/spool %s"},
	{"row 7: a float literal divided by an expression", "const f = %s. / (1 << 30)", "const f = %s  / (1 << 30)"},
	{"row 10: a Go rational literal", "r.SetString(\"%s/3\")", "r.SetString(\"%s 3\")"},
	{"row 11: a path segment of a catalogue URL", "https://catalog.example.org/isbn/%s/details", "https://catalog.example.org/isbn %s details"},
	{"underscore before", "id_%s ok", "id %s ok"},
	{"dot then a file extension", "uploaded %s.pdf ok", "uploaded %s pdf ok"},
	{"dot then a digit", "value %s.5 units", "value %s 5 units"},
	{"dot, whitespace, then a digit", "Total: %s. 2 more", "Total: %s  2 more"},
	{"bang, whitespace, then punctuation", "Total: %s! = x", "Total: %s  = x"},
	{"question mark glued to a query", "card=%s?x=1", "card=%s x=1"},
	{"question mark before", "GET /pay?%s", "GET /pay %s"},
	{"ampersand before", "a&%s b", "a %s b"},
	{"two dots", "Card %s.. thanks", "Card %s   thanks"},
}

func TestSentencePunctuationReportsTheTwin(t *testing.T) {
	v := NewValidator()
	for _, pan := range []string{"4000 1234 5678 9017", "4000-1234-5678-9017", "4000123456789017"} {
		for _, s := range e1Accepted {
			got := e1Scan(t, v, fmt.Sprintf(s.shape, pan))
			want := e1Scan(t, v, fmt.Sprintf(s.twin, pan))
			if len(want) != 1 || want[0].Text != pan {
				t.Fatalf("%s: the twin %q must report the card alone, got %+v", s.name, fmt.Sprintf(s.twin, pan), want)
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("%s: %q reported %+v, its twin %+v", s.name, fmt.Sprintf(s.shape, pan), got, want)
			}
		}
	}
}

func TestSentencePunctuationDecoysStayRefused(t *testing.T) {
	v := NewValidator()
	// A 13-digit ISBN that is also Luhn-valid, as the catalogue URLs of row 11 held, and a Luhn-valid
	// 14-digit archive.org timestamp.
	isbn, stamp := "9780306400001", "20061231235902"
	for _, pan := range []string{"4000123456789017", isbn, stamp} {
		for _, s := range e1Refused {
			if got := e1Scan(t, v, fmt.Sprintf(s.shape, pan)); len(got) != 0 {
				t.Errorf("%s: %q reported %+v, want nothing", s.name, fmt.Sprintf(s.shape, pan), got)
			}
			// The twin reports the number, so it is the punctuation that refuses the shape.
			if twin := e1Scan(t, v, fmt.Sprintf(s.twin, pan)); len(twin) != 1 || twin[0].Text != pan {
				t.Fatalf("%s: the twin %q must report %s, got %+v", s.name, fmt.Sprintf(s.twin, pan), pan, twin)
			}
		}
	}
}

// TestSentencePunctuationOverRandomNumbers repeats both tables over 200 random Luhn-valid 16-digit
// numbers (seed 1113), so neither rests on one value's vendor, digits or score.
func TestSentencePunctuationOverRandomNumbers(t *testing.T) {
	v := NewValidator()
	rng := rand.New(rand.NewSource(1113))
	for i := 0; i < 200; i++ {
		var b strings.Builder
		for j := 0; j < 15; j++ {
			b.WriteByte(byte('0' + rng.Intn(10)))
		}
		pan := withLuhnCheckDigit(b.String())
		for _, s := range e1Accepted {
			got, want := e1Scan(t, v, fmt.Sprintf(s.shape, pan)), e1Scan(t, v, fmt.Sprintf(s.twin, pan))
			if len(want) != 1 || !reflect.DeepEqual(got, want) {
				t.Fatalf("%s, %s: %+v, its twin %+v", s.name, pan, got, want)
			}
		}
		for _, s := range e1Refused {
			if got := e1Scan(t, v, fmt.Sprintf(s.shape, pan)); len(got) != 0 {
				t.Fatalf("%s, %s: reported %+v, want nothing", s.name, pan, got)
			}
		}
	}
}

// TestTrack2TailBeforeItsEndSentinelIsNotAPAN: in a Track 2 frame the digits after the '=' field
// separator (expiry, service code, discretionary data) end at the '?' end sentinel. panSentenceEnd
// admits a '?' at the end of a line, and a 16-digit tail that passes Luhn would have been reported as
// a second card; the frame and its PAN are reported, and nothing else.
func TestTrack2TailBeforeItsEndSentinelIsNotAPAN(t *testing.T) {
	v := NewValidator()
	const pan = "4000123456789017"
	tail := withLuhnCheckDigit("251210112345678") // YYMM 2512, service code 101, discretionary data
	for _, line := range []string{
		";" + pan + "=" + tail + "?",
		"Track 2: ;" + pan + "=" + tail + "? read ok",
		"swipe " + pan + "=" + tail + "?",
	} {
		var texts []string
		for _, f := range e1Scan(t, v, line) {
			if f.Text == tail {
				t.Errorf("%q: the Track 2 tail %s was reported as a %s", line, tail, f.Type)
			}
			texts = append(texts, f.Type+" "+f.Text)
		}
		if len(texts) != 2 || !strings.HasPrefix(texts[0], "VISA "+pan) || !strings.HasPrefix(texts[1], trackDataType+" ") {
			t.Errorf("%q: got %q, want the PAN and the frame", line, texts)
		}
	}
	// Only "<PAN>=" starts a tail: a card after another card and a space is a card.
	two := "Paid with card 4532015112830366 then " + pan + "? yes"
	if got := e1Scan(t, v, two); len(got) != 2 || got[1].Text != pan {
		t.Errorf("%q: got %+v, want both cards", two, got)
	}
}

// TestHashBeforeATrack2PANReportsTheFrame: '#' before a number is a boundary of the PAN pattern, so
// a Track 2 frame without its start sentinel that follows a '#' is read like one that follows a
// space (isPANBoundary): the PAN and the whole frame are reported.
func TestHashBeforeATrack2PANReportsTheFrame(t *testing.T) {
	v := NewValidator()
	const pan = "4000123456789017"
	tail := withLuhnCheckDigit("251210112345678")
	for _, sep := range []string{" ", "#"} {
		line := "swipe" + sep + pan + "=" + tail + "? ok"
		got := e1Scan(t, v, line)
		if len(got) != 2 || got[0].Text != pan || got[1].Type != trackDataType || got[1].Text != pan+"="+tail+"?" {
			t.Errorf("%q: got %+v, want the PAN and the frame %s", line, got, pan+"="+tail+"?")
		}
	}
}
