// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package office

import (
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/detector"
	"github.com/awslabs/ferret-scan/v2/internal/redactors"
)

// #1295: a value written with non-breaking hyphens (an empty w:noBreakHyphen element between two pieces
// of text) is read by the scanner with a hyphen where the element stands. The redactor's view of the text
// holds the same byte there, so the value is located, masked under every strategy, and the elements inside
// it are removed with it. Every value is made up.

const nb1295 = `<w:noBreakHyphen/>`

// pieces1295 is a run of text pieces with the element between each two, as Word writes one.
func pieces1295(pieces ...string) string {
	var b strings.Builder
	b.WriteString("<w:r>")
	for i, p := range pieces {
		if i > 0 {
			b.WriteString(nb1295)
		}
		b.WriteString(`<w:t xml:space="preserve">` + esc1274(p) + `</w:t>`)
	}
	b.WriteString("</w:r>")
	return b.String()
}

type value1295 struct {
	name   string
	prefix string   // the text before the value
	pieces []string // the value's pieces; the element stands between each two
	suffix string
	typ    string
	score  float64
	valid  string
}

func (v value1295) value() string { return strings.Join(v.pieces, "-") }

var values1295 = []value1295{
	{"ssn", "Employee SSN: ", []string{"498", "62", "7315"}, " on file.", "SSN", 100, "ssn"},
	{"ssn-bare", "Reference ", []string{"498", "62", "7315"}, " was confirmed.", "SSN", 60, "ssn"},
	{"phone", "Call ", []string{"415", "555", "0142"}, " after noon.", "PHONE", 15, "phone"},
	{"card", "Card on file: ", []string{"4539", "1488", "0343", "6467"}, "", "CREDIT_CARD", 100, "creditcard"},
	{"name", "Prepared for ", []string{"Deborah Castillo", "Reyes"}, " today.", "PERSON_NAME", 91, "PERSON_NAME"},
	{"email", "Write to d.castillo@northgate", []string{"", "freight.com"}, " today.", "EMAIL", 100, "email"},
	{"dob", "Date of birth: ", []string{"1984", "07", "19"}, "", "DATE_OF_BIRTH", 90, "dob"},
}

func (v value1295) body() string {
	if v.name == "email" {
		return wp1274(`<w:r><w:t xml:space="preserve">Write to d.castillo@northgate</w:t>` + nb1295 +
			`<w:t xml:space="preserve">freight.com today.</w:t></w:r>`)
	}
	rest := append([]string(nil), v.pieces...)
	rest[0] = v.prefix + rest[0]
	rest[len(rest)-1] += v.suffix
	return wp1274(pieces1295(rest...))
}

func (v value1295) text() string {
	if v.name == "email" {
		return "Write to d.castillo@northgate-freight.com today."
	}
	return v.prefix + v.value() + v.suffix
}

func (v value1295) match() detector.Match {
	val := v.value()
	if v.name == "email" {
		val = "d.castillo@northgate-freight.com"
	}
	return match1274(val, v.typ, 1, v.score, v.valid)
}

func (v value1295) theValue() string { return v.match().Text }

func redactRow1295(t *testing.T, name string, parts [][2]string, matches []detector.Match, s redactors.RedactionStrategy) (string, *redactors.RedactionResult, error) {
	t.Helper()
	return redact1274(t, t.TempDir(), row1274{name: name, parts: parts, matches: matches}, s)
}

// TestAValueAcrossNonBreakingHyphensIsMaskedUnderEveryStrategy1295 is the issue's table: each value gets
// a copy under every strategy, the copy's text holds no piece of it and no element is left inside the
// masked value, and under the simple strategy the copy is exactly the text with the mask in the value's
// place.
func TestAValueAcrossNonBreakingHyphensIsMaskedUnderEveryStrategy1295(t *testing.T) {
	for _, v := range values1295 {
		for _, s := range strategies1274 {
			t.Run(v.name+"/"+s.String(), func(t *testing.T) {
				parts := docx1274(v.body(), "", false, "")
				out, res, err := redactRow1295(t, v.name+".docx", parts, []detector.Match{v.match()}, s)
				if err != nil || res == nil || !res.Success {
					t.Fatalf("no copy: err=%v res=%+v", err, res)
				}
				got := copyParts1274(t, out)["word/document.xml"]
				if strings.Contains(got, "noBreakHyphen") {
					t.Errorf("an element is left in the copy: %s", got)
				}
				text := copyText1274(t, out)
				val := v.theValue()
				if strings.Contains(text, val) {
					t.Errorf("the copy holds the value: %q", text)
				}
				// No piece of the value that a mask does not itself hold.
				for _, p := range v.pieces[:len(v.pieces)-1] {
					if len(p) >= 4 && s != redactors.RedactionSynthetic && strings.Contains(text, p) {
						t.Errorf("the copy holds the piece %q: %q", p, text)
					}
				}
				if s == redactors.RedactionSimple {
					want := strings.Replace(v.text(), val, res.RedactionMap[0].RedactedText, 1)
					if strings.TrimSpace(text) != want {
						t.Errorf("copy text = %q, want %q", text, want)
					}
				}
			})
		}
	}
}

// TestAValueAcrossNonBreakingHyphensInSeveralPlaces1295: the value in a header too, in separate runs of its
// own, once typed and once non-breaking in one part, and with an element that is not part of the value.
func TestAValueAcrossNonBreakingHyphensInSeveralPlaces1295(t *testing.T) {
	ssn := "498-62-7315"
	own := wp1274(wr1274("Employee SSN: 498", false) + `<w:r>` + nb1295 + `</w:r>` + wr1274("62", true) + `<w:r>` + nb1295 + `</w:r>` + wr1274("7315 on file.", true))
	typed := wp1274(wr1274("Typed SSN: "+ssn+" here.", false))
	mixed := wp1274(pieces1295("Mixed SSN: 498", "62", "7315 here."))
	decoy := wp1274(pieces1295("Co", "operate with ref 12", "34"))
	header := `<w:p>` + pieces1295("Header SSN: 498", "62", "7315") + `</w:p>`
	for _, s := range strategies1274 {
		t.Run(s.String(), func(t *testing.T) {
			parts := docx1274(own+typed+mixed+decoy, header, false, "")
			m := match1274(ssn, "SSN", 1, 100, "ssn")
			out, res, err := redactRow1295(t, "places.docx", parts, []detector.Match{m, m, m, m}, s)
			if err != nil || res == nil || !res.Success {
				t.Fatalf("no copy: err=%v res=%+v", err, res)
			}
			text := copyText1274(t, out)
			for _, gone := range []string{ssn, "498627315", "498", "62-"} {
				if s == redactors.RedactionSynthetic && gone != ssn && gone != "498627315" {
					continue
				}
				if strings.Contains(text, gone) {
					t.Errorf("the copy holds %q: %q", gone, text)
				}
			}
			parts2 := copyParts1274(t, out)
			// Only the decoy's two elements are left, and nothing else of the document changed.
			if n := strings.Count(parts2["word/document.xml"], "noBreakHyphen"); n != 2 {
				t.Errorf("%d elements left in the body, want the decoy's 2: %s", n, parts2["word/document.xml"])
			}
			if n := strings.Count(parts2["word/header1.xml"], "noBreakHyphen"); n != 0 {
				t.Errorf("%d elements left in the header, want 0", n)
			}
			if !strings.Contains(text, "Co") || !strings.Contains(text, "operate with ref 12") || !strings.Contains(text, "34") {
				t.Errorf("the decoy's text changed: %q", text)
			}
		})
	}
}

// TestAValueThatStartsOrEndsAtAnElement1295: the reported value begins or ends with the hyphen.
func TestAValueThatStartsOrEndsAtAnElement1295(t *testing.T) {
	for name, c := range map[string]struct {
		body, value string
	}{
		"starts": {wp1274(wr1274("Ref ", false) + `<w:r>` + nb1295 + `</w:r>` + wr1274("62", false) + `<w:r>` + nb1295 + `</w:r>` + wr1274("7315 end", false)), "-62-7315"},
		"ends":   {wp1274(wr1274("Ref 498", false) + `<w:r>` + nb1295 + `</w:r>` + wr1274("62", false) + `<w:r>` + nb1295 + `</w:r>` + wr1274(" end", false)), "498-62-"},
	} {
		for _, s := range strategies1274 {
			t.Run(name+"/"+s.String(), func(t *testing.T) {
				out, res, err := redactRow1295(t, name+".docx", docx1274(c.body, "", false, ""),
					[]detector.Match{match1274(c.value, "SSN", 1, 50, "ssn")}, s)
				if err != nil || res == nil || !res.Success {
					t.Fatalf("no copy: err=%v res=%+v", err, res)
				}
				if got := copyParts1274(t, out)["word/document.xml"]; strings.Contains(got, "noBreakHyphen") {
					t.Errorf("an element is left in the copy: %s", got)
				}
				if s == redactors.RedactionSimple {
					want := c.value + "|" + strings.TrimSpace(copyText1274(t, out))
					if text := strings.TrimSpace(copyText1274(t, out)); !strings.Contains(text, "[SSN-REDACTED]") || strings.Contains(text, "7315") {
						t.Errorf("the copy's text is %q (%s)", text, want)
					}
				}
			})
		}
	}
}

// TestPartSpansHoldTheElementAsOneByte1295 pins the view: the byte, its source bytes, no span without a
// filter, and nothing for a soft hyphen.
func TestPartSpansHoldTheElementAsOneByte1295(t *testing.T) {
	or := NewOfficeRedactor(nil, nil)
	accept := or.rewritableText(DocumentTypeDOCX)
	for name, c := range map[string]struct{ in, src string }{
		"empty":    {`<w:r><w:t>a</w:t><w:noBreakHyphen/><w:t>b</w:t></w:r>`, `<w:noBreakHyphen/>`},
		"end tag":  {`<w:r><w:t>a</w:t><w:noBreakHyphen></w:noBreakHyphen><w:t>b</w:t></w:r>`, `<w:noBreakHyphen></w:noBreakHyphen>`},
		"prefixed": {`<w:r><w:t>a</w:t><w:noBreakHyphen /><w:t>b</w:t></w:r>`, `<w:noBreakHyphen />`},
	} {
		t.Run(name, func(t *testing.T) {
			run, spans, ok := partSpans([]byte(c.in), accept)
			if !ok || run != "a-b" || len(spans) != 3 {
				t.Fatalf("run=%q spans=%d ok=%v, want a-b and 3 spans", run, len(spans), ok)
			}
			if !spans[1].sep || spans[0].sep || spans[2].sep {
				t.Errorf("sep flags = %v %v %v", spans[0].sep, spans[1].sep, spans[2].sep)
			}
			if got := c.in[spans[1].srcStart:spans[1].srcEnd]; got != c.src {
				t.Errorf("the element's bytes = %q, want %q", got, c.src)
			}
			at := 0
			for i, s := range spans {
				if s.runStart != at || s.runEnd <= s.runStart {
					t.Errorf("span %d is %d..%d, want it to start at %d", i, s.runStart, s.runEnd, at)
				}
				at = s.runEnd
			}
			plain, plainSpans, _ := partSpans([]byte(c.in), nil)
			if plain != "ab" || len(plainSpans) != 2 {
				t.Errorf("unfiltered view = %q (%d spans), want the character data only", plain, len(plainSpans))
			}
		})
	}
	run, _, _ := partSpans([]byte(`<w:r><w:t>a</w:t><w:softHyphen/><w:t>b</w:t></w:r>`), accept)
	if run != "ab" {
		t.Errorf("a soft hyphen gave %q, want nothing", run)
	}
	// Where text may not stand the element is not read: the reader writes it everywhere in a Word part, but
	// the redactor's view of a part it may not rewrite stays the filtered one.
	if run, _, _ := partSpans([]byte(`<a><b>x</b><w:noBreakHyphen/><b>y</b></a>`), or.rewritableText(DocumentTypeODF)); run != "" {
		t.Errorf("an OpenDocument view holds %q", run)
	}
}

// TestRemovingTheElementsLeavesTheRestOfThePartAsItWas1295 checks the whole result of the rewrite, not
// only the pieces that should be gone.
func TestRemovingTheElementsLeavesTheRestOfThePartAsItWas1295(t *testing.T) {
	in := `<w:p><w:r><w:rPr><w:b/></w:rPr><w:t xml:space="preserve">Hi 498</w:t><w:noBreakHyphen/><w:t>62</w:t><w:noBreakHyphen/><w:t>7315</w:t></w:r><w:r><w:noBreakHyphen/><w:t>x</w:t></w:r></w:p>`
	got, n := redactAcrossRuns([]byte(in), []string{"498-62-7315"}, map[string]string{"498-62-7315": "[M]"}, NewOfficeRedactor(nil, nil).rewritableText(DocumentTypeDOCX))
	want := `<w:p><w:r><w:rPr><w:b/></w:rPr><w:t xml:space="preserve">Hi [M]</w:t><w:t></w:t><w:t></w:t></w:r><w:r><w:noBreakHyphen/><w:t>x</w:t></w:r></w:p>`
	if n != 1 || string(got) != want {
		t.Errorf("n=%d\n got %s\nwant %s", n, got, want)
	}
}
