// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package execguard

import (
	"context"
	"fmt"
	"math/rand"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/detector"
)

// The placement of the normalized pass's matches on the original bytes (#1241). A value written twice
// on one line, once in ASCII and once with a character the normalization folds, is two findings, each on
// its own bytes; a value written after a rejected copy of its text is placed on its own bytes, not on the
// rejected copy. Values are synthetic: "ID-123-456" is the shape the probe below reports.

const (
	enDash = "\u2013"
	nbHyph = "\u2011"
	minus  = "\u2212"
	nbsp   = "\u00a0"
	zwsp   = "\u200b"
)

// spellingProbe reports every "ID-ddd-ddd" (or "ID ddd ddd") on a line that is a whole token: no
// letter, digit or '_' on either side. Options give it the behaviours of the real checks this pass has
// to handle:
//
//   - oncePerLine reports a value once per line, as PHONE drops a number whose digits it already
//     reported on the line;
//   - notAfterDash rejects a value written right after a '-', as PHONE rejects a number inside a
//     ticket id;
//   - label reports a value only when the line holds "member id:", as MEDICAL_ID reads its label;
//   - rightAfterLabel reports a value only when "id: " is written right before it;
//   - boostAfter, when set, scores a value written right after it 95 and any other 40, so two copies
//     of one value on a line carry different scores, as a check that reads a label beside the value;
//   - memberType reports the type PROBE_MEMBER on a line that holds "member id:" and PROBE elsewhere,
//     as a check that classifies a value by its label;
//   - states sets each match's columns to its own bytes on the line it was handed, as #1206's
//     detector.AtLineOffset does.
type spellingProbe struct {
	oncePerLine     bool
	notAfterDash    bool
	label           bool
	rightAfterLabel bool
	boostAfter      string
	memberType      bool
	states          bool
}

var spellingValue = regexp.MustCompile(`ID[- ]\d{3}[- ]\d{3}`)

func (p *spellingProbe) Validate(string) ([]detector.Match, error)             { return nil, nil }
func (p *spellingProbe) CalculateConfidence(string) (float64, map[string]bool) { return 0, nil }
func (p *spellingProbe) AnalyzeContext(string, detector.ContextInfo) float64   { return 0 }
func (p *spellingProbe) ValidateContent(content, path string) ([]detector.Match, error) {
	var out []detector.Match
	for i, line := range strings.Split(content, "\n") {
		if p.label && !strings.Contains(line, "member id:") {
			continue
		}
		reported := map[string]bool{}
		for _, loc := range spellingValue.FindAllStringIndex(line, -1) {
			s, e := loc[0], loc[1]
			if (s > 0 && isWordByte(line[s-1])) || (e < len(line) && isWordByte(line[e])) {
				continue
			}
			if p.notAfterDash && s > 0 && line[s-1] == '-' {
				continue
			}
			if p.rightAfterLabel && !strings.HasSuffix(line[:s], "id: ") {
				continue
			}
			text := line[s:e]
			if p.oncePerLine && reported[text] {
				continue
			}
			reported[text] = true
			m := detector.Match{Type: "PROBE", Text: text, LineNumber: i + 1, Confidence: 90,
				Filename: path, Context: detector.LineContext(line, s, e)}
			if p.boostAfter != "" {
				m.Confidence = 40
				if strings.HasSuffix(line[:s], p.boostAfter) {
					m.Confidence = 95
				}
			}
			if p.memberType && strings.Contains(line, "member id:") {
				m.Type = "PROBE_MEMBER"
			}
			if p.states {
				m.StartColumn, m.EndColumn = s+1, e+1
			}
			out = append(out, m)
		}
	}
	return out, nil
}

// found is one finding as these tests compare it: its line and its text, the original bytes.
type found struct {
	Line int
	Text string
}

func (f found) String() string { return fmt.Sprintf("%d:%q", f.Line, f.Text) }

func validate(t *testing.T, v detector.Validator, content string, reach *LineReach) []detector.Match {
	t.Helper()
	got, err := ValidateDocument(context.Background(), "PROBE", v, NewDocument(content), "doc.txt", reach)
	if err != nil {
		t.Fatalf("ValidateDocument: %v", err)
	}
	return got
}

func texts(ms []detector.Match) []found {
	out := make([]found, 0, len(ms))
	for _, m := range ms {
		out = append(out, found{m.LineNumber, m.Text})
	}
	return out
}

// Each fold class: the second spelling is its own finding, carrying its own bytes, and the first
// spelling stays the first pass's finding. Before #1241 the second was dropped as the first's duplicate.
func TestASecondSpellingOnTheLineIsItsOwnFinding(t *testing.T) {
	fw := func(s string) string {
		var b strings.Builder
		for _, r := range s {
			if r >= '0' && r <= '9' {
				r += '\uff10' - '0'
			}
			b.WriteRune(r)
		}
		return b.String()
	}
	for _, c := range []struct{ name, second string }{
		{"en dash", "ID" + enDash + "123" + enDash + "456"},
		{"non-breaking hyphen", "ID" + nbHyph + "123" + nbHyph + "456"},
		{"minus sign", "ID" + minus + "123" + minus + "456"},
		{"fullwidth digits", fw("ID-123-456")},
		{"zero-width space inside", "ID-12" + zwsp + "3-456"},
		{"no-break spaces", "ID" + nbsp + "123" + nbsp + "456"},
	} {
		for _, p := range []*spellingProbe{{}, {oncePerLine: true}, {states: true}, {oncePerLine: true, states: true}} {
			t.Run(fmt.Sprintf("%s/%+v", c.name, *p), func(t *testing.T) {
				first := "ID-123-456"
				if strings.Contains(c.name, "space") && !strings.Contains(c.name, "zero") {
					first = "ID 123 456"
				}
				line := "ref " + first + " and " + c.second + " end"
				got := texts(validate(t, p, line+"\n", nil))
				want := []found{{1, first}, {1, c.second}}
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("got %v, want %v: each spelling must be reported on its own bytes", got, want)
				}
			})
		}
	}
}

// The wrong-bytes form: the first copy of the text is glued to a digit, so the check rejects it, and the
// match the normalized pass returns is the second copy. It must be placed on the second copy's bytes;
// before #1241 it was placed on the rejected copy, whose bytes redaction then masked.
func TestAMatchIsPlacedOnItsOwnCopyNotAnEarlierRejectedOne(t *testing.T) {
	second := "ID" + enDash + "123" + enDash + "456"
	for _, c := range []struct {
		name  string
		probe *spellingProbe
		line  string
	}{
		{"a digit glued to the first copy", &spellingProbe{}, "ref 1ID-123-456 and " + second},
		{"the first copy inside a ticket id", &spellingProbe{notAfterDash: true}, "tkt ABC-ID-123-456 see " + second},
	} {
		for _, states := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/states=%v", c.name, states), func(t *testing.T) {
				p := *c.probe
				p.states = states
				got := validate(t, &p, c.line+"\n", nil)
				if want := []found{{1, second}}; !reflect.DeepEqual(texts(got), want) {
					t.Fatalf("got %v, want %v", texts(got), want)
				}
				// The column: stated, it is translated to the original line; searched, the convergence
				// finds the text, which occurs once.
				if states {
					at := strings.Index(c.line, second)
					if got[0].StartColumn != at+1 || got[0].EndColumn != at+len(second)+1 {
						t.Errorf("columns %d-%d, want %d-%d: the stated column must name the original bytes",
							got[0].StartColumn, got[0].EndColumn, at+1, at+len(second)+1)
					}
				} else if got[0].StartColumn != 0 {
					t.Errorf("column %d on a placed match; it must be left for AssignLineColumns", got[0].StartColumn)
				}
			})
		}
	}
}

// A spelling glued to another token is left alone, as the check left it: the first copy is the
// first pass's finding and nothing else is reported, whether the check reports a value once per line
// or not.
func TestAGluedSpellingIsNotReported(t *testing.T) {
	for _, p := range []*spellingProbe{{}, {oncePerLine: true}, {states: true}, {oncePerLine: true, states: true}} {
		t.Run(fmt.Sprintf("%+v", *p), func(t *testing.T) {
			line := "ref ID-123-456 and 1ID" + enDash + "123" + enDash + "456 end"
			if got, want := texts(validate(t, p, line+"\n", nil)), []found{{1, "ID-123-456"}}; !reflect.DeepEqual(got, want) {
				t.Fatalf("got %v, want %v", got, want)
			}
		})
	}
}

// A check that reports a value once per line returns one match for a line holding two or three
// spellings of it. Each spelling the normalization changed is reported once, so redaction can find its
// bytes; a repeated spelling is not reported again, since redaction masks every copy of a reported
// value's bytes. The copy carries the context windows of its own position.
func TestASpellingTheCheckDidNotReturnIsReportedOnce(t *testing.T) {
	en := "ID" + enDash + "123" + enDash + "456"
	nb := "ID" + nbHyph + "123" + nbHyph + "456"
	for _, states := range []bool{false, true} {
		p := &spellingProbe{oncePerLine: true, states: states}
		line := "call ID-123-456 or " + en + " or " + nb + " or " + en + " today"
		got := validate(t, p, line+"\n", nil)
		want := []found{{1, "ID-123-456"}, {1, en}, {1, nb}}
		if !reflect.DeepEqual(texts(got), want) {
			t.Fatalf("states=%v: got %v, want %v", states, texts(got), want)
		}
		norm := strings.NewReplacer(enDash, "-", nbHyph, "-").Replace(line)
		for _, m := range got[1:] {
			if m.StartColumn != 0 {
				t.Errorf("states=%v: the copy %q carries column %d; it is searched at the convergence", states, m.Text, m.StartColumn)
			}
			if m.Context.FullLine != line {
				t.Errorf("states=%v: the copy %q carries FullLine %q, want the original line", states, m.Text, m.Context.FullLine)
			}
			at := strings.Index(norm, "or ID-123-456 or ID-123-456") + 3 // the second spelling's copy
			if m.Text == nb {
				at += len("ID-123-456 or ")
			}
			want := detector.LineContext(norm, at, at+len("ID-123-456"))
			if m.Context.BeforeText != want.BeforeText || m.Context.AfterText != want.AfterText {
				t.Errorf("states=%v: the copy %q has windows %q|%q, want its own %q|%q", states, m.Text,
					m.Context.BeforeText, m.Context.AfterText, want.BeforeText, want.AfterText)
			}
		}
	}
}

// The three controls of #1241 keep what they reported before: the two spellings on two lines, the
// second spelling alone, and the ASCII spelling twice on one line in a document the pass runs on.
func TestTheControlsOfTheIssueAreUnchanged(t *testing.T) {
	en := "ID" + enDash + "123" + enDash + "456"
	for _, c := range []struct {
		name, content string
		want          []found
	}{
		{"two lines", "ID-123-456\n" + en + "\n", []found{{1, "ID-123-456"}, {2, en}}},
		{"second spelling alone", "see " + en + "\n", []found{{1, en}}},
		{"ASCII twice, pass triggered elsewhere", "ID-123-456 and ID-123-456\npages 10" + enDash + "12\n",
			[]found{{1, "ID-123-456"}, {1, "ID-123-456"}}},
	} {
		for _, p := range []*spellingProbe{{}, {states: true}} {
			if got := texts(validate(t, p, c.content, nil)); !reflect.DeepEqual(got, c.want) {
				t.Errorf("%s (%+v): got %v, want %v", c.name, *p, got, c.want)
			}
		}
	}
}

// A value whose bytes the normalization did not change, reported only because its label held a
// NO-BREAK SPACE (the class the _1114 golden cases pin), is still reported; and when an earlier copy of
// it is glued to another token, the walk places it on its own copy, not on the glued one.
func TestAnASCIIValueBehindANormalizedLabelIsPlacedOnItsOwnBytes(t *testing.T) {
	p := &spellingProbe{label: true}
	for _, c := range []struct{ name, line string }{
		{"alone", "member" + nbsp + "id: ID-123-456"},
		{"after a glued copy changed by the normalization", "ref xID-123-45\uff16 member" + nbsp + "id: ID-123-456"},
		{"after a glued ASCII copy", "ref xID-123-456 member" + nbsp + "id: ID-123-456"},
	} {
		// The label's NO-BREAK SPACE is not next to a digit, so a line below opens the pass, as in the
		// golden cases.
		got := validate(t, p, c.line+"\npages 10"+enDash+"12\n", nil)
		if want := []found{{1, "ID-123-456"}}; !reflect.DeepEqual(texts(got), want) {
			t.Errorf("%s: got %v, want %v", c.name, texts(got), want)
		}
	}
}

// A value followed by a character the normalization drops is the same bytes as the first pass's
// finding of it, not a second finding: the zero-width space after it is outside the value.
func TestADroppedCharacterAfterAValueDoesNotMakeASecondFinding(t *testing.T) {
	en := "ID" + enDash + "123" + enDash + "456"
	got := texts(validate(t, &spellingProbe{}, "ref ID-123-456"+zwsp+" and "+en+"\n", nil))
	if want := []found{{1, "ID-123-456"}, {1, en}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

// A first-pass finding is held to its own copy. With a stated column it is that copy; without, it is
// a copy of its bytes no word byte abuts, so a rejected earlier copy of the same bytes is not taken for
// it and the value the normalized pass sees there is not reported twice.
func TestAFirstPassFindingCoversItsOwnCopy(t *testing.T) {
	en := "ID" + enDash + "123" + enDash + "456"
	line := "x1ID-123-456 ID-123-456 and " + en
	for _, states := range []bool{false, true} {
		got := texts(validate(t, &spellingProbe{states: states}, line+"\n", nil))
		if want := []found{{1, "ID-123-456"}, {1, en}}; !reflect.DeepEqual(got, want) {
			t.Errorf("states=%v: got %v, want %v", states, got, want)
		}
	}
}

// A stated column is the copy the validator matched, where the walk can only guess: here the line holds
// the same spelling twice and the check reports the copy right after its label. Stated, the finding is
// at that copy's column; unstated, the walk takes the leftmost copy and leaves the column to the search,
// which the completeness sweep makes safe for redaction, since both copies are the same bytes.
func TestAStatedColumnIsTheCopyTheValidatorMatched(t *testing.T) {
	en := "ID" + enDash + "123" + enDash + "456"
	line := "ref " + en + " and member id: " + en
	labelled := strings.LastIndex(line, en)
	for _, c := range []struct {
		states  bool
		wantCol int
	}{{true, labelled + 1}, {false, 0}} {
		got := validate(t, &spellingProbe{rightAfterLabel: true, states: c.states}, line+"\n", nil)
		if len(got) != 1 || got[0].Text != en || got[0].StartColumn != c.wantCol {
			t.Errorf("states=%v: got %+v, want one finding of %q at column %d", c.states, texts(got), en, c.wantCol)
			continue
		}
		if c.states && got[0].EndColumn != labelled+len(en)+1 {
			t.Errorf("end column %d, want %d", got[0].EndColumn, labelled+len(en)+1)
		}
	}
}

// A stated column the line does not hold the text at is not trusted; the match is placed by the walk.
func TestAStatedColumnThatMissesItsTextIsNotUsed(t *testing.T) {
	en := "ID" + enDash + "123" + enDash + "456"
	line := "ref 1ID-123-456 and " + en
	ms := []detector.Match{{Type: "PROBE", Text: "ID-123-456", LineNumber: 1, StartColumn: 3, EndColumn: 13}}
	doc := NewDocument(line + "\n")
	in, ok := doc.secondPassInput(nil)
	if !ok {
		t.Fatal("nothing changed")
	}
	got, unplaced := placeSecondPass(ms, nil, doc.origLines, doc.normLines, in)
	if len(unplaced) != 0 || len(got) != 1 || got[0].Text != en || got[0].StartColumn != 0 {
		t.Fatalf("got %+v (unplaced %d), want the walk's placement on %q with no column", got, len(unplaced), en)
	}
}

// The copies the walk chooses are handed to the matches left to right, the order a validator reports
// them in, whatever order the walk ranked them in. Here the check scores each copy by the word before
// it: the en-dash copy after "SSN " scores 95 and the ASCII copy after "ref " 40, and the first pass
// already holds the ASCII copy, so the walk ranks that one first. The en-dash finding must carry what
// the validator found at the en-dash copy, its score and its context window. Handed out in rank order,
// it carried the other copy's score and a window that ends at the other copy, which also changes the
// finding's suppression hash.
func TestCopiesAreHandedToTheMatchesLeftToRight(t *testing.T) {
	en := "ID" + enDash + "123" + enDash + "456"
	line := "SSN " + en + " and ref ID-123-456"
	got := validate(t, &spellingProbe{boostAfter: "SSN "}, line+"\n", nil)
	if want := []found{{1, "ID-123-456"}, {1, en}}; !reflect.DeepEqual(texts(got), want) {
		t.Fatalf("got %v, want %v", texts(got), want)
	}
	if got[0].Confidence != 40 {
		t.Errorf("the first pass's finding of the ASCII copy scores %v, want 40", got[0].Confidence)
	}
	if m := got[1]; m.Confidence != 95 || m.Context.BeforeText != "SSN " {
		t.Errorf("the en-dash finding carries confidence %v and before-text %q, want 95 and %q: the match the "+
			"validator made at the other copy was handed to it", m.Confidence, m.Context.BeforeText, "SSN ")
	}
}

// A placed match is a duplicate only when a first-pass finding of the same type is on its bytes, as on
// main, whose duplicate key held the type. Here the check classifies a value by its label: the first
// pass cannot read "member<NBSP>id:" and reports PROBE, the normalized pass reads it and reports
// PROBE_MEMBER on the same bytes. That is a second finding, of another type, walked and stated alike.
func TestAFindingOfAnotherTypeOnTheSameBytesIsNotADuplicate(t *testing.T) {
	content := "member" + nbsp + "id: ID-123-456\npages 10" + enDash + "12\n"
	for _, states := range []bool{false, true} {
		var got []string
		for _, m := range validate(t, &spellingProbe{memberType: true, states: states}, content, nil) {
			got = append(got, fmt.Sprintf("%s %d:%s", m.Type, m.LineNumber, m.Text))
		}
		if want := []string{"PROBE 1:ID-123-456", "PROBE_MEMBER 1:ID-123-456"}; !reflect.DeepEqual(got, want) {
			t.Errorf("states=%v: got %q, want %q: a PROBE finding on the bytes made the PROBE_MEMBER match "+
				"its duplicate", states, got, want)
		}
	}
}

// GATE 1: nothing is placed on bytes that do not fold back to the matched text. The placement is handed a
// normalized line that is not the normalization of its original line, so the bytes behind the match's copy
// hold another value. The match is left unplaced; placed, its finding would name ID-999-999, which no
// validator matched, and redaction would mask those bytes and leave the value. Walked and stated alike.
func TestNothingIsPlacedOnBytesThatDoNotFoldToTheText(t *testing.T) {
	origLines := []string{"ref ID-999-999 end"}
	normLines := []string{"ref ID-123-456 end"}
	for _, states := range []bool{false, true} {
		m := detector.Match{Type: "PROBE", Text: "ID-123-456", LineNumber: 1}
		if states {
			m.StartColumn, m.EndColumn = 5, 15
		}
		placed, unplaced := placeSecondPass([]detector.Match{m}, nil, origLines, normLines, &scopedCopy{text: normLines[0]})
		if len(placed) != 0 || len(unplaced) != 1 {
			t.Errorf("states=%v: placed %v, %d unplaced; want nothing placed on %q and the match returned as "+
				"unplaced", states, texts(placed), len(unplaced), origLines[0][4:14])
		}
	}
}

// The case gate 1 exists for in real input: content holding invalid UTF-8, which pkg/scan.ScanText hands
// to the scan unchanged. The document's normalization writes U+FFFD, three bytes, for the invalid byte,
// while the line, which holds no character the normalization changes, keeps an identity offset table, so
// the copy after the byte maps to bytes two places to the right. They do not fold back and nothing is
// placed on them: the first pass's finding of the value is the one finding. Without the gate the pass
// reported a second finding, "-123-456 e", bytes no validator matched.
func TestAnInvalidByteBeforeAValueDoesNotShiftItsFinding(t *testing.T) {
	content := "\xffref ID-123-456 end\npages 10" + enDash + "12\n"
	for _, states := range []bool{false, true} {
		got := texts(validate(t, &spellingProbe{states: states}, content, nil))
		if want := []found{{1, "ID-123-456"}}; !reflect.DeepEqual(got, want) {
			t.Errorf("states=%v: got %v, want %v", states, got, want)
		}
	}
}

// A match whose text is on no copy of its line names no bytes. It is the first pass's duplicate when the
// first pass reported the same folded text on the line, the rule this pass has always applied, and is
// otherwise returned as unplaced. More matches than copies are duplicates: every copy is placed.
func TestUnplacedMatches(t *testing.T) {
	line := "ref ID" + enDash + "123" + enDash + "456"
	doc := NewDocument(line + "\n")
	in, ok := doc.secondPassInput(nil)
	if !ok {
		t.Fatal("nothing changed")
	}
	summary := detector.Match{Type: "PROBE", Text: "2 values: ID-123-456, ID-999-999", LineNumber: 1}
	same := detector.Match{Type: "PROBE", Text: "ID-123-456", LineNumber: 1}
	for _, c := range []struct {
		name         string
		found, first []detector.Match
		wantOut      int
		wantUnplaced int
	}{
		{"a rendered summary", []detector.Match{summary}, nil, 0, 1},
		{"a rendered summary the first pass reported", []detector.Match{summary},
			[]detector.Match{{Type: "PROBE", Text: summary.Text, LineNumber: 1}}, 0, 0},
		{"two matches, one copy", []detector.Match{same, same}, nil, 1, 0},
	} {
		got, unplaced := placeSecondPass(append([]detector.Match(nil), c.found...), c.first, doc.origLines, doc.normLines, in)
		if len(got) != c.wantOut || len(unplaced) != c.wantUnplaced {
			t.Errorf("%s: %d findings, %d unplaced; want %d and %d", c.name, len(got), len(unplaced), c.wantOut, c.wantUnplaced)
		}
	}
}

// The line-scoped pass places matches exactly as the whole-document pass does: placement reads only the
// match's own line and the first-pass findings on it.
func TestPlacementIsTheSameWithALineScope(t *testing.T) {
	en := "ID" + enDash + "123" + enDash + "456"
	lines := prose(300)
	lines[100] = "ref ID-123-456 and " + en
	lines[200] = "tkt ABC-ID-123-456 see " + en + " or ID" + nbHyph + "123" + nbHyph + "456"
	content := strings.Join(lines, "\n") + "\n"
	for _, p := range []*spellingProbe{{}, {oncePerLine: true}, {notAfterDash: true}, {oncePerLine: true, notAfterDash: true, states: true}} {
		whole := texts(validate(t, p, content, nil))
		scoped := texts(validate(t, p, content, &LineReach{}))
		if !reflect.DeepEqual(whole, scoped) {
			t.Errorf("%+v: whole document %v, line-scoped %v", *p, whole, scoped)
		}
		if len(whole) < 3 {
			t.Errorf("%+v: only %v; the fixture expects every spelling on line 101 and at least one on 201", *p, whole)
		}
	}
}

// occurrencesOf walks a dense line once and a sparse one once per text; the two must agree on every
// input, including texts that overlap themselves and one another.
func TestOccurrencesOfBothStrategiesAgree(t *testing.T) {
	r := rand.New(rand.NewSource(1241))
	alphabet := "ab-1"
	for round := 0; round < 300; round++ {
		var b strings.Builder
		for b.Len() < 1024+r.Intn(2048) {
			b.WriteByte(alphabet[r.Intn(len(alphabet))])
		}
		line := b.String()
		set := map[string]bool{}
		for target := occurrenceIndexMinTexts + r.Intn(64); len(set) < target; {
			n := 1 + r.Intn(5)
			at := r.Intn(len(line) - n)
			set[line[at:at+n]] = true
		}
		var ts []string
		for s := range set {
			ts = append(ts, s)
		}
		want := map[string][]int{}
		for _, s := range ts {
			for from := 0; from+len(s) <= len(line); {
				i := strings.Index(line[from:], s)
				if i < 0 {
					break
				}
				want[s] = append(want[s], from+i)
				from += i + len(s)
			}
		}
		lengths, sum := map[int]bool{}, 0
		for _, s := range ts {
			if !lengths[len(s)] {
				lengths[len(s)] = true
				sum += len(s)
			}
		}
		if !indexPays(len(line), len(ts), sum) {
			t.Fatalf("round %d: the fixture does not reach the indexed walk", round)
		}
		got := occurrencesOf(line, ts)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("round %d: the indexed walk disagrees with one walk per text", round)
		}
	}
}

// A dense line is walked once. With thousands of distinct values on one line, one walk per value is
// quadratic in the line (main took 12.3 s on one line of 8,000 values written with en dashes, 4x per
// doubling); the indexed walk is one pass with one candidate per distinct length. Checked on the cost
// estimate rather than timed, and on the answer.
func TestADenseLineIsWalkedOnce(t *testing.T) {
	var vals []string
	var b strings.Builder
	for i := 0; i < 4000; i++ {
		v := fmt.Sprintf("ID-%03d-%03d", i/1000, i%1000)
		vals = append(vals, v)
		fmt.Fprintf(&b, "%s, ", v)
	}
	line := b.String()
	if !indexPays(len(line), len(vals), len(vals[0])) {
		t.Fatalf("%d distinct values of one length on a %d-byte line are walked one by one", len(vals), len(line))
	}
	for _, c := range []struct{ line, texts int }{{900, 4000}, {1 << 20, 10}, {1 << 20, 63}} {
		if indexPays(c.line, c.texts, 10) {
			t.Errorf("a %d-byte line with %d texts takes the indexed walk; below the floors it must not", c.line, c.texts)
		}
	}
	occ := occurrencesOf(line, vals)
	for _, v := range vals {
		if len(occ[v]) != 1 {
			t.Fatalf("%s occurs %d times, want 1", v, len(occ[v]))
		}
	}
}
