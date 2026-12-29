// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package textextractofficetextlib

import (
	"strings"
	"testing"
)

// #1295: a non-breaking hyphen (w:noBreakHyphen) is an empty element between two pieces of text. The
// reader writes a hyphen where it stands, so a value written with them is read as it is typed.
// w:softHyphen stays nothing.

const nbh = `<w:noBreakHyphen/>`

func piece(s string) string { return `<w:t xml:space="preserve">` + s + `</w:t>` }

func TestANonBreakingHyphenIsReadAsAHyphen(t *testing.T) {
	for name, body := range map[string]string{
		"one run, the elements between its pieces": `<w:p><w:r>` + piece("Employee SSN: 498") + nbh + piece("62") + nbh + piece("7315 on file.") + `</w:r></w:p>`,
		"each element in a run of its own": `<w:p><w:r>` + piece("Employee SSN: 498") + `</w:r><w:r>` + nbh + `</w:r><w:r>` + piece("62") +
			`</w:r><w:r>` + nbh + `</w:r><w:r>` + piece("7315 on file.") + `</w:r></w:p>`,
		"written with an end tag": `<w:p><w:r>` + piece("Employee SSN: 498") + `<w:noBreakHyphen></w:noBreakHyphen>` + piece("62") +
			`<w:noBreakHyphen></w:noBreakHyphen>` + piece("7315 on file.") + `</w:r></w:p>`,
		"typed, for comparison": `<w:p><w:r>` + piece("Employee SSN: 498-62-7315 on file.") + `</w:r></w:p>`,
	} {
		t.Run(name, func(t *testing.T) {
			text := readDocx(t, body)
			if got, want := lineList(text), []string{"Employee SSN: 498-62-7315 on file."}; strings.Join(got, "|") != strings.Join(want, "|") {
				t.Errorf("lines = %q, want %q", got, want)
			}
		})
	}
}

func TestANonBreakingHyphenAtTheEdgesOfALine(t *testing.T) {
	text := readDocx(t, `<w:p><w:r>`+nbh+piece("1234")+`</w:r></w:p><w:p><w:r>`+piece("4539")+nbh+`</w:r></w:p>`)
	if got, want := lineList(text), []string{"-1234", "4539-"}; strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("lines = %q, want %q", got, want)
	}
}

func TestASoftHyphenIsStillNothing(t *testing.T) {
	text := readDocx(t, `<w:p><w:r>`+piece("Deborah Casti")+`<w:softHyphen/>`+piece("llo-Reyes")+`</w:r></w:p>`)
	if got, want := lineList(text), []string{"Deborah Castillo-Reyes"}; strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("lines = %q, want %q", got, want)
	}
}

func TestANonBreakingHyphenSitsInTheRightPlaceBesideOtherElements(t *testing.T) {
	// After a line break it starts the next line; after a drawing it is separated from the text before
	// it as a word is.
	text := readDocx(t, `<w:p><w:r>`+piece("ref")+`<w:br/>`+nbh+piece("7")+`</w:r></w:p>`)
	if got, want := lineList(text), []string{"ref", "-7"}; strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("after a break: lines = %q, want %q", got, want)
	}
	text = readDocx(t, `<w:p>`+run("ref")+inlinePicture+`<w:r>`+nbh+`</w:r>`+run("7")+`</w:p>`)
	if got, want := lineList(text), []string{"ref -7"}; strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("after a drawing: lines = %q, want %q", got, want)
	}
}

func TestKeepWordTextWritesTheHyphenOutsideTheTextElementsOnly(t *testing.T) {
	if got, want := keepWordText(`<w:t>a</w:t><w:noBreakHyphen/><w:t>b</w:t>`), `<w:t>a</w:t><w:noBreakHyphen/>-<w:t>b</w:t>`; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	// An end tag is not a second hyphen.
	if got := keepWordText(`<w:t>a</w:t><w:noBreakHyphen></w:noBreakHyphen><w:t>b</w:t>`); strings.Count(got, "-") != 1 {
		t.Errorf("an element with an end tag gave %q, want one hyphen", got)
	}
	// Inside a text element it is part of the text, as a break is.
	if got, want := keepWordText(`<w:t>a<w:noBreakHyphen/>b</w:t>`), `<w:t>a<w:noBreakHyphen/>b</w:t>`; got != want {
		t.Errorf("inside a text element: got %q, want %q", got, want)
	}
}
