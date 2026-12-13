// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package textextractofficetextlib

import (
	"strings"
	"testing"
)

// #1293: a paragraph's tab-stop list (w:tabs and the w:tab entries inside it) is layout, not tab
// characters. Only a w:tab outside w:tabs and a w:ptab are tabs.

const oneStop = `<w:pPr><w:tabs><w:tab w:val="left" w:pos="1305"/></w:tabs></w:pPr>`

func TestTabStopListIsNotTabCharacters(t *testing.T) {
	for name, ppr := range map[string]string{
		"one stop":   oneStop,
		"two stops":  `<w:pPr><w:tabs><w:tab w:val="left" w:pos="1305"/><w:tab w:val="clear" w:pos="2000"/></w:tabs></w:pPr>`,
		"empty list": `<w:pPr><w:tabs/></w:pPr>`,
		"no list":    ``,
	} {
		t.Run(name, func(t *testing.T) {
			text := readDocx(t, `<w:p>`+run("Intro line.")+`</w:p><w:p>`+ppr+run("Serial number: 150604013")+`</w:p>`)
			if got, want := lineList(text), []string{"Intro line.", "Serial number: 150604013"}; strings.Join(got, "|") != strings.Join(want, "|") {
				t.Errorf("lines = %q, want %q", got, want)
			}
		})
	}
}

func TestATabCharacterNextToATabStopListIsStillATab(t *testing.T) {
	text := readDocx(t, `<w:p>`+oneStop+run("Employee SSN:")+`<w:r><w:tab/></w:r>`+run("234-56-7801")+`</w:p>`+
		`<w:p><w:pPr><w:tabs><w:tab w:val="left" w:pos="1"/></w:tabs></w:pPr><w:r><w:tab/></w:r>`+run("x")+`</w:p>`)
	if got, want := lineList(text), []string{"Employee SSN:\t234-56-7801", "\tx"}; strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("lines = %q, want %q", got, want)
	}
}

func TestTabStopListInAHeaderIsNotTabCharacters(t *testing.T) {
	hdr := xmlDecl + `<w:hdr ` + wordNS + `><w:p>` + run("Top.") + `</w:p><w:p>` + oneStop + run("Serial number: 150604013") + `</w:p></w:hdr>`
	p := writeZip(t, t.TempDir(), "h.docx", []part{
		{"word/document.xml", wordDoc(`<w:p>` + run("Body") + `</w:p>`)}, {"word/header1.xml", hdr},
	})
	tc, err := ExtractText(p)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := lineList(tc.Text), []string{"--- HEADER ---", "Top.", "Serial number: 150604013", "Body"}; strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("lines = %q, want %q", got, want)
	}
}

func TestTabStopListIsDroppedByTheFilterAndNothingElse(t *testing.T) {
	in := `<w:p><w:pPr><w:tabs><w:tab w:pos="1"/></w:tabs></w:pPr><w:r><w:tab/><w:t>a</w:t></w:r></w:p>`
	if got, want := keepWordText(in), `<w:p><w:pPr></w:pPr><w:r><w:tab/><w:t>a</w:t></w:r></w:p>`; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	// An unclosed list drops its own tags only: no text is lost.
	if got := keepWordText(`<w:tabs><w:tab/><w:r><w:t>a</w:t></w:r>`); got != `<w:r><w:t>a</w:t></w:r>` {
		t.Errorf("got %q", got)
	}
}

// An empty list (<w:tabs/>) opens nothing: a tab character after it, in the same paragraph or a later
// one, is still a tab.
func TestAnEmptyTabStopListDoesNotSwallowTheTabsAfterIt(t *testing.T) {
	text := readDocx(t, `<w:p><w:pPr><w:tabs/></w:pPr>`+run("Employee SSN:")+`<w:r><w:tab/></w:r>`+run("234-56-7801")+`</w:p>`+
		`<w:p>`+run("Card:")+`<w:r><w:tab/></w:r>`+run("x")+`</w:p>`)
	if got, want := lineList(text), []string{"Employee SSN:\t234-56-7801", "Card:\tx"}; strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("lines = %q, want %q", got, want)
	}
}
