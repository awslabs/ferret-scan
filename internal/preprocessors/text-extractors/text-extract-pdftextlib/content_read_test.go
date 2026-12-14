// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package textextractpdftextlib

import (
	"bytes"
	"compress/zlib"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ledongthuc/pdf"
)

// The tests of content_read.go and of the bounds of the page walk. Every file is written here, in
// memory; none is kept in the repository.

// pdfObjects writes a PDF whose objects are bodies, numbered from 1, with object 1 its catalog.
func pdfObjects(bodies ...string) []byte {
	var buf bytes.Buffer
	offsets := make([]int, 0, len(bodies))
	buf.WriteString("%PDF-1.4\n")
	for i, body := range bodies {
		offsets = append(offsets, buf.Len())
		fmt.Fprintf(&buf, "%d 0 obj\n%s\nendobj\n", i+1, body)
	}
	xref := buf.Len()
	fmt.Fprintf(&buf, "xref\n0 %d\n0000000000 65535 f \n", len(bodies)+1)
	for _, off := range offsets {
		fmt.Fprintf(&buf, "%010d 00000 n \n", off)
	}
	fmt.Fprintf(&buf, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(bodies)+1, xref)
	return buf.Bytes()
}

// streamBody is a stream object's body holding data, Flate-compressed when flate is true.
func streamBody(data string, flate bool) string {
	if !flate {
		return fmt.Sprintf("<< /Length %d >>\nstream\n%s\nendstream", len(data), data)
	}
	var z bytes.Buffer
	w := zlib.NewWriter(&z)
	w.Write([]byte(data))
	w.Close()
	return fmt.Sprintf("<< /Length %d /Filter /FlateDecode >>\nstream\n%s\nendstream", z.Len(), z.String())
}

// pagesPDF is a one-page PDF whose /Contents is the array of the given streams, with the font /F1
// and, when fontBody is not empty, the font /F2 whose dictionary is fontBody (object 5 and up are
// the streams, then any extra objects; fontBody may refer to them).
func pagesPDF(fontBody string, flate bool, streams []string, extra ...string) []byte {
	var refs []string
	for i := range streams {
		refs = append(refs, fmt.Sprintf("%d 0 R", 5+i))
	}
	fonts := "/F1 4 0 R"
	if fontBody != "" {
		fonts += fmt.Sprintf(" /F2 %d 0 R", 5+len(streams)+len(extra))
	}
	bodies := []string{
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << " + fonts +
			" >> >> /Contents [" + strings.Join(refs, " ") + "] >>",
		"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
	}
	for _, s := range streams {
		bodies = append(bodies, streamBody(s, flate))
	}
	bodies = append(bodies, extra...)
	if fontBody != "" {
		bodies = append(bodies, fontBody)
	}
	return pdfObjects(bodies...)
}

// walkWithin walks p in a goroutine of its own and fails the test when the walk has not ended
// within limit, so that a regression is a failed test.
func walkWithin(t *testing.T, p pdf.Page, limit time.Duration) (string, error) {
	t.Helper()
	type result struct {
		text string
		err  error
	}
	done := make(chan result, 1)
	go func() {
		text, err := walkPageText(p, true)
		done <- result{text, err}
	}()
	select {
	case r := <-done:
		return r.text, r.err
	case <-time.After(limit):
		t.Fatalf("the walk did not end within %v", limit)
		return "", nil
	}
}

// wantNotRead fails the test unless err reports the page as not read, for the reason given.
func wantNotRead(t *testing.T, text string, err error, reason string) {
	t.Helper()
	if !errors.Is(err, errReadLimit) || !strings.Contains(err.Error(), reason) {
		t.Fatalf("error %v; want the page reported as not read: %s", err, reason)
	}
	if text != "" {
		t.Errorf("text %q returned for a page that was not read; want none", text)
	}
}

// TestContentDividedInsideAnArrayIsRead: the standard lets a page divide its content between the
// streams of a /Contents array at any token (ISO 32000-1 7.8.2), inside a TJ array included. Such a
// page is read as one stream, with its text.
func TestContentDividedInsideAnArrayIsRead(t *testing.T) {
	for _, flate := range []bool{false, true} {
		streams := []string{"BT /F1 11 Tf 72 700 Td [(Employee) -333", "(record)] TJ 0 -16 Td [", "(on) -333 (file)] TJ ET"}
		p := firstPage(t, pagesPDF("", flate, streams))
		got, err := walkWithin(t, p, 20*time.Second)
		if err != nil || got != "\nEmployee record\non file" {
			t.Errorf("flate %v: %q, error %v; want %q", flate, got, err, "\nEmployee record\non file")
		}
	}
}

// TestStringDividedBetweenStreamsIsReadWhole: a literal or hex string that one stream of /Contents
// leaves open goes on in the next stream with nothing between its two parts, as poppler reads it,
// so the value it holds is read as one. The standard allows a division only between tokens; the
// library ended the string with its stream and failed the page on the rest of it.
func TestStringDividedBetweenStreamsIsReadWhole(t *testing.T) {
	half := len(testSSN) - 4
	for _, c := range []struct {
		name    string
		streams []string
		want    string
	}{
		{"a literal string", []string{"BT /F1 11 Tf (Employee SSN " + testSSN[:half], testSSN[half:] + " on file) Tj ET"},
			"\nEmployee SSN " + testSSN + " on file"},
		{"right after its parenthesis", []string{"BT /F1 11 Tf (", "Employee SSN " + testSSN + ") Tj ET"},
			"\nEmployee SSN " + testSSN},
		{"inside an escape", []string{"BT /F1 11 Tf (a\\", ")b) Tj ET"}, "\na)b"},
		{"inside an octal escape", []string{"BT /F1 11 Tf (a\\10", "1b) Tj ET"}, "\naAb"},
		{"over three streams", []string{"BT /F1 11 Tf (Emp", "loyee ", "record) Tj ET"}, "\nEmployee record"},
		{"with an empty stream between", []string{"BT /F1 11 Tf (Emp", "", "loyee) Tj ET"}, "\nEmployee"},
		{"a hex string", []string{"BT /F1 11 Tf <456D706C", "6F796565> Tj ET"}, "\nEmployee"},
		{"a hex string after its angle bracket", []string{"BT /F1 11 Tf <", "456D706C6F796565> Tj ET"}, "\nEmployee"},
	} {
		t.Run(c.name, func(t *testing.T) {
			for _, flate := range []bool{false, true} {
				got, err := walkWithin(t, firstPage(t, pagesPDF("", flate, c.streams)), 20*time.Second)
				if err != nil || got != c.want {
					t.Errorf("flate %v: %q, error %v; want %q", flate, got, err, c.want)
				}
			}
		})
	}
}

// TestOtherTokensEndWithTheirStream: a name, a number, an operator or a comment at the end of one
// stream ends there, as poppler, pdf.js, MuPDF and PDFium read it, and as the library read it when
// it read each stream by itself: the text below is the library's at 5959a402. A name divided
// between two streams leaves Tf with three operands, which fails the page as it did there.
func TestOtherTokensEndWithTheirStream(t *testing.T) {
	for _, c := range []struct {
		name    string
		streams []string
		want    string
		fails   bool
	}{
		{"a number", []string{"BT /F1 11 Tf (a) Tj 0 -1", "6 Td (b) Tj ET"}, "\nab", false},
		{"an operator", []string{"BT /F1 11 Tf (a) T", "j (b) Tj ET"}, "\nb", false},
		{"a name", []string{"BT /F", "1 11 Tf (a) Tj ET"}, "", true},
		{"a comment", []string{"BT /F1 11 Tf (a) Tj % to the end of the stream", "(b) Tj ET"}, "\nab", false},
		{"an operator after a string", []string{"BT /F1 11 Tf (a) Tj", "ET BT (b) Tj ET"}, "\na\nb", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, err := walkWithin(t, firstPage(t, pagesPDF("", false, c.streams)), 20*time.Second)
			if (err != nil) != c.fails || got != c.want {
				t.Errorf("%q, error %v; want %q, failing %v", got, err, c.want, c.fails)
			}
		})
	}
}

// TestContentEndingInsideAnArrayIsNotRead: content that ends inside an array is a page that could
// not be read, and none of its text is returned.
func TestContentEndingInsideAnArrayIsNotRead(t *testing.T) {
	for _, ops := range []string{
		"BT /F1 11 Tf (before) Tj [(Employee) -333 (record)",
		"BT /F1 11 Tf (before) Tj << /A 1 /B [1 2 3",
		"BT /F1 11 Tf (before) Tj [",
	} {
		p := firstPage(t, buildSinglePagePDF(ops))
		got, err := walkWithin(t, p, 20*time.Second)
		wantNotRead(t, got, err, "ends inside an array")
	}
}

// TestContentEndingInsideAHexStringIsNotRead: the same for a hex string.
func TestContentEndingInsideAHexStringIsNotRead(t *testing.T) {
	for _, ops := range []string{"BT /F1 11 Tf (before) Tj <4142", "BT /F1 11 Tf (before) Tj <41 ", "BT /F1 11 Tf <"} {
		p := firstPage(t, buildSinglePagePDF(ops))
		got, err := walkWithin(t, p, 20*time.Second)
		wantNotRead(t, got, err, "ends inside a hex string")
	}
}

// TestContentEndingInsideADictionaryOrAStringIsRead: a dictionary or a literal string still open at
// the end of the content ends there, as in the library; the text before it is the library's.
func TestContentEndingInsideADictionaryOrAStringIsRead(t *testing.T) {
	for _, ops := range []string{"BT /F1 11 Tf (before) Tj /P << /MCID 3", "BT /F1 11 Tf (before) Tj (after"} {
		p := firstPage(t, buildSinglePagePDF(ops))
		got, err := walkWithin(t, p, 20*time.Second)
		want, wantErr := p.GetPlainText(nil)
		if err != nil || wantErr != nil || got != want {
			t.Errorf("%q: walk %q (%v), GetPlainText %q (%v)", ops, got, err, want, wantErr)
		}
	}
}

// TestValuesNestedPastTheLimitAreSkipped: an array or a dictionary nested deeper than maxNesting
// is skipped and the page is read on, with the text the library gives it: a value nested in
// another holds no text the walk shows.
func TestValuesNestedPastTheLimitAreSkipped(t *testing.T) {
	dicts := func(depth int) string {
		return "BT /F1 11 Tf /P " + strings.Repeat("<< /A ", depth) + "1 " + strings.Repeat(">> ", depth) + "BDC (b) Tj EMC ET"
	}
	arrays := func(depth int) string {
		return "BT /F1 11 Tf (a) Tj " + strings.Repeat("[", depth) + "(x)" + strings.Repeat("]", depth) + " TJ (b) Tj ET"
	}
	for _, depth := range []int{maxNesting, maxNesting + 1, 100 * maxNesting} {
		got, err := walkWithin(t, firstPage(t, buildSinglePagePDF(dicts(depth))), 20*time.Second)
		if err != nil || got != "\nb" {
			t.Errorf("dictionaries nested %d deep: %q, error %v; want %q", depth, got, err, "\nb")
		}
		got, err = walkWithin(t, firstPage(t, buildSinglePagePDF(arrays(depth))), 20*time.Second)
		if err != nil || got != "\nab" {
			t.Errorf("arrays nested %d deep: %q, error %v; want %q", depth, got, err, "\nab")
		}
	}
	// A value nested past the limit and never closed is one the read does not finish.
	got, err := walkWithin(t, firstPage(t, buildSinglePagePDF("BT /F1 11 Tf (a) Tj "+strings.Repeat("[", maxNesting+5))), 20*time.Second)
	wantNotRead(t, got, err, "ends inside an array")
}

// TestNestingPastTheLimitIsNotBuilt: the operand that holds a value nested past maxNesting holds
// null at that depth, and nothing below it.
func TestNestingPastTheLimitIsNotBuilt(t *testing.T) {
	depthOf := func(v interface{}) int {
		d := 0
		for {
			a, ok := v.(cArray)
			if !ok || len(a) == 0 {
				return d
			}
			d, v = d+1, a[0]
		}
	}
	for _, c := range []struct{ nested, want int }{{maxNesting, maxNesting}, {maxNesting + 1, maxNesting}, {10 * maxNesting, maxNesting}} {
		var got int
		src := strings.Repeat("[", c.nested) + "1" + strings.Repeat("]", c.nested) + " op"
		interpretContent(strings.NewReader(src), maxContentBytes, func(args []value, op string) {
			if op == "op" {
				got = depthOf(args[0].v)
			}
		})
		if got != c.want {
			t.Errorf("%d nested arrays: the operand is built %d deep; want %d", c.nested, got, c.want)
		}
	}
}

// TestContentLargerThanTheLimitIsNotRead: content that decodes to more than maxContentBytes is a
// page that could not be read, and content at the limit is read. The stream is a few kilobytes in
// the file.
func TestContentLargerThanTheLimitIsNotRead(t *testing.T) {
	text := "BT /F1 11 Tf (before) Tj ET\n"
	big := strings.Repeat(" ", maxContentBytes+1-len(text)) + text
	got, err := walkWithin(t, firstPage(t, pagesPDF("", true, []string{big})), 60*time.Second)
	wantNotRead(t, got, err, "bytes of content")

	atLimit := strings.Repeat(" ", maxContentBytes-len(text)) + text
	got, err = walkWithin(t, firstPage(t, pagesPDF("", true, []string{atLimit})), 60*time.Second)
	if err != nil || got != "\nbefore" {
		t.Errorf("content at the limit: %q, error %v", got, err)
	}
}

// TestManyValuesHeldIsNotRead: more than maxHeldValues operands, or array elements, before one
// operator is a page that could not be read.
func TestManyValuesHeldIsNotRead(t *testing.T) {
	for _, ops := range []string{
		"BT /F1 11 Tf (before) Tj " + strings.Repeat("1 ", maxHeldValues+1) + "Td ET",
		"BT /F1 11 Tf (before) Tj [" + strings.Repeat("1 ", maxHeldValues+1) + "] TJ ET",
	} {
		got, err := walkWithin(t, firstPage(t, pagesPDF("", true, []string{ops})), 60*time.Second)
		wantNotRead(t, got, err, "values held")
	}
	ok := "BT /F1 11 Tf [" + strings.Repeat("(a) ", maxHeldValues-1) + "] TJ ET"
	got, err := walkWithin(t, firstPage(t, pagesPDF("", true, []string{ok})), 60*time.Second)
	if err != nil || len(got) != 1+maxHeldValues-1 {
		t.Errorf("values under the limit: %d bytes, error %v", len(got), err)
	}
}

// TestPageTextLargerThanItsLimitIsNotRead: a page that writes more text than it may is a page
// that could not be read, and a page that writes as much as it may is read.
func TestPageTextLargerThanItsLimitIsNotRead(t *testing.T) {
	const limit = 1 << 20
	line := "(" + strings.Repeat("a", 1<<10) + ") Tj\n"
	at := "BT /F1 11 Tf " + strings.Repeat(line, limit>>10-1) + "(" + strings.Repeat("b", 1<<10-1) + ") Tj ET"
	got, err := walkPage(firstPage(t, pagesPDF("", true, []string{at})), true, limit)
	if err != nil || len(got) != limit {
		t.Errorf("text at the limit: %d bytes, error %v; want %d bytes", len(got), err, limit)
	}
	past := "BT /F1 11 Tf " + strings.Repeat(line, limit>>10) + "(c) Tj ET"
	got, err = walkPage(firstPage(t, pagesPDF("", true, []string{past})), true, limit)
	wantNotRead(t, got, err, "bytes of text")
}

// textPagesPDF is a PDF of n pages, each size letters in strings of 64 KiB.
func textPagesPDF(n, size int) []byte {
	bodies := []string{"<< /Type /Catalog /Pages 2 0 R >>", "", "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"}
	var kids []string
	for i := 0; i < n; i++ {
		letter := string(rune('a' + i))
		var b strings.Builder
		b.WriteString("BT /F1 11 Tf ")
		for left := size; left > 0; left -= 64 << 10 {
			b.WriteString("(" + strings.Repeat(letter, min(left, 64<<10)) + ") Tj\n")
		}
		b.WriteString("ET")
		kids = append(kids, fmt.Sprintf("%d 0 R", 4+2*i))
		bodies = append(bodies,
			fmt.Sprintf("<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 3 0 R >> >> /Contents %d 0 R >>", 5+2*i),
			streamBody(b.String(), true))
	}
	bodies[1] = fmt.Sprintf("<< /Type /Pages /Kids [%s] /Count %d >>", strings.Join(kids, " "), n)
	return pdfObjects(bodies...)
}

// TestDocumentTextIsSharedByItsPages: the pages of one document may write maxDocumentText bytes of
// text together, each its share. One page may write all of it; of two pages, each may write half,
// and a page past its share is counted as not read. A page writes a newline for its text object
// and then its string.
func TestDocumentTextIsSharedByItsPages(t *testing.T) {
	half := maxDocumentText / 2
	for _, c := range []struct {
		name         string
		pages, size  int
		failed       int
		wantTextSize int
	}{
		{"one page of all the text", 1, maxDocumentText - 1, 0, maxDocumentText - 1},
		{"two pages of half each", 2, half - 1, 0, 2*(half-1) + len("\n--- PAGE BREAK ---\n")},
		{"two pages past half", 2, half, 2, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "pages.pdf")
			if err := os.WriteFile(path, textPagesPDF(c.pages, c.size), 0o600); err != nil {
				t.Fatal(err)
			}
			content, err := ExtractText(path)
			if err != nil {
				t.Fatal(err)
			}
			if content.PagesFailed != c.failed || len(content.Text) != c.wantTextSize {
				t.Errorf("%d pages failed, %d bytes of text; want %d failed, %d bytes",
					content.PagesFailed, len(content.Text), c.failed, c.wantTextSize)
			}
		})
	}
}

// TestStringThatCanDecodePastTheLimitIsNotDecoded: a string that could decode to more than
// maxStringText is not decoded at all, and one that cannot is read. With a CMap that maps one code to
// 1,000 letters, a string of a few thousand codes is that string.
func TestStringThatCanDecodePastTheLimitIsNotDecoded(t *testing.T) {
	const units = 1000
	cm := "/CIDInit /ProcSet findresource begin 12 dict begin begincmap\n" +
		"1 begincodespacerange <00> <FF> endcodespacerange\n" +
		"1 beginbfchar\n<01> <" + strings.Repeat("0041", units) + ">\nendbfchar\nendcmap\nend\nend\n"
	font := "<< /Type /Font /Subtype /Type0 /BaseFont /Sans /Encoding /Identity-H /ToUnicode 6 0 R >>"
	show := func(codes int) pdf.Page {
		return firstPage(t, pagesPDF(font, false, []string{"BT /F2 11 Tf <" + strings.Repeat("01", codes) + "> Tj ET"}, streamBody(cm, false)))
	}
	width := units + 2 // the bytes of one code's letters, and the two a bfrange could add

	at := maxStringText / width
	got, err := walkPageText(show(at), true)
	if err != nil || len(got) != 1+at*units {
		t.Errorf("%d codes: %d bytes, error %v; want %d bytes", at, len(got), err, 1+at*units)
	}

	p := show(at + 1)
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	got, err = walkPageText(p, true)
	runtime.ReadMemStats(&after)
	wantNotRead(t, got, err, "can decode to more than")
	if grew := after.TotalAlloc - before.TotalAlloc; grew > maxStringText {
		t.Errorf("the walk allocated %d bytes before it stopped; the string was decoded", grew)
	}

	// A string of a one-byte encoding writes at most three bytes for a byte.
	plain := func(n int) pdf.Page {
		return firstPage(t, pagesPDF("", true, []string{"BT /F1 11 Tf (" + strings.Repeat("a", n) + ") Tj ET"}))
	}
	if got, err := walkPageText(plain(maxStringText/3), true); err != nil || len(got) != 1+maxStringText/3 {
		t.Errorf("a string of %d bytes: %d bytes, error %v", maxStringText/3, len(got), err)
	}
	got, err = walkPageText(plain(maxStringText/3+1), true)
	wantNotRead(t, got, err, "can decode to more than")
}

// type0Font is a Type0 font whose ToUnicode CMap is object ref.
func type0Font(ref int) string {
	return fmt.Sprintf("<< /Type /Font /Subtype /Type0 /BaseFont /Sans /Encoding /Identity-H /ToUnicode %d 0 R >>", ref)
}

// TestCMapThatDoesNotEndIsNotRead: a font whose ToUnicode CMap ends inside an array, or is larger
// than maxCMapBytes, is never handed to the library: the page is one that could not be read. The
// walk runs in a child process with limits of its own, so that a regression is a failed test.
func TestCMapThatDoesNotEndIsNotRead(t *testing.T) {
	cmaps := map[string]string{
		"ends inside an array": "/CIDInit /ProcSet findresource begin 12 dict begin begincmap\n" +
			"1 begincodespacerange <0000> <FFFF> endcodespacerange\n1 beginbfrange\n<0020> <007E> [<0020>",
		"bytes of content": "/CIDInit /ProcSet findresource begin 12 dict begin begincmap\n" +
			strings.Repeat("% a comment line of the CMap\n", maxCMapBytes/28+1),
	}
	if name := os.Getenv("FERRET_PDF_CMAP_CHILD"); name != "" {
		cm, ok := cmaps[name]
		if !ok {
			t.Fatalf("unknown case %q", name)
		}
		p := firstPage(t, pagesPDF(type0Font(6), true, []string{"BT /F2 11 Tf " + hex2("SSN") + " Tj ET"}, streamBody(cm, true)))
		got, err := walkWithin(t, p, 20*time.Second)
		wantNotRead(t, got, err, name)
		return
	}
	for name := range cmaps {
		t.Run(name, func(t *testing.T) {
			runChild(t, "TestCMapThatDoesNotEndIsNotRead", "FERRET_PDF_CMAP_CHILD="+name)
		})
	}
}

// runChild runs one test of this binary in a child process limited to 2 GiB of address space and
// 120 seconds, and fails the test when the child fails or is ended. Without a shell to set the
// limit, or in a build with the race detector (which needs more address space than that), the
// child runs without the memory limit.
func runChild(t *testing.T, test, env string) {
	t.Helper()
	args := []string{"-test.run=^" + test + "$", "-test.count=1"}
	var cmd *exec.Cmd
	if sh, err := exec.LookPath("sh"); err == nil && runtime.GOOS != "windows" && !raceEnabled {
		cmd = exec.Command(sh, append([]string{"-c", `ulimit -v 2097152 && exec "$0" "$@"`, os.Args[0]}, args...)...)
	} else {
		cmd = exec.Command(os.Args[0], args...)
	}
	cmd.Env = append(os.Environ(), env)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatalf("starting the child: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("the child failed (%v):\n%s", err, out.String())
		}
	case <-time.After(120 * time.Second):
		cmd.Process.Kill()
		<-done
		t.Fatalf("the child did not end within 120 s:\n%s", out.String())
	}
}

// TestCMapsOfOnePageAreBounded: the CMaps one page reads add up to maxPageCMapBytes at most, however
// many font names point at them.
func TestCMapsOfOnePageAreBounded(t *testing.T) {
	cm := toUnicodeCMap + strings.Repeat("% padding\n", (maxCMapBytes-len(toUnicodeCMap))/10-1)
	var fonts, ops strings.Builder
	n := maxPageCMapBytes/maxCMapBytes + 2
	for i := 0; i < n; i++ {
		fmt.Fprintf(&fonts, " /G%d 6 0 R", i)
		fmt.Fprintf(&ops, "/G%d 11 Tf %s Tj ", i, hex2("a"))
	}
	bodies := []string{
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /Resources << /Font <<" + fonts.String() + " >> >> /Contents 4 0 R >>",
		streamBody("BT "+ops.String()+"ET", true),
		"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
		type0Font(7),
		streamBody(cm, true),
	}
	got, err := walkWithin(t, firstPage(t, pdfObjects(bodies...)), 60*time.Second)
	wantNotRead(t, got, err, "bytes of content")
}

// TestDifferencesAreDecodedAsTheLibraryDoes: a font with an encoding dictionary is decoded a byte at a
// time from a table of the library's own results, and gives the library's text.
func TestDifferencesAreDecodedAsTheLibraryDoes(t *testing.T) {
	font := "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding << /Differences [65 /B /C 97 /eacute /space] >> >>"
	p := firstPage(t, pagesPDF(font, false, []string{"BT /F2 11 Tf (ABCabc\\377) Tj ET"}))
	want := mustPlain(t, p)
	got, err := walkWithin(t, p, 20*time.Second)
	if err != nil || got != want {
		t.Errorf("walk %q (%v), GetPlainText %q", got, err, want)
	}
	f := pdf.Font{V: p.Resources().Key("Font").Key("F2")}
	table := &byteTable{enc: f.Encoder()}
	for i := 0; i < 256; i++ {
		raw := string([]byte{byte(i)})
		if got, want := table.Decode(raw), f.Encoder().Decode(raw); got != want {
			t.Errorf("byte %#x: table %q, library %q", i, got, want)
		}
	}
}

// TestLongDifferencesAreNotRead: a /Differences array longer than maxDifferences is a page that could
// not be read.
func TestLongDifferencesAreNotRead(t *testing.T) {
	font := "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding << /Differences [0" +
		strings.Repeat(" /a", maxDifferences) + "] >> >>"
	got, err := walkWithin(t, firstPage(t, pagesPDF(font, true, []string{"BT /F2 11 Tf (abc) Tj ET"})), 20*time.Second)
	wantNotRead(t, got, err, "/Differences")
}

// TestPageTreeThatRefersToItselfIsNotRead: a page tree whose /Kids holds the node itself has no page
// at the end of the library's walk; pageAt stops and reports the page as not read.
func TestPageTreeThatRefersToItselfIsNotRead(t *testing.T) {
	data := pdfObjects(
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Kids [2 0 R] /Count 5 >>",
	)
	r, err := pdf.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := pageAt(r, 1)
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, errReadLimit) || !strings.Contains(err.Error(), "levels deep") {
			t.Fatalf("pageAt: error %v; want the page reported as not read: levels deep", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("pageAt did not end within 20 s")
	}
}

// TestWidePageTreeIsNotRead: a /Kids array that holds more than maxPageTreeNodes entries before the
// page is one the walk does not finish looking through.
func TestWidePageTreeIsNotRead(t *testing.T) {
	data := pdfObjects(
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Kids ["+strings.Repeat("3 0 R ", maxPageTreeNodes+1)+"4 0 R] /Count 1 >>",
		"<< /Type /Pages /Kids [] /Count 0 >>",
		"<< /Type /Page /Parent 2 0 R /Contents 5 0 R >>",
		streamBody("BT /F1 11 Tf (text) Tj ET", false),
	)
	r, err := pdf.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pageAt(r, 1); !errors.Is(err, errReadLimit) || !strings.Contains(err.Error(), "page tree entries") {
		t.Fatalf("pageAt: error %v; want the page reported as not read: page tree entries", err)
	}
}

// TestDifferencesOfOnePageAreBounded: the /Differences entries one page reads add up to
// maxPageDifferences at most, however many font names point at them.
func TestDifferencesOfOnePageAreBounded(t *testing.T) {
	var fonts, ops strings.Builder
	n := maxPageDifferences/maxDifferences + 2
	for i := 0; i < n; i++ {
		fmt.Fprintf(&fonts, " /G%d 6 0 R", i)
		fmt.Fprintf(&ops, "/G%d 11 Tf (a) Tj ", i)
	}
	bodies := []string{
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /Resources << /Font <<" + fonts.String() + " >> >> /Contents 4 0 R >>",
		streamBody("BT "+ops.String()+"ET", true),
		"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
		"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding << /Differences [0" +
			strings.Repeat(" /a", maxDifferences-1) + "] >> >>",
	}
	got, err := walkWithin(t, firstPage(t, pdfObjects(bodies...)), 60*time.Second)
	wantNotRead(t, got, err, "on one page")
}

// TestPageWhoseParentsLoopIsNotRead: a page whose /Parent chain loops and holds no /Resources is a
// page that could not be read.
func TestPageWhoseParentsLoopIsNotRead(t *testing.T) {
	data := pdfObjects(
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 /Parent 3 0 R >>",
		"<< /Type /Page /Parent 2 0 R /Contents 4 0 R >>",
		streamBody("BT /F1 11 Tf (text) Tj ET", false),
	)
	got, err := walkWithin(t, firstPage(t, data), 20*time.Second)
	wantNotRead(t, got, err, "/Resources")
}

// TestExtractTextCountsAPageNotRead: a page that is not read is counted in PagesFailed, the channel
// that discloses it (text_preprocessor.go), and the other pages' text is returned.
func TestExtractTextCountsAPageNotRead(t *testing.T) {
	data := pdfObjects(
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 >>",
		"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 7 0 R >> >> /Contents 5 0 R >>",
		"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 7 0 R >> >> /Contents 6 0 R >>",
		streamBody("BT /F1 11 Tf (first page) Tj ET", false),
		streamBody("BT /F1 11 Tf (second) Tj [(page) -333 (cut)", false),
		"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
	)
	path := filepath.Join(t.TempDir(), "two.pdf")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := ExtractText(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.PagesFailed != 1 || c.PagesScanned != 2 {
		t.Errorf("PagesFailed %d of %d; want 1 of 2", c.PagesFailed, c.PagesScanned)
	}
	if c.Text != "first page" {
		t.Errorf("text %q; want only the first page's", c.Text)
	}
}

// TestDictionariesBegunAreBounded: the PostScript operator begin opens at most maxDictsBegun
// dictionaries, in page content and in a CMap.
func TestDictionariesBegunAreBounded(t *testing.T) {
	ops := "BT /F1 11 Tf (before) Tj " + strings.Repeat("<< >> begin ", maxDictsBegun+1) + "ET"
	got, err := walkWithin(t, firstPage(t, buildSinglePagePDF(ops)), 20*time.Second)
	wantNotRead(t, got, err, "dictionaries begun")

	cm := strings.Repeat("<< >> begin\n", maxDictsBegun+1) + "1 begincodespacerange <0000> <FFFF> endcodespacerange\n"
	p := firstPage(t, pagesPDF(type0Font(6), false, []string{"BT /F2 11 Tf " + hex2("a") + " Tj ET"}, streamBody(cm, false)))
	got, err = walkWithin(t, p, 20*time.Second)
	wantNotRead(t, got, err, "dictionaries begun")
}

// TestPredictorRowsAreBounded: a content stream or a CMap whose PNG predictor asks for rows longer
// than maxPredictorColumns is not handed to the library, which allocates the rows before it reads.
func TestPredictorRowsAreBounded(t *testing.T) {
	huge := fmt.Sprintf("<< /Length 4 /Filter /FlateDecode /DecodeParms << /Predictor 12 /Columns %d >> >>\nstream\nxxxx\nendstream", int64(1)<<40)
	data := pdfObjects(
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>",
		huge,
		"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
	)
	got, err := walkWithin(t, firstPage(t, data), 20*time.Second)
	wantNotRead(t, got, err, "columns")

	p := firstPage(t, pagesPDF(type0Font(6), false, []string{"BT /F2 11 Tf " + hex2("a") + " Tj ET"}, huge))
	got, err = walkWithin(t, p, 20*time.Second)
	wantNotRead(t, got, err, "columns")
}
