// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package plaintext

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/detector"
	"github.com/awslabs/ferret-scan/v2/internal/preprocessors"
	"github.com/awslabs/ferret-scan/v2/internal/redactors"
)

const accessorSecret = "jane.doe@example.com"

func emailMatch(line int) detector.Match {
	return detector.Match{Text: accessorSecret, LineNumber: line, Type: "EMAIL", Confidence: 90, Validator: "email"}
}

func TestPlainTextRedactorAccessors(t *testing.T) {
	r := NewPlainTextRedactor(nil, nil)
	if r.GetName() != "plaintext_redactor" || r.GetComponentName() != "plaintext_redactor" {
		t.Errorf("names = %q / %q", r.GetName(), r.GetComponentName())
	}
	types := strings.Join(r.GetSupportedTypes(), ",")
	for _, want := range []string{".txt", ".csv", ".json", ".yaml", "text"} {
		if !strings.Contains(types+",", want+",") {
			t.Errorf("GetSupportedTypes() = %s lacks %q", types, want)
		}
	}
	if strings.Contains(types, ".svg") {
		t.Error(".svg must stay out of the plain-text types (see the comment in GetSupportedTypes)")
	}
	if len(r.GetSupportedStrategies()) != 3 {
		t.Errorf("GetSupportedStrategies() = %v, want all three", r.GetSupportedStrategies())
	}

	if s := r.GetPositionCorrelationStats(); s["correlation_enabled"] != true || s["confidence_threshold"] != 0.8 || s["fallback_enabled"] != true {
		t.Errorf("default stats = %v", s)
	}
	r.SetPositionCorrelationEnabled(false)
	r.SetFallbackToSimple(false)
	r.SetConfidenceThreshold(0.25)
	r.SetConfidenceThreshold(2) // out of range: ignored
	s := r.GetPositionCorrelationStats()
	if s["correlation_enabled"] != false || s["fallback_enabled"] != false || s["confidence_threshold"] != 0.25 {
		t.Errorf("stats after setters = %v", s)
	}
	if !strings.Contains(s["correlator_type"].(string), "Correlator") {
		t.Errorf("correlator_type = %v", s["correlator_type"])
	}
}

func TestReadFileHead(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(p, []byte("0123456789"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := readFileHead(p, 4); err != nil || string(got) != "0123" {
		t.Errorf("readFileHead(4) = %q, %v", got, err)
	}
	if got, err := readFileHead(p, 100); err != nil || string(got) != "0123456789" {
		t.Errorf("readFileHead(100) = %q, %v; want the whole file", got, err)
	}
	empty := filepath.Join(t.TempDir(), "empty")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := readFileHead(empty, 8); err == nil {
		t.Errorf("an empty file must report EOF, got %q", got)
	}
	if _, err := readFileHead(filepath.Join(t.TempDir(), "missing"), 8); err == nil {
		t.Error("a missing file must be an error")
	}
}

func TestRedactStringRemovesTheValueUnderEveryStrategy(t *testing.T) {
	content := "name: Jane\nmail: " + accessorSecret + "\nend\n"
	r := NewPlainTextRedactor(nil, nil)
	for _, st := range []redactors.RedactionStrategy{redactors.RedactionSimple, redactors.RedactionFormatPreserving, redactors.RedactionSynthetic} {
		out, mappings, err := r.RedactString(content, []detector.Match{emailMatch(2)}, st)
		if err != nil {
			t.Fatalf("%v: %v", st, err)
		}
		if strings.Contains(out, accessorSecret) {
			t.Errorf("%v: the value survived: %q", st, out)
		}
		if !strings.HasPrefix(out, "name: Jane\nmail: ") || !strings.HasSuffix(out, "\nend\n") {
			t.Errorf("%v: text around the value changed: %q", st, out)
		}
		if len(mappings) != 1 {
			t.Errorf("%v: mappings = %+v, want one", st, mappings)
		}
	}
}

func TestRedactContentWritesRedactedExtractedText(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "in.txt")
	text := "a line\nmail: " + accessorSecret + "\n"
	if err := os.WriteFile(src, []byte(text), 0o640); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(dir, "out", "in.txt")
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		t.Fatal(err)
	}

	r := NewPlainTextRedactor(nil, nil)
	res, err := r.RedactContent(&preprocessors.ProcessedContent{OriginalPath: src, Text: text}, dst,
		[]detector.Match{emailMatch(2)}, redactors.RedactionSimple)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Success || res.RedactedFilePath != dst || len(res.RedactionMap) != 1 || res.Confidence <= 0 {
		t.Errorf("result = %+v", res)
	}
	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(got), accessorSecret) || !strings.HasPrefix(string(got), "a line\nmail: ") {
		t.Errorf("output = %q", got)
	}
}

// RedactContent takes the DECODED text, so a UTF-16 original must be written back as UTF-16.
func TestRedactContentKeepsTheOriginalEncoding(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "in.txt")
	text := "mail: " + accessorSecret + "\n"
	if err := os.WriteFile(src, preprocessors.EncodeFromUTF8(text, preprocessors.EncodingUTF16LE), 0o600); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(dir, "out.txt")

	r := NewPlainTextRedactor(nil, nil)
	if _, err := r.RedactContent(&preprocessors.ProcessedContent{OriginalPath: src, Text: text}, dst,
		[]detector.Match{emailMatch(1)}, redactors.RedactionSimple); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if enc := preprocessors.DetectTextEncoding(raw); enc != preprocessors.EncodingUTF16LE {
		t.Fatalf("output encoding = %v, want UTF-16LE", enc)
	}
	decoded, ok := preprocessors.DecodeToUTF8(raw, preprocessors.EncodingUTF16LE)
	if !ok || strings.Contains(decoded, accessorSecret) || !strings.Contains(decoded, "mail: ") {
		t.Errorf("decoded output = %q (ok=%v)", decoded, ok)
	}
}

// A match whose text is not in the extracted text has nothing to remove: the call succeeds with an
// empty mapping and writes the text unchanged, and no value is reported as redacted that was not.
func TestRedactContentWithAMatchAbsentFromTheTextRecordsNoMapping(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "in.txt")
	if err := os.WriteFile(src, []byte("nothing here\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(dir, "out.txt")
	r := NewPlainTextRedactor(nil, nil)
	res, err := r.RedactContent(&preprocessors.ProcessedContent{OriginalPath: src, Text: "nothing here\n"}, dst,
		[]detector.Match{emailMatch(1)}, redactors.RedactionSimple)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Success || len(res.RedactionMap) != 0 {
		t.Errorf("result = %+v, want success with no mapping", res)
	}
	if raw, err := os.ReadFile(dst); err != nil || string(raw) != "nothing here\n" {
		t.Errorf("output = %q, %v; want the text unchanged", raw, err)
	}
}
