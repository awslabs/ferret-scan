// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package router

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/coverage"
	"github.com/awslabs/ferret-scan/v2/internal/observability"
	"github.com/awslabs/ferret-scan/v2/internal/preprocessors"
)

// A preprocessor that REFUSES a file beside a sibling that reads it must not vanish from the
// outcome (#1198). Before, only a successful result's text and a result's own ExtractionWarning
// reached the file's outcome, so the Office metadata reader's refusal of a `../in.docx` path left
// the text extractor's body as a Success that said nothing was missing.

// outcomePreprocessor returns a fixed result and error.
type outcomePreprocessor struct {
	name string
	res  *preprocessors.ProcessedContent
	err  error
}

func (o *outcomePreprocessor) CanProcess(string) bool             { return true }
func (o *outcomePreprocessor) GetName() string                    { return o.name }
func (o *outcomePreprocessor) GetSupportedExtensions() []string   { return []string{".fake"} }
func (o *outcomePreprocessor) SetObserver(observability.Observer) {}
func (o *outcomePreprocessor) Process(string) (*preprocessors.ProcessedContent, error) {
	return o.res, o.err
}

// refusal is an error that matches preprocessors.ErrRefused, as the Office reader's path refusal
// does once the metadata preprocessor has marked it.
type refusal struct{ msg string }

func (r *refusal) Error() string        { return r.msg }
func (r *refusal) Is(target error) bool { return target == preprocessors.ErrRefused }

func bodyReader() *outcomePreprocessor {
	return &outcomePreprocessor{
		name: "Text Extractor",
		res:  &preprocessors.ProcessedContent{Text: "the body\n", Success: true},
	}
}

func process(t *testing.T, pp ...preprocessors.Preprocessor) *preprocessors.ProcessedContent {
	t.Helper()
	fr := routerWithPreprocessors(pp...)
	got, err := fr.ProcessFile("x.fake", &ProcessingContext{FilePath: "x.fake"})
	if err != nil {
		t.Fatalf("ProcessFile: %v", err)
	}
	return got
}

func TestRefusalBesideSuccessIsDisclosedAndNamesTheReader(t *testing.T) {
	refuser := &outcomePreprocessor{
		name: "office_metadata",
		res:  &preprocessors.ProcessedContent{Success: false},
		err:  &refusal{msg: "path traversal attempt detected in: ../x.fake"},
	}
	got := process(t, bodyReader(), refuser)

	if !got.Success || got.Text != "the body\n" {
		t.Fatalf("the sibling's body must still be returned: success=%v text=%q", got.Success, got.Text)
	}
	if !strings.HasPrefix(got.ExtractionWarning, "office_metadata: ") {
		t.Errorf("warning must name the reader that refused; got %q", got.ExtractionWarning)
	}
	if !strings.Contains(got.ExtractionWarning, "path traversal attempt detected in: ../x.fake") {
		t.Errorf("warning must carry the reader's own reason; got %q", got.ExtractionWarning)
	}
	if got.ExtractionCause != coverage.CauseCutShort {
		t.Errorf("cause = %v, want %v (the file is partly examined)", got.ExtractionCause, coverage.CauseCutShort)
	}
}

// An ordinary parse failure beside a sibling that read the file stays as it was: a plain-text
// file named `x.doc` fails the OLE reader and is read whole by the text extractor, and the golden
// corpus case file_doc_legacy_not_a_container expects it complete.
func TestPlainFailureBesideSuccessIsNotDisclosed(t *testing.T) {
	failing := &outcomePreprocessor{
		name: "office_metadata",
		res:  &preprocessors.ProcessedContent{Success: false},
		err:  errors.New("not a readable OLE compound file"),
	}
	got := process(t, bodyReader(), failing)
	if got.ExtractionWarning != "" || got.ExtractionCause != coverage.CauseUnset {
		t.Errorf("a plain failure must not be disclosed; got warning %q cause %v", got.ExtractionWarning, got.ExtractionCause)
	}
}

// A refusal whose result already carries its own warning is named once, not twice.
func TestRefusalWithOwnWarningIsNotNamedTwice(t *testing.T) {
	refuser := &outcomePreprocessor{
		name: "office_metadata",
		res:  &preprocessors.ProcessedContent{ExtractionWarning: "declined by name", ExtractionCause: coverage.CauseUnreadable},
		err:  &refusal{msg: "path traversal attempt detected in: ../x.fake"},
	}
	got := process(t, bodyReader(), refuser)
	if n := strings.Count(got.ExtractionWarning, "office_metadata"); n != 1 {
		t.Errorf("reader named %d times in %q, want once", n, got.ExtractionWarning)
	}
	if got.ExtractionCause != coverage.CauseUnreadable {
		t.Errorf("cause = %v, want the producer's own %v", got.ExtractionCause, coverage.CauseUnreadable)
	}
}

// A wrapped refusal still matches: the metadata preprocessor wraps the reader's error before it
// returns it.
func TestWrappedRefusalIsDisclosed(t *testing.T) {
	refuser := &outcomePreprocessor{
		name: "office_metadata",
		res:  &preprocessors.ProcessedContent{Success: false},
		err:  fmt.Errorf("failed to extract Office metadata: %w", &refusal{msg: "refused"}),
	}
	got := process(t, bodyReader(), refuser)
	if !strings.Contains(got.ExtractionWarning, "office_metadata") {
		t.Errorf("a wrapped refusal must be disclosed; got %q", got.ExtractionWarning)
	}
}

// The real Office metadata preprocessor, given a path that climbs above the working directory,
// refuses it; beside a text reader that succeeds the file must say so.
func TestOfficeMetadataPathRefusalBesideTextReaderIsDisclosed(t *testing.T) {
	fr := routerWithPreprocessors(bodyReader(), preprocessors.NewOfficeMetadataPreprocessor())
	const given = "../in.docx"
	got, err := fr.ProcessFile(given, &ProcessingContext{FilePath: given})
	if err != nil {
		t.Fatalf("ProcessFile: %v", err)
	}
	if !strings.HasPrefix(got.ExtractionWarning, "office_metadata: ") || got.ExtractionCause != coverage.CauseCutShort {
		t.Errorf("warning %q cause %v: the refusal must be named with the cut-short cause", got.ExtractionWarning, got.ExtractionCause)
	}
}
