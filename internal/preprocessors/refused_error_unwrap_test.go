// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package preprocessors

import (
	"errors"
	"fmt"
	"testing"

	meta_extract_officelib "github.com/awslabs/ferret-scan/v2/internal/preprocessors/meta-extractors/meta-extract-officelib"
)

// TestRefusedErrorUnwrapsToTheReadersError pins (*refusedError).Unwrap (#1092: no test ran it): the
// marker that makes a refusal match ErrRefused hides nothing of the error it marks, so errors.Is and
// errors.As still reach the reader's own error through it.
func TestRefusedErrorUnwrapsToTheReadersError(t *testing.T) {
	inner := errors.New("path traversal attempt detected in: ../in.docx")
	marked := &refusedError{err: inner}
	if got := marked.Unwrap(); got != inner {
		t.Fatalf("Unwrap() = %v, want the marked error itself", got)
	}
	wrapped := fmt.Errorf("failed to extract Office metadata: %w", marked)
	if !errors.Is(wrapped, inner) || !errors.Is(wrapped, ErrRefused) {
		t.Errorf("errors.Is through the marker: inner %v, ErrRefused %v; want both", errors.Is(wrapped, inner), errors.Is(wrapped, ErrRefused))
	}

	// What Process returns for a refused path unwraps to what the reader returned for it.
	const path = "../in.docx"
	_, readerErr := meta_extract_officelib.ExtractMetadata(path)
	if readerErr == nil {
		t.Fatalf("the reader accepted %q", path)
	}
	_, err := NewOfficeMetadataPreprocessor().Process(path)
	var refused *refusedError
	if !errors.As(err, &refused) {
		t.Fatalf("Process(%q) = %v; no refusedError in the chain", path, err)
	}
	if got := refused.Unwrap(); got == nil || got.Error() != readerErr.Error() {
		t.Errorf("the refusal unwraps to %v, want the reader's %v", got, readerErr)
	}
}
