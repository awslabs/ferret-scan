// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package textextractrtftextlib

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/coverage"
)

// #1272: the reader's own size cap is refused with its cause, so a caller can list the file as too
// large with this reader's limit and not as a file whose contents do not match the format.
func TestTheSizeCapIsRefusedAsTooLarge(t *testing.T) {
	check := func(t *testing.T, tc *TextContent, err error) {
		t.Helper()
		if err == nil {
			t.Fatal("no error for an input over the cap")
		}
		if tc == nil || tc.ExtractionCause != coverage.CauseTooLarge {
			t.Fatalf("content = %+v; want cause too large", tc)
		}
		if !strings.Contains(tc.ExtractionWarning, "64 MiB") || tc.Text != "" {
			t.Errorf("warning %q, text %q", tc.ExtractionWarning, tc.Text)
		}
	}

	t.Run("file", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "big.rtf")
		if err := os.WriteFile(p, []byte(`{\rtf1 x}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Truncate(p, maxRTFBytes+1); err != nil {
			t.Fatal(err)
		}
		tc, err := ExtractText(p)
		check(t, tc, err)

		// A decoy: a file at the cap passes the gate (it has no signature, so it is "not RTF").
		if err := os.Truncate(p, maxRTFBytes); err != nil {
			t.Fatal(err)
		}
		tc, err = ExtractText(p)
		if err != nil || tc == nil || tc.ExtractionCause.Known() {
			t.Errorf("a file at the cap was refused: %v, %+v", err, tc)
		}
	})
	t.Run("bytes", func(t *testing.T) {
		tc, err := ExtractFromBytes("big.rtf", make([]byte, maxRTFBytes+1))
		check(t, tc, err)
		tc, err = ExtractFromBytes("big.rtf", make([]byte, 16))
		if err != nil || tc == nil || !tc.NotRTF || tc.ExtractionCause.Known() {
			t.Errorf("a small input was refused: %v, %+v", err, tc)
		}
	})
}
