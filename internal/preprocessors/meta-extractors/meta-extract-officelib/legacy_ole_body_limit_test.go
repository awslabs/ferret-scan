// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package metaextractofficelib

import (
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/olefixture"
)

// TestLegacyBodyText_HeldToTheDocumentLimit: the text recovered from an old-format file stays within
// maxLegacyBodyBytes however many streams hold it. The limit is lowered so the test stays small.
func TestLegacyBodyText_HeldToTheDocumentLimit(t *testing.T) {
	run := strings.Repeat("harbour ledger note ", 4) // 80 printable characters, then a break
	stream := []byte(run + "\x00")
	path := buildDoc(t, []olefixture.Stream{
		{Name: "WordDocument", Data: stream},
		{Name: "1Table", Data: stream},
		{Name: "Data", Data: stream},
	})
	full := extractBody(t, path)
	if len(full) != 3*(len(run)+1) {
		t.Fatalf("text of the three streams = %d bytes, want %d", len(full), 3*(len(run)+1))
	}

	original := maxLegacyBodyBytes
	t.Cleanup(func() { maxLegacyBodyBytes = original })
	for _, limit := range []int{len(full) + 1, len(full), len(full) - 1, len(run) + 1, 100, 0} {
		maxLegacyBodyBytes = limit
		got := extractBody(t, path)
		want := full
		if limit < len(full) {
			want = full[:limit]
		}
		if got != want {
			t.Errorf("limit %d: %d bytes, want the first %d bytes of the full text", limit, len(got), len(want))
		}
	}
}
