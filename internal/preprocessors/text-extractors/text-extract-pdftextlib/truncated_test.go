// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package textextractpdftextlib

import "testing"

// TestTextContentTruncated pins the definition: extraction is truncated exactly when fewer pages
// were scanned than the document has.
func TestTextContentTruncated(t *testing.T) {
	tests := []struct {
		name               string
		pageCount, scanned int
		want               bool
	}{
		{"every page scanned", 10, 10, false},
		{"stopped at the page cap", 200, maxScannedPages, true},
		{"one page short", 3, 2, true},
		{"empty document", 0, 0, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := &TextContent{PageCount: tt.pageCount, PagesScanned: tt.scanned}
			if got := c.Truncated(); got != tt.want {
				t.Errorf("Truncated() = %v, want %v", got, tt.want)
			}
		})
	}
}
