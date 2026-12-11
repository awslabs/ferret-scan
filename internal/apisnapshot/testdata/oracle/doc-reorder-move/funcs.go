// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package oracle

import "context"

// Encode is spelled with any and uint8 here; the generator writes the same line as for
// interface{} and byte.
func Encode(v any) []uint8 { return nil }

// Count was moved to this file.
func Count(findings []Finding) int { return len(findings) }

// Scan was moved to this file, below Count.
func Scan(ctx context.Context, text string) ([]Finding, error) { return nil, nil }

// Source moved too.
type Source interface {
	Read(ctx context.Context) ([]Finding, error)
}
