// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package execguard

import (
	"context"

	"github.com/awslabs/ferret-scan/v2/internal/detector"
)

// UnplacedSecondPassMatches runs v's normalized pass over content after the first pass, as
// ValidateDocument does, and returns the first pass's matches and the normalized pass's matches that no
// bytes of their line hold (see placeSecondPass). For the sweep in secondpass_validators_test.go, which
// runs every built-in validator.
func UnplacedSecondPassMatches(v detector.Validator, name, content, path string) (first, unplaced []detector.Match) {
	doc := NewDocument(content)
	if !doc.triggered() {
		return nil, nil
	}
	first, err := v.ValidateContent(content, path)
	if err != nil {
		return nil, nil
	}
	_, unplaced = normalizedPassMatches(context.Background(), name, v, doc, path, first, nil)
	return first, unplaced
}
