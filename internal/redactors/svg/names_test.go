// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package svg

import "testing"

func TestSVGRedactorComponentName(t *testing.T) {
	r := NewSVGRedactor(nil, nil)
	if r.GetName() != "svg_redactor" || r.GetComponentName() != "svg_redactor" {
		t.Errorf("names = %q / %q", r.GetName(), r.GetComponentName())
	}
}
