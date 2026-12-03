// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package pdf

import (
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/redactors"
)

// The PDF redactor is registered so a .pdf is routed here and refused with a reason; what it
// DECLARES is therefore the contract the capability report and the docs guards read.
func TestPDFRedactorDeclarations(t *testing.T) {
	r := NewPDFRedactor(nil, nil)
	if r.GetName() != "pdf_redactor" || r.GetComponentName() != "pdf_redactor" {
		t.Errorf("names = %q / %q", r.GetName(), r.GetComponentName())
	}
	types := r.GetSupportedTypes()
	if len(types) != 2 || types[0] != "pdf" || types[1] != ".pdf" {
		t.Errorf("GetSupportedTypes() = %v", types)
	}
	un := r.UnimplementedTypes()
	if len(un) != 2 || un["pdf"] == "" || un["pdf"] != un[".pdf"] {
		t.Errorf("UnimplementedTypes() = %v, want one non-empty reason under both spellings", un)
	}
	for _, ty := range types {
		if _, ok := un[ty]; !ok {
			t.Errorf("declared type %q has no unimplemented reason", ty)
		}
	}

	c := redactors.Capabilities{Redactable: nil, Unimplemented: map[string]string{}}
	for k, v := range un {
		c.Unimplemented[redactors.NormalizeType(k)] = v
	}
	if c.IsRedactable("pdf") || c.ReasonUnimplemented(".PDF") == "" {
		t.Error("a PDF must read as not redactable, with a reason")
	}

	if got := r.GetSupportedStrategies(); len(got) != 3 {
		t.Errorf("GetSupportedStrategies() = %v, want all three", got)
	}
}
