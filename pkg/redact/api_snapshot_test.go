// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package redact_test

import (
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/apisnapshot"
	"github.com/awslabs/ferret-scan/v2/pkg/redact"
)

// TestExportedAPISnapshot fails when this package no longer provides a line of api.txt, or
// provides one api.txt does not record yet (#1127). The check names are API too: a caller
// validates its configured checks against ValidCheckNames, and v2.2.0 removed one on purpose
// (#211). docs/development/API_COMPATIBILITY.md says what to do with each failure.
func TestExportedAPISnapshot(t *testing.T) {
	apisnapshot.CheckPackage(t, apisnapshot.Package{CheckNames: redact.ValidCheckNames()})
}
