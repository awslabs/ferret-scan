// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

// Package promoted promotes an exported field through an unexported embedded struct: the field
// is API, and the generator has no line for it, so it refuses the package.
package promoted

type base struct{ ID string }

// Record has an ID field only through base.
type Record struct {
	base
	Name string
}
