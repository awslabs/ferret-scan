// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

// Package finding is one of two packages named finding (#1127, trap 1).
package finding

// Finding has the same name in both packages.
type Finding struct {
	ID string

	Tags []string
}
