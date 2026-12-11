// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

// Package typeset exports a constraint, which the generator refuses.
package typeset

// Number is a type-set interface.
type Number interface{ ~int | ~float64 }
