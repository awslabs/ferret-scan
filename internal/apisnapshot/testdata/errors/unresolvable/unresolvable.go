// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

// Package unresolvable imports a package no module provides.
package unresolvable

import "example.com/nowhere/missing"

// Value would have the type of a package that cannot be found.
var Value missing.Type
