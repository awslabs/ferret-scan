// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

// Package generic exports a generic function, which the generator refuses.
package generic

// Map is generic.
func Map[T any](xs []T, f func(T) T) []T { return xs }
