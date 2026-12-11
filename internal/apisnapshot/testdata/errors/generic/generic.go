// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

// Package generic exports generic functions, which the generator refuses.
package generic

// Map is generic.
func Map[T any](xs []T, f func(T) T) []T { return xs }

// Zero is generic, and no parameter or result mentions T: only the type parameter list does.
func Zero[T any]() {}
