// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//go:build linux || darwin || windows

// Package constraint has a build constraint every test platform satisfies; the generator still
// refuses it, because the file set would differ on another platform.
package constraint

// Common is on the three test platforms.
func Common() {}
