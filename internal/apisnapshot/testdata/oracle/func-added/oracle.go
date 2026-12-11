// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

// Package oracle is the base of the generator's oracle (#1127): every other directory under
// testdata/oracle is a copy of this package with one change, and the test names the lines that
// change must remove and add.
package oracle

import "context"

// Level is a typed string constant.
type Level string

// The levels.
const (
	LevelHigh Level = "HIGH"
	LevelLow  Level = "LOW"
)

// Mode is an iota enumeration.
type Mode int

// The modes, in order.
const (
	ModeA Mode = iota
	ModeB
	ModeC
)

// Finding is a comparable struct.
type Finding struct {
	Type   string
	Line   int
	Score  float64
	hidden string
}

// Band has a value receiver.
func (f Finding) Band() Level { return LevelHigh }

// Reset has a pointer receiver.
func (f *Finding) Reset() { *f = Finding{} }

// Source is implemented outside this package.
type Source interface {
	Read(ctx context.Context) ([]Finding, error)
}

// Scan takes a context and a text.
func Scan(ctx context.Context, text string) ([]Finding, error) { return nil, nil }

// Count returns how many findings there are.
func Count(findings []Finding) int { return len(findings) }

// Encode takes the empty interface and returns bytes.
func Encode(v interface{}) []byte { return nil }

// Version is new.
func Version() string { return "2" }
