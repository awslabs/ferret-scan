// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

// Package oracle: the same API as the base, with other comments and another file layout.
package oracle

// Reset is declared before the type it belongs to.
func (f *Finding) Reset() { *f = Finding{} }

// Band is unchanged apart from this comment.
func (f Finding) Band() Level { return LevelHigh }

// Finding keeps its fields in a new order: field order is not part of the snapshot.
type Finding struct {
	Score  float64
	hidden string
	Line   int
	Type   string
}

// The modes keep their values.
const (
	ModeA Mode = iota
	ModeB
	ModeC
)

// Mode is declared after its constants.
type Mode int

// Level, then its constants in the other order.
type Level string

const (
	LevelLow  Level = "LOW"
	LevelHigh Level = "HIGH"
)
