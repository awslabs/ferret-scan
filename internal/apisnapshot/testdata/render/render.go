// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

// Package render pins how the generator writes each kind of type (#1127); want.txt is the
// expected snapshot.
package render

import (
	"io"
	"time"
)

// Untyped and typed constants.
const (
	Big                   = 1 << 40
	Ratio                 = 0.25
	Name                  = "render\tfixture"
	Yes                   = true
	Initial               = 'x'
	Typed   time.Duration = 3 * time.Second
)

// Variables of composite types.
var (
	Table    map[string][]int
	Grid     [2][3]uint8
	Results  chan<- error
	Events   <-chan string
	Pipes    chan (<-chan int)
	Callback func(int, ...string) (bool, error)
	Empty    interface{}
	Reader   io.Reader
	Point    struct {
		X, Y int `json:"p"`
	}
	Closer  interface{ Close() error }
	Raw     []byte
	Letters []rune
	When    *time.Time
)

// Duration is an alias.
type Duration = time.Duration

// Handler is a func type.
type Handler func(io.Writer, []byte) error

// Matrix is a comparable array type.
type Matrix [4]float64

// Rows is an array type that is not comparable.
type Rows [2][]string

// Set is a map type.
type Set map[string]struct{}

// Leaf has a pointer method.
type Leaf struct{ Value string }

// Size is promoted into Node through the embedded *Leaf.
func (l *Leaf) Size() int { return len(l.Value) }

type inner struct{ depth int }

// Level is promoted into Node through an unexported embedded type.
func (i inner) Level() int { return i.depth }

// Node embeds an interface, a pointer and an unexported type.
type Node struct {
	io.Writer
	*Leaf
	inner
	Next *Node
	Tags []string `json:"tags"`
}

// Walker has an unexported method, so no other package can implement it.
type Walker interface {
	Walk(*Node) error
	io.Closer
	sealed()
}

// Visit has a variadic parameter and named results.
func Visit(n *Node, fns ...func(*Node) bool) (count int, err error) { return 0, nil }
