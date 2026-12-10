// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

// Package patterngate derives, from the compiled patterns of a validator, a byte class that every
// match of every pattern must contain, so the validator can skip a line that holds no byte of it.
//
// The derivation is a walk of each pattern's regexp/syntax tree. It answers one question about a
// node: does every string the node matches contain a byte of the class? The answer is conservative:
// "false" means "not shown", and a gate is offered only when every pattern is shown to need the
// class. A pattern added later that can match a line without the class makes the gate switch itself
// off (Derive returns no gate and Unmet names the pattern), so the gate cannot go stale.
package patterngate

import (
	"regexp"
	"regexp/syntax"
	"unicode"
	"unicode/utf8"
)

// Class is a set of ASCII bytes.
type Class struct {
	name string
	set  [128]bool
}

// NewClass returns the class of the ASCII bytes of chars.
func NewClass(name, chars string) Class {
	c := Class{name: name}
	for i := 0; i < len(chars); i++ {
		if chars[i] < utf8.RuneSelf {
			c.set[chars[i]] = true
		}
	}
	return c
}

// Digits is the ASCII digit class. Go's \d is ASCII-only, so a pattern that needs \d needs one of
// these bytes.
var Digits = NewClass("ascii-digit", "0123456789")

// Name returns the class name.
func (c Class) Name() string { return c.name }

func (c Class) has(r rune) bool { return r >= 0 && r < utf8.RuneSelf && c.set[r] }

// In reports whether s holds a byte of the class.
func (c Class) In(s string) bool {
	for i := 0; i < len(s); i++ {
		if b := s[i]; b < utf8.RuneSelf && c.set[b] {
			return true
		}
	}
	return false
}

// Needs reports whether every match of re contains a byte of the class. False means not shown.
func Needs(re *regexp.Regexp, c Class) bool {
	n, err := syntax.Parse(re.String(), syntax.Perl)
	if err != nil {
		return false
	}
	return needs(n, c)
}

// Unmet returns the indexes of the patterns that are not shown to need the class.
func Unmet(res []*regexp.Regexp, c Class) []int {
	var out []int
	for i, re := range res {
		if !Needs(re, c) {
			out = append(out, i)
		}
	}
	return out
}

// Derive returns the first class every pattern needs, and false when there is none (or no pattern).
func Derive(res []*regexp.Regexp, classes ...Class) (Class, bool) {
	if len(res) == 0 {
		return Class{}, false
	}
	for _, c := range classes {
		if len(Unmet(res, c)) == 0 {
			return c, true
		}
	}
	return Class{}, false
}

func needs(n *syntax.Regexp, c Class) bool {
	switch n.Op {
	case syntax.OpNoMatch:
		return true // matches nothing, so the claim holds vacuously
	case syntax.OpLiteral:
		// A match holds every rune of the literal, so one rune that has to be in the class is
		// enough. With case folding the rune stands for its whole orbit and each variant must be in.
		for _, r := range n.Rune {
			if literalRuneNeeds(r, n.Flags&syntax.FoldCase != 0, c) {
				return true
			}
		}
		return false
	case syntax.OpCharClass:
		// Every rune of the class must be an ASCII byte of the class. A rune of 0x80 and above (also
		// an invalid byte, which reads as U+FFFD) is encoded in bytes outside the class.
		if len(n.Rune) == 0 {
			return true
		}
		for i := 0; i+1 < len(n.Rune); i += 2 {
			lo, hi := n.Rune[i], n.Rune[i+1]
			if hi >= utf8.RuneSelf {
				return false
			}
			for r := lo; r <= hi; r++ {
				if !c.has(r) {
					return false
				}
			}
		}
		return true
	case syntax.OpCapture, syntax.OpPlus:
		return needs(n.Sub[0], c)
	case syntax.OpRepeat:
		return n.Min >= 1 && needs(n.Sub[0], c)
	case syntax.OpConcat:
		for _, s := range n.Sub {
			if needs(s, c) {
				return true
			}
		}
		return false
	case syntax.OpAlternate:
		for _, s := range n.Sub {
			if !needs(s, c) {
				return false
			}
		}
		return len(n.Sub) > 0
	}
	// OpEmptyMatch, OpBeginLine..OpNoWordBoundary (zero width), OpStar, OpQuest, OpAnyChar,
	// OpAnyCharNotNL: a match can lack the class.
	return false
}

func literalRuneNeeds(r rune, fold bool, c Class) bool {
	if !c.has(r) {
		return false
	}
	if !fold {
		return true
	}
	for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
		if !c.has(f) {
			return false
		}
	}
	return true
}
