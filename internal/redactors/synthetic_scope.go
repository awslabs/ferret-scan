// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package redactors

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"
)

// One replacement per value per invocation, under the synthetic strategy (#886).
//
// Every synthetic replacement used to be drawn independently, per match: an SSN written four times
// in a .txt came back as four different SSNs, --stdin, .svg, .rtf and pkg/redact did the same, and
// the documented CSV-directory recipe gave one customer's SSN three unrelated fakes across two files,
// so a join on the SSN returned three rows on the input and none on the output. The code's own
// contract (office.partcoverage: a second fake "reads as two distinct values") and the docs ("test
// data generation") need one fake per value.
//
// A SyntheticScope is that memory. It maps a value, identified by its family and its canonical
// spelling, to the replacement drawn for it the first time it was seen, and it is ONE-TO-ONE: two
// different values of a family never receive the same replacement, so a join on the output finds
// exactly the rows it found on the input. Its lifetime is the invocation -- one per
// RedactionManager (a CLI run, a core.RedactFile call), one per in-memory call (--stdin, a pkg/scan
// call, a pkg/redact Request) -- and never longer: a scope shared by an Engine's callers would link
// one tenant's values to another's.
//
// The operator-keyed scope (NewKeyedSyntheticScope, at the end of this file) is the one exception to
// one-to-one: it gives up the re-draw so that its output is reproducible, and counts the merges.

// MaxSyntheticDraws bounds the draws for one value. A draw that lands on a replacement another value
// of the family already holds is discarded and drawn again; after this many, the value cannot be
// given a replacement of its own and the file is refused (ErrSyntheticSpaceExhausted). With the
// smallest space a typed generator has -- a single-token name, 5,301 first names -- the 5,000th
// distinct name still finds a free one in 64 draws with probability 0.977.
const MaxSyntheticDraws = 64

// ErrNoSyntheticScope is returned when the synthetic strategy is asked to render a value with no
// scope to hold it. Drawing a fresh value instead is how every occurrence used to get a different
// one, so there is no fallback: a redactor built outside a RedactionManager, and handed no scope,
// refuses.
var ErrNoSyntheticScope = errors.New("synthetic redaction has no synthetic scope; " +
	"a redactor writes synthetic values only through a RedactionManager or with SetSyntheticScope")

// ErrSyntheticSpaceExhausted is wrapped by the error a scope returns when MaxSyntheticDraws draws all
// produced replacements other values already hold. The redactor refuses the file with it: reusing a
// replacement would merge two values in the output, and the simple placeholder would write another
// strategy than the one asked for. The message names the family, never a value.
var ErrSyntheticSpaceExhausted = errors.New("synthetic replacement space exhausted")

// SyntheticDraw draws one candidate replacement for a value, reading its randomness from rnd.
// attempt counts the candidates already discarded for this value (0 for the first).
type SyntheticDraw func(rnd io.Reader, attempt int) (string, error)

// SyntheticScope holds the synthetic replacement of every value an invocation has rendered.
//
// family names the generator a value belongs to (one family can span several finding types: every
// card brand is one family, every email type another), and canonical is the spelling that decides
// which occurrences are the same value: "234-56-0001" and "234 56 0001" share one canonical form, so
// they share one replacement, each written in its own shape by the caller. The scope never sees the
// rendered occurrence and never stores a value in clear: entries are keyed on an HMAC of
// (family, canonical) under a key drawn when the scope is created.
//
// distinct says whether the replacement stands in for an identity and must therefore be unique within
// the family. It is false only for a generator whose output is a generic notice rather than a value
// (an INTELLECTUAL_PROPERTY copyright line or confidentiality label), where two notices sharing one
// replacement merges nothing a reader could join on.
//
// A keyed scope (NewKeyedSyntheticScope) keeps every value's first draw, so two values of a family
// can share one replacement there; it reports how many through SyntheticMergeCounter.
//
// Implementations are safe for concurrent use: the worker pool redacts files in parallel.
type SyntheticScope interface {
	Resolve(family, canonical string, distinct bool, draw SyntheticDraw) (string, error)
}

// SyntheticScopeUser is implemented by every redactor that can write a synthetic value.
// RegisterRedactor hands it the manager's scope, so every redactor of one manager -- and the
// redactors those compose, such as SVG's and RTF's inner text redactor -- shares one.
type SyntheticScopeUser interface {
	SetSyntheticScope(SyntheticScope)
}

// NewSyntheticScope returns an empty scope whose draws read crypto/rand.
func NewSyntheticScope() SyntheticScope { return newSyntheticScope(nil) }

// NewSeededSyntheticScope returns a scope whose draws are a deterministic function of
// (seed, family, canonical, attempt), so a seeded run is byte-identical however its files are
// scheduled.
//
// FOR TESTS ONLY. It is what makes synthetic output reproducible enough to assert on, and nothing
// outside a _test.go file may call it: no flag, environment variable or configuration key reaches
// it, and TestNoProductionCodeSeedsTheSyntheticScope enforces that. A seeded scope in a shipped
// binary would make every "synthetic" value a function of a constant.
//
// kept (#1082, #1089): used by tests only, by design.
func NewSeededSyntheticScope(seed []byte) SyntheticScope {
	return newSyntheticScope(append([]byte{}, seed...))
}

// syntheticScope is the in-memory scope.
type syntheticScope struct {
	// key keys the HMAC that names an entry, so the map holds no second cleartext copy of a value.
	key []byte
	// seed, when non-nil, makes every draw deterministic (NewSeededSyntheticScope, and the scope seed
	// of NewKeyedSyntheticScope).
	seed []byte

	mu sync.Mutex
	// held maps HMAC(key, family, canonical) to the replacement drawn for that value.
	held map[[sha256.Size]byte]string
	// taken records every distinct replacement handed out, per family, so a second value never
	// receives one the first already holds.
	taken map[string]struct{}
}

func newSyntheticScope(seed []byte) *syntheticScope {
	key := make([]byte, sha256.Size)
	// crypto/rand.Read never returns an error and always fills the buffer (Go 1.24+).
	_, _ = rand.Read(key)
	return &syntheticScope{
		key:   key,
		seed:  seed,
		held:  make(map[[sha256.Size]byte]string),
		taken: make(map[string]struct{}),
	}
}

// Resolve returns the replacement held for (family, canonical), drawing one on first use.
func (s *syntheticScope) Resolve(family, canonical string, distinct bool, draw SyntheticDraw) (string, error) {
	if draw == nil {
		return "", fmt.Errorf("synthetic scope: no generator for a %s value", family)
	}
	id := s.entryID(family, canonical)

	s.mu.Lock()
	defer s.mu.Unlock()
	if v, ok := s.held[id]; ok {
		return v, nil
	}
	for attempt := 0; attempt < MaxSyntheticDraws; attempt++ {
		v, err := draw(s.source(family, canonical, attempt), attempt)
		if err != nil {
			return "", err
		}
		if distinct {
			k := family + "\x00" + v
			if _, dup := s.taken[k]; dup {
				continue
			}
			s.taken[k] = struct{}{}
		}
		s.held[id] = v
		return v, nil
	}
	return "", fmt.Errorf("%w: each of %d draws for a %s value produced a replacement that another %s value "+
		"in this run already holds; refusing rather than write two values as one",
		ErrSyntheticSpaceExhausted, MaxSyntheticDraws, family, family)
}

// entryID names a value without storing it: HMAC-SHA256(key, family || 0 || canonical).
func (s *syntheticScope) entryID(family, canonical string) [sha256.Size]byte {
	mac := hmac.New(sha256.New, s.key)
	mac.Write([]byte(family))
	mac.Write([]byte{0})
	mac.Write([]byte(canonical))
	var id [sha256.Size]byte
	copy(id[:], mac.Sum(nil))
	return id
}

// source is the randomness one draw reads: crypto/rand, or for a seeded scope a stream derived from
// (seed, family, canonical, attempt) alone, so that a value's replacement does not depend on which
// values were drawn before it.
func (s *syntheticScope) source(family, canonical string, attempt int) io.Reader {
	if s.seed == nil {
		return rand.Reader
	}
	mac := hmac.New(sha256.New, s.seed)
	mac.Write([]byte(family))
	mac.Write([]byte{0})
	mac.Write([]byte(canonical))
	mac.Write([]byte{0})
	var a [8]byte
	binary.BigEndian.PutUint64(a[:], uint64(attempt)) // #nosec G115 -- attempt is in [0, MaxSyntheticDraws)
	mac.Write(a[:])
	return &counterStream{key: mac.Sum(nil)}
}

// counterStream is SHA-256 in counter mode: block i is SHA-256(key || i). Deterministic and
// unbounded, which is all a seeded test draw needs. The one real redaction that reads it is a keyed
// scope's (NewKeyedSyntheticScope), where key is an HMAC under the operator's key.
type counterStream struct {
	key []byte
	ctr uint64
	buf []byte
}

func (c *counterStream) Read(p []byte) (int, error) {
	n := 0
	for n < len(p) {
		if len(c.buf) == 0 {
			block := make([]byte, 0, len(c.key)+8)
			block = append(block, c.key...)
			block = binary.BigEndian.AppendUint64(block, c.ctr)
			c.ctr++
			sum := sha256.Sum256(block)
			c.buf = sum[:]
		}
		k := copy(p[n:], c.buf)
		c.buf = c.buf[k:]
		n += k
	}
	return n, nil
}

// The operator-keyed scope (#1111; the decisions and their reasons are
// docs/proposals/SYNTHETIC_KEYED_SCOPE.md, sections 5 and 6).
//
// The synthetic strategy draws a fresh fake for each value in each run, so two exports redacted in
// two runs cannot be joined on their fakes. A keyed scope makes the fake a function of an operator's
// key and the value alone:
//
//	scopeSeed       = HMAC-SHA256(key, "ferret-scan/synthetic-keyed/v1")
//	stream(v, att)  = counterStream(HMAC-SHA256(scopeSeed, family || 0x00 || canonical || 0x00 || att))
//
// stream is the seeded scope's per-value stream (source above); only the seed and the label are new.
// The label separates the keyed streams from NewSeededSyntheticScope's: the same bytes as a key and
// as a test seed give different fakes. The label and the generators are part of the contract: a new
// label changes every fake and a changed generator changes its family's fakes, so either change
// ships as v2 under a new strategy name, beside v1 while v1 is documented.
//
// The draw is attempt 0 and is never re-drawn. The random scope re-draws a fake that another value of
// the family already holds, and which value keeps it then depends on which Resolve ran first: the
// worker pool's schedule. Kept as the first draw, a value's fake depends on the key and the value
// only, so the output is the same for any file order and any worker count; the cost is that two
// values can share one fake, merging their rows in a join on the output. The scope counts those
// merges per family (SyntheticMergeCounter), so that they can be disclosed as a number.

// keyedScopeLabel is the v1 label of the scope seed's derivation.
const keyedScopeLabel = "ferret-scan/synthetic-keyed/v1"

// MinSyntheticKeyBytes and MaxSyntheticKeyBytes bound the key NewKeyedSyntheticScope accepts: 32
// bytes, the SHA-256 output size and the usual floor for an HMAC key, to 512, the 1,024 hexadecimal
// digits the design note allows in a key file.
const (
	MinSyntheticKeyBytes = 32
	MaxSyntheticKeyBytes = 512
)

// ErrSyntheticKeyLength is wrapped by the error NewKeyedSyntheticScope returns for a key shorter than
// MinSyntheticKeyBytes or longer than MaxSyntheticKeyBytes. The message gives the key's length and
// never a byte of it.
var ErrSyntheticKeyLength = errors.New("synthetic redaction key has the wrong length")

// SyntheticMergeCounter is implemented by a scope that keeps a value's first draw even when another
// value of the family already holds that replacement (NewKeyedSyntheticScope).
type SyntheticMergeCounter interface {
	// SyntheticMerges returns, per family, the distinct values minus the distinct replacements the
	// scope has handed out, over the values whose replacement stands for an identity (Resolve's
	// distinct). The count depends on the set of values resolved, not on their order. A family with
	// no merge is absent. The map is a copy, and it holds family names and counts, never a value.
	SyntheticMerges() map[string]int
}

// NewKeyedSyntheticScope returns a scope whose replacement for a value is a function of key and
// the value alone (see the derivation above): the same key gives the same fakes in every process,
// for any file order and any worker count, and another key gives other fakes. key must hold
// MinSyntheticKeyBytes to MaxSyntheticKeyBytes bytes. It is not kept, and no error the scope returns
// and no formatting of the scope shows the key, its scope seed or a replacement the scope holds.
//
// Only the CLI builds one, from a key the operator supplies: TestOnlyCmdBuildsAKeyedSyntheticScope
// refuses a reference from any non-test file outside cmd/.
//
// kept (#1111): no production caller until the CLI half of #1111 builds the scope in cmd/.
func NewKeyedSyntheticScope(key []byte) (SyntheticScope, error) {
	switch n := len(key); {
	case n < MinSyntheticKeyBytes:
		return nil, fmt.Errorf("%w: %d bytes is too short, the minimum is %d", ErrSyntheticKeyLength, n, MinSyntheticKeyBytes)
	case n > MaxSyntheticKeyBytes:
		return nil, fmt.Errorf("%w: %d bytes is too long, the maximum is %d", ErrSyntheticKeyLength, n, MaxSyntheticKeyBytes)
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(keyedScopeLabel))
	return &keyedSyntheticScope{scope: newSyntheticScope(mac.Sum(nil)), merges: make(map[string]int)}, nil
}

// keyedSyntheticScope is the scope NewKeyedSyntheticScope returns.
type keyedSyntheticScope struct {
	// scope holds the entries, and its seed is the scope seed, so scope.source(family, canonical, 0)
	// is a value's stream. Its taken set records the replacements handed out, per family.
	scope *syntheticScope
	// merges counts, per family, the values whose first draw another value of the family already
	// held. Guarded by scope.mu.
	merges map[string]int
}

// Resolve returns the replacement held for (family, canonical), drawing it on first use from the
// value's stream at attempt 0. It never re-draws: a draw another value already holds is kept, and
// counted as a merge when distinct is true.
func (k *keyedSyntheticScope) Resolve(family, canonical string, distinct bool, draw SyntheticDraw) (string, error) {
	if draw == nil {
		return "", fmt.Errorf("synthetic scope: no generator for a %s value", family)
	}
	s := k.scope
	id := s.entryID(family, canonical)

	s.mu.Lock()
	defer s.mu.Unlock()
	if v, ok := s.held[id]; ok {
		return v, nil
	}
	v, err := draw(s.source(family, canonical, 0), 0)
	if err != nil {
		return "", err
	}
	if distinct {
		taken := family + "\x00" + v
		if _, dup := s.taken[taken]; dup {
			k.merges[family]++
		} else {
			s.taken[taken] = struct{}{}
		}
	}
	s.held[id] = v
	return v, nil
}

// SyntheticMerges implements SyntheticMergeCounter.
func (k *keyedSyntheticScope) SyntheticMerges() map[string]int {
	k.scope.mu.Lock()
	defer k.scope.mu.Unlock()
	out := make(map[string]int, len(k.merges))
	for family, n := range k.merges {
		out[family] = n
	}
	return out
}

// Format writes the same text for every verb, so a scope printed into a log or an error by mistake
// shows neither its scope seed (an HMAC of the key) nor the fakes it holds.
func (k *keyedSyntheticScope) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, "redactors.keyedSyntheticScope{key withheld}")
}
