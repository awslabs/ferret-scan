// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package redactors_test

import (
	"archive/zip"
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/core"
	"github.com/awslabs/ferret-scan/v2/internal/detector"
	"github.com/awslabs/ferret-scan/v2/internal/observability"
	"github.com/awslabs/ferret-scan/v2/internal/preprocessors"
	"github.com/awslabs/ferret-scan/v2/internal/redactors"
)

// #1111 piece 1: the operator-keyed synthetic scope, redactors.NewKeyedSyntheticScope
// (docs/proposals/SYNTHETIC_KEYED_SCOPE.md, sections 5 to 7). The keys are ASCII phrases of 32 bytes
// or more, so that a search for a leak can name what it looks for; none is key material. The values
// are synthetic (SSN 234-56-000N, example.org, 555-01NN, fictional names).

var (
	keyA       = []byte("ferret-scan #1111 test key A, at least 32 bytes")
	keyB       = []byte("ferret-scan #1111 test key B, at least 32 bytes")
	plantedKey = []byte("PLANTED#1111 marker key: no output may hold these bytes")
)

// keyedLabel is the v1 label as the design note writes it. It is repeated here, not read from the
// package, so that a change to the label fails this file: the label is part of the contract.
const keyedLabel = "ferret-scan/synthetic-keyed/v1"

func hmacSHA256(key []byte, msg string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(msg))
	return mac.Sum(nil)
}

func keyedScope(t testing.TB, key []byte) redactors.SyntheticScope {
	t.Helper()
	s, err := redactors.NewKeyedSyntheticScope(key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func mergesOf(t testing.TB, s redactors.SyntheticScope) map[string]int {
	t.Helper()
	mc, ok := s.(redactors.SyntheticMergeCounter)
	if !ok {
		t.Fatalf("the keyed scope does not count its merges (%T)", s)
	}
	return mc.SyntheticMerges()
}

// streamHex is a SyntheticDraw returning the first n bytes of the value's stream, hex-encoded: a
// replacement space so large that two values never share one.
func streamHex(n int) redactors.SyntheticDraw {
	return func(rnd io.Reader, _ int) (string, error) {
		b := make([]byte, n)
		if _, err := io.ReadFull(rnd, b); err != nil {
			return "", err
		}
		return hex.EncodeToString(b), nil
	}
}

// oneOf is a SyntheticDraw choosing one of choices by the stream's first byte.
func oneOf(choices ...string) redactors.SyntheticDraw {
	return func(rnd io.Reader, _ int) (string, error) {
		var b [1]byte
		if _, err := io.ReadFull(rnd, b[:]); err != nil {
			return "", err
		}
		return choices[int(b[0])%len(choices)], nil
	}
}

// The derivation is a contract (design note section 5): the scope seed is HMAC-SHA256(key, label), and
// a value's stream is SHA-256 in counter mode over HMAC-SHA256(scopeSeed, family 0x00 canonical 0x00
// attempt), attempt and counter as 8-byte big-endian. The wanted numbers were computed outside Go, with
// Python's hmac and hashlib from that formula alone: the first eight bytes of blocks 0 and 1 of the
// stream at attempt 0, as big-endian integers.
func TestKeyedScopeFollowsTheV1Derivation(t *testing.T) {
	key := []byte("ferret-scan #1111 known-answer key, not a secret")
	draw := func(rnd io.Reader, attempt int) (string, error) {
		if attempt != 0 {
			return "", fmt.Errorf("drawn at attempt %d", attempt)
		}
		var b [40]byte
		if _, err := io.ReadFull(rnd, b[:]); err != nil {
			return "", err
		}
		return fmt.Sprintf("%d-%d", binary.BigEndian.Uint64(b[0:8]), binary.BigEndian.Uint64(b[32:40])), nil
	}
	s := keyedScope(t, key)
	for _, c := range []struct{ family, canonical, want string }{
		{"SSN", "234560001", "881480799498346408-13975248044264055744"},
		{"EMAIL", "dana.whitfield@example.org", "8348086024798577929-11003825249913923362"},
	} {
		got, err := s.Resolve(c.family, c.canonical, true, draw)
		if err != nil {
			t.Fatal(err)
		}
		if got != c.want {
			t.Errorf("%s %s: drew %s, the v1 derivation gives %s", c.family, c.canonical, got, c.want)
		}
	}
	// The same bytes as a test seed draw without the label (computed the same way): the label is
	// what keeps an operator key and the golden corpus's seed apart.
	seeded, err := redactors.NewSeededSyntheticScope(key).Resolve("SSN", "234560001", true, draw)
	if err != nil {
		t.Fatal(err)
	}
	if want := "13403134281909488495-18260745048932202293"; seeded != want {
		t.Errorf("the seeded scope drew %s, want %s", seeded, want)
	}

	// And it IS the seeded scope's stream under the scope seed: every value agrees, since a 16-byte
	// draw never repeats and so the seeded scope never re-draws either.
	keyed, under := keyedScope(t, keyA), redactors.NewSeededSyntheticScope(hmacSHA256(keyA, keyedLabel))
	for i := 0; i < 64; i++ {
		family := []string{"SSN", "EMAIL", "PERSON_NAME", "IP_ADDRESS"}[i%4]
		canonical := fmt.Sprintf("value-%02d", i)
		a, err := keyed.Resolve(family, canonical, true, streamHex(16))
		if err != nil {
			t.Fatal(err)
		}
		b, err := under.Resolve(family, canonical, true, streamHex(16))
		if err != nil {
			t.Fatal(err)
		}
		if a != b {
			t.Fatalf("%s %s: the keyed scope drew %s, the seeded stream under its scope seed %s", family, canonical, a, b)
		}
	}
}

// One key gives one replacement per value in every scope built with it; another key, the same bytes
// used as a test seed, and the random scope all give other replacements.
func TestKeyedScopeSeparatesKeysAndTheTestSeed(t *testing.T) {
	values := make([]string, 64)
	for i := range values {
		values[i] = fmt.Sprintf("2345600%02d", i)
	}
	resolveAll := func(s redactors.SyntheticScope) []string {
		out := make([]string, len(values))
		for i, v := range values {
			r, err := s.Resolve("SSN", v, true, streamHex(16))
			if err != nil {
				t.Fatal(err)
			}
			out[i] = r
		}
		return out
	}
	a1, a2 := resolveAll(keyedScope(t, keyA)), resolveAll(keyedScope(t, keyA))
	b := resolveAll(keyedScope(t, keyB))
	seeded := resolveAll(redactors.NewSeededSyntheticScope(keyA))
	random := resolveAll(redactors.NewSyntheticScope())
	for i := range values {
		if a1[i] != a2[i] {
			t.Errorf("value %d: two scopes under one key drew %q and %q", i, a1[i], a2[i])
		}
		if b[i] == a1[i] {
			t.Errorf("value %d: keys A and B drew one replacement", i)
		}
		if seeded[i] == a1[i] {
			t.Errorf("value %d: key A and the test seed of the same bytes drew one replacement", i)
		}
		if random[i] == a1[i] {
			t.Errorf("value %d: the random scope drew key A's replacement", i)
		}
	}
}

// keyMarks are the spellings of key that must appear nowhere (design note section 6): the key, a
// prefix, its hex in either case and each half of it, base64, a SHA-256 of it, and the scope seed
// derived from it; for the key and the seed also the way %v prints a []byte ("[80 76 ..."), cut
// after eight bytes so that a prefix is found too.
func keyMarks(key []byte) map[string]string {
	h := hex.EncodeToString(key)
	sum := sha256.Sum256(key)
	seed := hmacSHA256(key, keyedLabel)
	goBytes := func(b []byte) string { return strings.TrimSuffix(fmt.Sprint(b[:8]), "]") }
	return map[string]string{
		"the key":                         string(key),
		"the key's first 8 bytes":         string(key[:8]),
		"the key's hex":                   h,
		"the key's hex in upper case":     strings.ToUpper(h),
		"the first half of its hex":       h[:len(h)/2],
		"the second half of its hex":      h[len(h)/2:],
		"its first 16 hex digits":         h[:16],
		"its base64":                      base64.StdEncoding.EncodeToString(key),
		"its unpadded base64":             base64.RawStdEncoding.EncodeToString(key),
		"its URL-safe base64":             base64.RawURLEncoding.EncodeToString(key),
		"its SHA-256 in hex":              hex.EncodeToString(sum[:]),
		"the key as %v prints a []byte":   goBytes(key),
		"the scope seed":                  string(seed),
		"the scope seed's hex":            hex.EncodeToString(seed),
		"the scope seed's upper-case hex": strings.ToUpper(hex.EncodeToString(seed)),
		"the scope seed's base64":         base64.StdEncoding.EncodeToString(seed),
		"the seed as %v prints a []byte":  goBytes(seed),
		"the seed's first 16 hex digits":  hex.EncodeToString(seed[:8]),
		"the key's SHA-256 as raw bytes":  string(sum[:]),
		"the key's SHA-256 in upper case": strings.ToUpper(hex.EncodeToString(sum[:])),
		"the key's SHA-256 as %v prints":  goBytes(sum[:]),
	}
}

func assertNoKeyIn(t *testing.T, where string, text []byte, marks map[string]string) {
	t.Helper()
	for what, m := range marks {
		if bytes.Contains(text, []byte(m)) {
			t.Errorf("%s holds %s", where, what)
		}
	}
}

// A key outside 32..512 bytes is refused, with its length and never a byte of it in the message.
func TestKeyedScopeRefusesAKeyOfTheWrongLength(t *testing.T) {
	long := bytes.Repeat(plantedKey, 1+redactors.MaxSyntheticKeyBytes/len(plantedKey))
	for _, c := range []struct {
		key  []byte
		word string // "" for a key that is accepted
	}{
		{nil, "too short"},
		{plantedKey[:1], "too short"},
		{plantedKey[:redactors.MinSyntheticKeyBytes-1], "too short"},
		{plantedKey[:redactors.MinSyntheticKeyBytes], ""},
		{long[:redactors.MaxSyntheticKeyBytes], ""},
		{long[:redactors.MaxSyntheticKeyBytes+1], "too long"},
		{long, "too long"},
	} {
		s, err := redactors.NewKeyedSyntheticScope(c.key)
		if c.word == "" {
			if err != nil || s == nil {
				t.Errorf("a %d-byte key was refused: %v", len(c.key), err)
			}
			continue
		}
		if s != nil {
			t.Errorf("a %d-byte key returned a scope beside its error", len(c.key))
		}
		if !errors.Is(err, redactors.ErrSyntheticKeyLength) {
			t.Errorf("a %d-byte key: err = %v, want ErrSyntheticKeyLength", len(c.key), err)
			continue
		}
		msg := err.Error()
		if !strings.Contains(msg, c.word) || !strings.Contains(msg, strconv.Itoa(len(c.key))+" bytes") {
			t.Errorf("a %d-byte key: %q does not say %q with the length", len(c.key), msg, c.word)
		}
		if len(c.key) >= 16 {
			assertNoKeyIn(t, fmt.Sprintf("the error for a %d-byte key", len(c.key)), []byte(msg), keyMarks(c.key))
		}
	}
}

// No re-draw (design note section 5): a value keeps its attempt-0 draw even when another value of the
// family holds it, nothing is refused, and the merge is counted -- distinct values minus distinct
// replacements, for the families whose replacement stands for an identity only.
func TestKeyedScopeKeepsTheFirstDrawAndCountsTheMerge(t *testing.T) {
	var attempts []int
	same := func(_ io.Reader, attempt int) (string, error) {
		attempts = append(attempts, attempt)
		return "the one replacement", nil
	}
	s := keyedScope(t, keyA)
	for i := 0; i < 10; i++ {
		v, err := s.Resolve("TINY", fmt.Sprintf("value-%d", i), true, same)
		if err != nil {
			t.Fatalf("value %d was refused: %v", i, err)
		}
		if v != "the one replacement" {
			t.Fatalf("value %d got %q", i, v)
		}
	}
	if _, err := s.Resolve("TINY", "value-3", true, same); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(attempts, make([]int, 10)) {
		t.Errorf("draws by attempt %v, want ten at attempt 0: one per value, none for a value already held", attempts)
	}
	for i := 0; i < 5; i++ {
		if _, err := s.Resolve("INTELLECTUAL_PROPERTY", fmt.Sprintf("Mark %d(tm)", i), false, same); err != nil {
			t.Fatal(err)
		}
	}
	merges := mergesOf(t, s)
	if want := map[string]int{"TINY": 9}; !reflect.DeepEqual(merges, want) {
		t.Errorf("merges = %v, want %v (10 values, 1 replacement; a shared notice is no merge)", merges, want)
	}
	merges["TINY"] = 0
	if again := mergesOf(t, s); again["TINY"] != 9 {
		t.Errorf("changing the returned map changed the scope's count: %v", again)
	}
	// The random scope refuses the second value instead: the difference is the design.
	r := redactors.NewSyntheticScope()
	if _, err := r.Resolve("TINY", "value-0", true, same); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Resolve("TINY", "value-1", true, same); !errors.Is(err, redactors.ErrSyntheticSpaceExhausted) {
		t.Errorf("the random scope gave a second value the first one's replacement: %v", err)
	}
	if _, ok := r.(redactors.SyntheticMergeCounter); ok {
		t.Error("the random scope counts merges; it never makes one")
	}
}

// Without a re-draw, which value is resolved first decides nothing: every order and every number of
// goroutines gives each value the same replacement and the same merge count.
func TestKeyedScopeIsTheSameInAnyOrderAndAnyConcurrency(t *testing.T) {
	const n = 40
	draw := oneOf("a", "b", "c", "d") // 40 values over 4 replacements: merges are certain
	type outcome struct {
		got    map[string]string
		merges map[string]int
	}
	run := func(order []int, workers int) outcome {
		s := keyedScope(t, keyA)
		var mu sync.Mutex
		got := map[string]string{}
		queue := make(chan int)
		var wg sync.WaitGroup
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := range queue {
					// Every value twice, the second time from another goroutine's turn.
					for _, v := range []string{fmt.Sprintf("value-%02d", i), fmt.Sprintf("value-%02d", (i*7)%n)} {
						r, err := s.Resolve("TINY", v, true, draw)
						if err != nil {
							t.Error(err)
							return
						}
						mu.Lock()
						if prev, ok := got[v]; ok && prev != r {
							t.Errorf("%s got %q, then %q", v, prev, r)
						}
						got[v] = r
						mu.Unlock()
					}
				}
			}()
		}
		for _, i := range order {
			queue <- i
		}
		close(queue)
		wg.Wait()
		return outcome{got, mergesOf(t, s)}
	}
	forward := make([]int, n)
	for i := range forward {
		forward[i] = i
	}
	ref := run(forward, 1)
	fakes := map[string]bool{}
	for _, r := range ref.got {
		fakes[r] = true
	}
	if len(ref.got) != n {
		t.Fatalf("%d values resolved, want %d", len(ref.got), n)
	}
	if want := n - len(fakes); ref.merges["TINY"] != want || want == 0 {
		t.Fatalf("merges = %v, want TINY: %d (distinct values minus distinct replacements, and not 0)", ref.merges, want)
	}
	rng := rand.New(rand.NewPCG(1111, 1))
	reversed := make([]int, n)
	for i := range reversed {
		reversed[i] = n - 1 - i
	}
	for name, o := range map[string]outcome{
		"reversed":                    run(reversed, 1),
		"shuffled":                    run(rng.Perm(n), 1),
		"8 goroutines, shuffled":      run(rng.Perm(n), 8),
		"8 goroutines, reversed":      run(reversed, 8),
		"64 goroutines, shuffled":     run(rng.Perm(n), 64),
		"64 goroutines, shuffled too": run(rng.Perm(n), 64),
	} {
		if !reflect.DeepEqual(o.got, ref.got) {
			t.Errorf("%s: the replacements differ from the forward run", name)
		}
		if !reflect.DeepEqual(o.merges, ref.merges) {
			t.Errorf("%s: merges %v, the forward run %v", name, o.merges, ref.merges)
		}
	}
}

// A scope printed by mistake shows nothing it holds, under any verb, and its errors carry no key.
func TestKeyedScopeFormatsAndFailsWithoutKeyMaterial(t *testing.T) {
	s := keyedScope(t, plantedKey)
	held, err := s.Resolve("SSN", "234560001", true, streamHex(16))
	if err != nil {
		t.Fatal(err)
	}
	marks := keyMarks(plantedKey)
	marks["a replacement the scope holds"] = held
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d"} {
		assertNoKeyIn(t, "fmt.Sprintf(\""+verb+"\", scope)", []byte(fmt.Sprintf(verb, s)), marks)
		assertNoKeyIn(t, "the scope in a struct under "+verb, []byte(fmt.Sprintf(verb, struct{ S redactors.SyntheticScope }{s})), marks)
	}
	if _, err := s.Resolve("SSN", "234560002", true, nil); err == nil {
		t.Error("a nil generator was accepted")
	} else {
		assertNoKeyIn(t, "the error for a nil generator", []byte(fmt.Sprintf("%+v", err)), marks)
	}
	boom := errors.New("name database unavailable")
	if _, err := s.Resolve("PERSON_NAME", "dana whitfield", true, func(io.Reader, int) (string, error) { return "", boom }); !errors.Is(err, boom) {
		t.Errorf("err = %v, want the generator's error", err)
	} else {
		assertNoKeyIn(t, "a generator's error", []byte(fmt.Sprintf("%+v", err)), marks)
	}
	// Nothing was stored for the failed draw, and it is no merge.
	if v, err := s.Resolve("PERSON_NAME", "dana whitfield", true, oneOf("Anna Jones")); err != nil || v != "Anna Jones" {
		t.Errorf("after a failed draw: %q, %v", v, err)
	}
	if m := mergesOf(t, s); len(m) != 0 {
		t.Errorf("merges = %v, want none", m)
	}
}

// ---- End to end, over the CLI's registry (core.NewDefaultRedactionManager). ----

// keyedFile is one input of the end-to-end runs: a file and the findings a scan reported in it.
type keyedFile struct {
	name string
	body []byte
	ms   []detector.Match
}

func finding(text, typ string, line int, fullLine string) detector.Match {
	return detector.Match{Text: text, Type: typ, Confidence: 95, LineNumber: line,
		Context: detector.ContextInfo{FullLine: fullLine}}
}

// keyedNameFiles x keyedNamesPerFile single-word names: a single-word fake is one of 5,301 first
// names, so among 300 two are all but certain to draw one fake, and in different files, which is
// where a re-draw would make the file order matter.
const (
	keyedNameFiles    = 30
	keyedNamesPerFile = 10
)

// keyedFiles is the input of every end-to-end run: values in several spellings and five formats, and
// the names. It is a function of nothing, so a child process builds the same findings.
func keyedFiles(t *testing.T) []keyedFile {
	l1 := "SSN 234-56-0001, also written 234 56 0001"
	l2 := "Contact dana.whitfield@example.org or 212-555-0101"
	l3 := "Card 4111 1111 1111 1111 seen from 10.1.2.3"
	l4 := "Name: Dana Whitfield"
	c2, c3 := "1,234-56-0001,dana.whitfield@example.org", "2,234-56-0002,lee.okafor@example.org"
	files := []keyedFile{
		{"a.txt", []byte(l1 + "\n" + l2 + "\n" + l3 + "\n" + l4 + "\n"), []detector.Match{
			finding("234-56-0001", "SSN", 1, l1), finding("234 56 0001", "SSN", 1, l1),
			finding("dana.whitfield@example.org", "EMAIL", 2, l2), finding("212-555-0101", "PHONE", 2, l2),
			finding("4111 1111 1111 1111", "VISA", 3, l3), finding("10.1.2.3", "IP_ADDRESS", 3, l3),
			finding("Dana Whitfield", "PERSON_NAME", 4, l4)}},
		{"b.csv", []byte("id,ssn,email\n" + c2 + "\n" + c3 + "\n"), []detector.Match{
			finding("234-56-0001", "SSN", 2, c2), finding("dana.whitfield@example.org", "EMAIL", 2, c2),
			finding("234-56-0002", "SSN", 3, c3), finding("lee.okafor@example.org", "EMAIL", 3, c3)}},
		{"c.svg", []byte(`<svg xmlns="http://www.w3.org/2000/svg"><text x="1" y="20">SSN 234-56-0001</text></svg>` + "\n"),
			[]detector.Match{finding("234-56-0001", "SSN", 1, "SSN 234-56-0001")}},
		{"d.rtf", []byte(`{\rtf1\ansi{\fonttbl\f0 Helvetica;}\f0 SSN 234-56-0002\par}` + "\n"),
			[]detector.Match{finding("234-56-0002", "SSN", 1, "SSN 234-56-0002")}},
		{"e.docx", minimalDocx(t, "SSN 234-56-0001 for Dana Whitfield"), []detector.Match{
			finding("234-56-0001", "SSN", 1, "SSN 234-56-0001 for Dana Whitfield"),
			finding("Dana Whitfield", "PERSON_NAME", 1, "SSN 234-56-0001 for Dana Whitfield")}},
	}
	for f := 0; f < keyedNameFiles; f++ {
		var body strings.Builder
		var ms []detector.Match
		for i := 0; i < keyedNamesPerFile; i++ {
			name := fmt.Sprintf("Quillon%03d", f*keyedNamesPerFile+i)
			line := "Name: " + name
			body.WriteString(line + "\n")
			ms = append(ms, finding(name, "PERSON_NAME", i+1, line))
		}
		files = append(files, keyedFile{fmt.Sprintf("names-%02d.txt", f), []byte(body.String()), ms})
	}
	return files
}

// keyedRunOut is what one run wrote: each output file, the audit log, the audit log's records (the
// parts that are a function of the input and the key), and the scope's merge count.
type keyedRunOut struct {
	files    map[string][]byte
	auditRaw []byte
	audit    map[string][]string
	merges   map[string]int
	scope    redactors.SyntheticScope
}

// redactAsThePoolDoes is parallel.WorkerPool.performInlineRedaction for one file: the redactor the
// manager dispatches to (RedactorFor), RedactContent when it has one and RedactDocument otherwise, and
// the result recorded in the manager's audit log (AddRedactionResult).
func redactAsThePoolDoes(m *redactors.RedactionManager, in, out string, ms []detector.Match) error {
	r, err := m.RedactorFor(in, redactors.RedactionSynthetic, ms)
	if err != nil {
		return err
	}
	var res *redactors.RedactionResult
	if cr, ok := r.(redactors.ContentRedactor); ok {
		raw, rerr := os.ReadFile(in)
		if rerr != nil {
			return rerr
		}
		content := &preprocessors.ProcessedContent{OriginalPath: in, Filename: filepath.Base(in), Text: string(raw), Success: true}
		res, err = cr.RedactContent(content, out, ms, redactors.RedactionSynthetic)
	} else {
		res, err = r.RedactDocument(in, out, ms, redactors.RedactionSynthetic)
	}
	if err != nil {
		return err
	}
	if res == nil || !res.Success {
		return errors.New("the redactor did not report success")
	}
	m.AddRedactionResult(in, out, res)
	return nil
}

// keyedRun redacts files, written under in, with one manager holding a keyed scope under key, the way
// the CLI's worker pool does: workers goroutines take the files from one queue in order and share the
// manager. It writes the copies under out/files and the audit log to out/audit.json.
func keyedRun(t *testing.T, key []byte, files []keyedFile, in, out string, order []int, workers int, observer observability.Observer) keyedRunOut {
	t.Helper()
	scope, err := redactors.NewKeyedSyntheticScope(key)
	if err != nil {
		t.Fatal(err)
	}
	m, _, err := core.NewDefaultRedactionManager(filepath.Join(out, "files"), redactors.RedactionSynthetic, observer)
	if err != nil {
		t.Fatal(err)
	}
	m.SetSyntheticScope(scope)
	queue := make(chan int)
	errs := make([]error, len(files))
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range queue {
				errs[i] = redactAsThePoolDoes(m, filepath.Join(in, files[i].name), filepath.Join(out, "files", files[i].name), files[i].ms)
			}
		}()
	}
	for _, i := range order {
		queue <- i
	}
	close(queue)
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("%s: %v", files[i].name, err)
		}
	}
	if err := m.ExportAuditLog(filepath.Join(out, "audit.json")); err != nil {
		t.Fatal(err)
	}
	run := readKeyedRun(t, files, out)
	run.merges, run.scope = mergesOf(t, scope), scope
	return run
}

// readKeyedRun reads back what a run wrote under out (merges and scope are left to the caller).
func readKeyedRun(t *testing.T, files []keyedFile, out string) keyedRunOut {
	t.Helper()
	run := keyedRunOut{files: map[string][]byte{}}
	for _, f := range files {
		b, err := os.ReadFile(filepath.Join(out, "files", f.name))
		if err != nil {
			t.Fatal(err)
		}
		run.files[f.name] = b
	}
	raw, err := os.ReadFile(filepath.Join(out, "audit.json"))
	if err != nil {
		t.Fatal(err)
	}
	var log struct {
		AuditLogs map[string]struct {
			OriginalPath      string `json:"original_path"`
			RedactedFileHash  string `json:"redacted_file_hash"`
			ContentRedactions []struct {
				DataType     string `json:"data_type"`
				RedactedText string `json:"redacted_text"`
			} `json:"content_redactions"`
		} `json:"audit_logs"`
	}
	if err := json.Unmarshal(raw, &log); err != nil {
		t.Fatal(err)
	}
	run.auditRaw, run.audit = raw, map[string][]string{}
	for _, doc := range log.AuditLogs {
		recs := []string{"redacted_file_hash=" + doc.RedactedFileHash}
		for _, c := range doc.ContentRedactions {
			recs = append(recs, c.DataType+"="+c.RedactedText)
		}
		sort.Strings(recs)
		run.audit[filepath.Base(doc.OriginalPath)] = recs
	}
	if len(run.audit) != len(files) {
		t.Fatalf("the audit log records %d files, want %d", len(run.audit), len(files))
	}
	return run
}

// sameRun asserts that got wrote what want wrote: every file byte for byte, the same audit records,
// the same merge count.
func sameRun(t *testing.T, what string, got, want keyedRunOut) {
	t.Helper()
	for name, w := range want.files {
		if g := got.files[name]; !bytes.Equal(g, w) {
			t.Errorf("%s: %s differs from the reference run (%d bytes, the reference %d):\n%s\n---\n%s",
				what, name, len(g), len(w), docText(t, name, g), docText(t, name, w))
		}
	}
	if !reflect.DeepEqual(got.audit, want.audit) {
		t.Errorf("%s: the audit log's records differ from the reference run", what)
	}
	if !reflect.DeepEqual(got.merges, want.merges) {
		t.Errorf("%s: merges %v, the reference run %v", what, got.merges, want.merges)
	}
}

// docText is what a reader of an output sees: the file, or a .docx's document part.
func docText(t *testing.T, name string, b []byte) string {
	t.Helper()
	if !strings.HasSuffix(name, ".docx") {
		return string(b)
	}
	return string(zipParts(t, b)["word/document.xml"])
}

// zipParts inflates every part of a zip archive.
func zipParts(t *testing.T, b []byte) map[string][]byte {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	parts := map[string][]byte{}
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			t.Fatal(err)
		}
		parts[f.Name] = data
	}
	return parts
}

// checkKeyedRun asserts that a run redacted every value, and that the input exercised the no-retry
// rule: some PERSON_NAME fake was drawn for two names in two different files.
func checkKeyedRun(t *testing.T, files []keyedFile, run keyedRunOut) {
	t.Helper()
	filesOfFake := map[string]map[string]bool{}
	for _, f := range files {
		text := docText(t, f.name, run.files[f.name])
		for _, m := range f.ms {
			if strings.Contains(text, m.Text) {
				t.Errorf("%s: %s survived", f.name, m.Text)
			}
		}
		if !strings.HasPrefix(f.name, "names-") {
			continue
		}
		for _, line := range strings.Split(strings.TrimSpace(text), "\n") {
			fake := strings.TrimPrefix(line, "Name: ")
			if filesOfFake[fake] == nil {
				filesOfFake[fake] = map[string]bool{}
			}
			filesOfFake[fake][f.name] = true
		}
	}
	if run.merges["PERSON_NAME"] == 0 {
		t.Fatalf("merges = %v: no two names drew one fake, so this input does not exercise the no-retry rule", run.merges)
	}
	crossFile := false
	for _, in := range filesOfFake {
		crossFile = crossFile || len(in) > 1
	}
	if !crossFile {
		t.Fatal("no fake was drawn for names in two files, so the file order cannot matter to this input")
	}
}

// isolateHome points the home and config directories at empty directories for the test and for
// any child it starts.
func isolateHome(t *testing.T) {
	t.Helper()
	root := t.TempDir()
	for _, v := range []string{"HOME", "USERPROFILE", "XDG_CONFIG_HOME", "APPDATA", "FERRET_CONFIG_DIR"} {
		dir := filepath.Join(root, v)
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		t.Setenv(v, dir)
	}
}

func writeInputs(t *testing.T, files []keyedFile) string {
	t.Helper()
	in := t.TempDir()
	for _, f := range files {
		if err := os.WriteFile(filepath.Join(in, f.name), f.body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return in
}

// fileOrder returns 0..n-1, or n-1..0.
func fileOrder(n int, reversed bool) []int {
	order := make([]int, n)
	for i := range order {
		order[i] = i
		if reversed {
			order[i] = n - 1 - i
		}
	}
	return order
}

// The reproducibility the keyed scope exists for: one key and one input give the same bytes for 1 and
// 8 workers and any file order, and the input holds merges, where a re-draw would make the order matter
// (two names drawing one fake: whichever was redacted first would keep it). Another key gives other
// bytes in every file, and the default manager still draws at random.
func TestAKeyedRunIsTheSameForAnyWorkerCountAndFileOrder(t *testing.T) {
	isolateHome(t)
	files := keyedFiles(t)
	in := writeInputs(t, files)
	ref := keyedRun(t, keyA, files, in, t.TempDir(), fileOrder(len(files), false), 1, nil)
	checkKeyedRun(t, files, ref)
	t.Logf("key A over %d files: merges %v", len(files), ref.merges)
	rng := rand.New(rand.NewPCG(1111, 8))
	sameRun(t, "8 workers, files reversed", keyedRun(t, keyA, files, in, t.TempDir(), fileOrder(len(files), true), 8, nil), ref)
	sameRun(t, "8 workers, files shuffled", keyedRun(t, keyA, files, in, t.TempDir(), rng.Perm(len(files)), 8, nil), ref)
	sameRun(t, "1 worker, files shuffled", keyedRun(t, keyA, files, in, t.TempDir(), rng.Perm(len(files)), 1, nil), ref)

	other := keyedRun(t, keyB, files, in, t.TempDir(), fileOrder(len(files), false), 1, nil)
	for _, f := range files {
		if bytes.Equal(other.files[f.name], ref.files[f.name]) {
			t.Errorf("%s: keys A and B wrote the same bytes", f.name)
		}
	}

	// synthetic, with no key, is unchanged: a fresh manager draws at random.
	random := func() string {
		out := filepath.Join(t.TempDir(), "a.txt")
		redactWith(t, defaultManager(t), filepath.Join(in, "a.txt"), out, files[0].ms)
		b, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	if r1, r2 := random(), random(); r1 == r2 || r1 == string(ref.files["a.txt"]) {
		t.Error("the default manager's synthetic run repeated a run: it no longer draws at random")
	}
}

// The child-process protocol of the two tests below: the test binary is re-run with the key name,
// the worker count and the file order in keyedChildEnv ("a/8/reversed"), the inputs' directory in
// keyedChildInEnv, and its own output directory in keyedChildOutEnv. The key itself never crosses.
const (
	keyedChildEnv    = "FERRET_SCAN_TEST_KEYED_SCOPE_CHILD"
	keyedChildInEnv  = "FERRET_SCAN_TEST_KEYED_SCOPE_IN"
	keyedChildOutEnv = "FERRET_SCAN_TEST_KEYED_SCOPE_OUT"
	keyedChildDone   = "keyed child run done: "
)

// keyedChild runs the child's half when this process is a child, and reports whether it was. The child
// runs with the debug observer on its stderr, as --debug does, writes its merge count beside the run,
// and prints the scope and the errors a careless log line would.
func keyedChild(t *testing.T) bool {
	spec := os.Getenv(keyedChildEnv)
	if spec == "" {
		return false
	}
	parts := strings.Split(spec, "/")
	if len(parts) != 3 {
		t.Fatalf("%s = %q, want key/workers/order", keyedChildEnv, spec)
	}
	key := map[string][]byte{"a": keyA, "b": keyB, "planted": plantedKey}[parts[0]]
	workers, err := strconv.Atoi(parts[1])
	if key == nil || err != nil {
		t.Fatalf("%s = %q, want a key name and a worker count", keyedChildEnv, spec)
	}
	files := keyedFiles(t)
	out := os.Getenv(keyedChildOutEnv)
	run := keyedRun(t, key, files, os.Getenv(keyedChildInEnv), out, fileOrder(len(files), parts[2] == "reversed"),
		workers, observability.New(true, os.Stderr))
	merges, err := json.Marshal(run.merges)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(out, "merges.json"), merges, 0o600); err != nil {
		t.Fatal(err)
	}
	fmt.Printf("scope: %v %+v %#v %s %q %x %d; merges: %s\n", run.scope, run.scope, run.scope, run.scope, run.scope, run.scope, run.scope, merges)
	_, short := redactors.NewKeyedSyntheticScope(key[:redactors.MinSyntheticKeyBytes-1])
	_, long := redactors.NewKeyedSyntheticScope(bytes.Repeat(key, 1+redactors.MaxSyntheticKeyBytes/len(key)))
	fmt.Fprintf(os.Stderr, "errors: %v; %+v\n", short, long)
	fmt.Println(keyedChildDone + spec)
	return true
}

// runKeyedChild re-runs this test binary as a child (keyedChild) and returns what it wrote, its stdout
// and its stderr.
func runKeyedChild(t *testing.T, test, spec, in string, files []keyedFile) (keyedRunOut, []byte, []byte) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	cmd := exec.Command(exe, "-test.run=^"+test+"$")
	cmd.Env = append(os.Environ(), keyedChildEnv+"="+spec, keyedChildInEnv+"="+in, keyedChildOutEnv+"="+out)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("child %s: %v\nstdout:\n%s\nstderr:\n%s", spec, err, stdout.Bytes(), stderr.Bytes())
	}
	if !bytes.Contains(stdout.Bytes(), []byte(keyedChildDone+spec)) {
		t.Fatalf("child %s did not do its run:\n%s", spec, stdout.Bytes())
	}
	run := readKeyedRun(t, files, out)
	raw, err := os.ReadFile(filepath.Join(out, "merges.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &run.merges); err != nil {
		t.Fatal(err)
	}
	return run, stdout.Bytes(), stderr.Bytes()
}

// What a run writes is a function of the key and the input, not of the process: not of the scope's
// random entry key, map order or the address space. Two child processes with key A -- 1 worker in file
// order, 8 workers in reverse -- write what this process writes, byte for byte.
func TestAKeyedRunIsTheSameInTwoProcesses(t *testing.T) {
	if keyedChild(t) {
		return
	}
	isolateHome(t)
	files := keyedFiles(t)
	in := writeInputs(t, files)
	ref := keyedRun(t, keyA, files, in, t.TempDir(), fileOrder(len(files), false), 1, nil)
	checkKeyedRun(t, files, ref)
	for _, spec := range []string{"a/1/forward", "a/8/reversed"} {
		got, _, _ := runKeyedChild(t, "TestAKeyedRunIsTheSameInTwoProcesses", spec, in, files)
		sameRun(t, "child process "+spec, got, ref)
	}
}

// A planted key, searched for in every spelling the design note forbids (section 6) wherever a run
// writes: the stdout and stderr of a child process that runs with the debug observer on stderr and
// prints its scope and its key errors as a careless log line would, every output file (a .docx's parts
// inflated, since a search of the compressed bytes finds nothing), and the audit log.
func TestAPlantedKeyIsInNoOutput(t *testing.T) {
	if keyedChild(t) {
		return
	}
	isolateHome(t)
	files := keyedFiles(t)
	in := writeInputs(t, files)
	run, stdout, stderr := runKeyedChild(t, "TestAPlantedKeyIsInNoOutput", "planted/8/forward", in, files)
	checkKeyedRun(t, files, run)
	// The search is not vacuous: the child printed its scope and its errors, and the observer wrote.
	for _, want := range []string{"scope: ", "merges: "} {
		if !bytes.Contains(stdout, []byte(want)) {
			t.Fatalf("the child's stdout has no %q line:\n%s", want, stdout)
		}
	}
	if !bytes.Contains(stderr, []byte("errors: ")) || !bytes.Contains(stderr, []byte(`"component"`)) {
		t.Fatalf("the child's stderr lacks its error line or the debug observer's records:\n%s", stderr)
	}
	marks := keyMarks(plantedKey)
	assertNoKeyIn(t, "the child's stdout", stdout, marks)
	assertNoKeyIn(t, "the child's stderr", stderr, marks)
	assertNoKeyIn(t, "the audit log", run.auditRaw, marks)
	for name, b := range run.files {
		assertNoKeyIn(t, name, b, marks)
		if strings.HasSuffix(name, ".docx") {
			for part, data := range zipParts(t, b) {
				assertNoKeyIn(t, name+"!"+part, data, marks)
			}
		}
	}
}
