// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package context

import (
	"math/rand"
	"strings"
	"testing"
)

// Tests for PlainAssignmentLine (#1280, step 3). The values are one letter: the function reads the
// shape of the line start and never the value.

func TestPlainAssignmentLineShapes(t *testing.T) {
	for _, c := range []struct {
		line    string
		delim   byte
		valueAt int
	}{
		{"K=v", '=', 2},
		{"DB_PASSWORD=v", '=', 12},
		{"  K=v", '=', 4},
		{"\tK=v", '=', 3},
		{"K = v", '=', 3},
		{"K\t=\tv", '=', 3},
		{"_K=v", '=', 3},
		{"a1=v", '=', 3},
		{"K=", '=', 2},
		{"K==v", '=', 2},
		{"K=v W=x ./run", '=', 2},
		{"key: v", ':', 4},
		{"  key: v", ':', 6},
		{"key : v", ':', 5},
		{"key:v", ':', 4},
		{"Note: see K=v", ':', 5},
		{"https://a.b/c?K=v", ':', 6},
		{"INFO: K=v", ':', 5},
		{`C:\app\run.exe --K=v`, ':', 2},
		// What `\s` of the pattern takes besides a blank and a tab.
		{"\fK=v", '=', 3},
		{"K\r=v", '=', 3},
		{"K=v\r", '=', 2},
	} {
		delim, valueAt := PlainAssignmentLine(c.line)
		if delim != c.delim || valueAt != c.valueAt {
			t.Errorf("%q: delimiter %q at %d, want %q at %d", c.line, delim, valueAt, c.delim, c.valueAt)
		}
	}
	for _, line := range []string{
		"", " ", "K", "K v", "K v=1", "=v", ": v", "1K=v", "-K=v", ".K=v", "$K=v", "$env:K = v", `"K": "v"`, "'K'=v",
		// The forms AssignmentFormLine takes, and a command that holds an assignment.
		"export K=v", "ENV K=v", "- K=v", "a.b=v", "db-password=v", "mysql --password=v", "cd /srv; K=v", "RUN K=v ./configure",
		"# K=v", "; K=v", "// K=v", "<K=v>", "[K=v]", "K[0]=v", "K+=v", "K?=v",
		// A vertical tab and a no-break space are not `\s`, and a letter outside ASCII is no identifier.
		"\vK=v", "K\v=v", "\u00a0K=v", "K\u00a0=v", "\u00e9K=v", "K\u00e9=v",
	} {
		if delim, valueAt := PlainAssignmentLine(line); delim != 0 || valueAt != -1 {
			t.Errorf("%q: delimiter %q at %d, want none", line, delim, valueAt)
		}
	}
}

// The function takes exactly the lines the Configuration pattern of DetectStructure counts, so a
// line gets the points of a Configuration document on its own when it is the kind of line that makes
// a document one. Asked of every shape above and of 200,000 random lines of up to 12 bytes over an
// alphabet of the bytes that decide: every byte `\s` takes inside a line and two it does not (a
// vertical tab, the bytes of a no-break space), identifier bytes, the two delimiters, and others.
// A line holds no line feed here or in either caller, which split on it.
func TestPlainAssignmentLineIsTheConfigurationLine(t *testing.T) {
	re := NewStructureDetector().patterns["Configuration"].re
	check := func(line string) {
		t.Helper()
		delim, _ := PlainAssignmentLine(line)
		if got, want := delim != 0, re.MatchString(line); got != want {
			t.Errorf("%q: PlainAssignmentLine %v, the Configuration pattern %v", line, got, want)
		}
	}
	for _, line := range []string{
		"K=v", "key: v", "  key = v", "\tK=v", "_K=v", "a1=v", "K==v", "Note: K=v", "https://a.b/c",
		"", "K", "K v", "export K=v", "- K=v", "a.b=v", "db-password=v", "# K=v", "$K=v", `"K": "v"`, "1K=v", "K+=v",
		"\fK=v", "\rK=v", "K\f:v", "K \r\t=v", "\vK=v", "K\v=v", "\u00a0K=v", "K\u00a0=v", "\u00e9=v", "K\u00e9=v", "K=\xff", "\xffK=v",
	} {
		check(line)
	}
	rng := rand.New(rand.NewSource(1280)) // #nosec G404 -- test input, not a secret
	const alphabet = "  \t\f\r\v\xc2\xa0Kk_9=:.-$#\"'/+[x"
	for i := 0; i < 200000; i++ {
		b := make([]byte, rng.Intn(13))
		for j := range b {
			b[j] = alphabet[rng.Intn(len(alphabet))]
		}
		check(string(b))
	}
}

// Neither function takes a line the other takes: the points are decided by one of them.
func TestPlainAssignmentLineIsNotAnAssignmentForm(t *testing.T) {
	for _, line := range []string{
		"K=v", "key: v", "export K=v", "ENV K=v", "- K=v", "- key: v", "a.b=v", "db-password: v", "set K=v", "local -r K=v",
		"  K = v", "  - K=v", "declare -x K=v",
	} {
		delim, _ := PlainAssignmentLine(line)
		if delim != 0 && AssignmentFormLine(line) {
			t.Errorf("%q is taken by both PlainAssignmentLine and AssignmentFormLine", line)
		}
		if delim == 0 && !AssignmentFormLine(line) {
			t.Errorf("%q is taken by neither function; the row proves nothing", line)
		}
	}
}

// Only the head of a line is read, so a long line costs what a short one does, and a delimiter past
// the head is not found.
func TestPlainAssignmentLineReadsOnlyTheHead(t *testing.T) {
	long := "K=" + strings.Repeat("v", 1<<20)
	if delim, valueAt := PlainAssignmentLine(long); delim != '=' || valueAt != 2 {
		t.Errorf("a long value: delimiter %q at %d, want '=' at 2", delim, valueAt)
	}
	// The bound, at its last byte: a delimiter that is the last byte of the head is found, and the
	// next one is not.
	lastKey := strings.Repeat("K", assignmentFormMaxHead-1) + "=v"
	if delim, valueAt := PlainAssignmentLine(lastKey); delim != '=' || valueAt != assignmentFormMaxHead {
		t.Errorf("a delimiter at the last byte of the head: delimiter %q at %d, want '=' at %d", delim, valueAt, assignmentFormMaxHead)
	}
	for _, farKey := range []string{
		strings.Repeat("K", assignmentFormMaxHead) + "=", // one byte longer than the head
		strings.Repeat("K", assignmentFormMaxHead) + "=v",
	} {
		if delim, valueAt := PlainAssignmentLine(farKey); delim != 0 || valueAt != -1 {
			t.Errorf("a key of %d bytes was read to its delimiter: %q at %d", len(farKey)-1, delim, valueAt)
		}
	}
	farBlanks := "K" + strings.Repeat(" ", assignmentFormMaxHead) + "=v"
	if delim, _ := PlainAssignmentLine(farBlanks); delim != 0 {
		t.Errorf("a delimiter past the head, after blanks, was found")
	}
	if n := testing.AllocsPerRun(100, func() { PlainAssignmentLine(long) }); n != 0 {
		t.Errorf("%v allocations per call, want none", n)
	}
}
