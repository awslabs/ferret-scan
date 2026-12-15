// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package context

import (
	"math/rand"
	"strings"
	"testing"
)

// Tests for AssignmentFormLine (#1280). The values are one letter: the function reads the shape of
// the line start and never the value.

func TestAssignmentFormLineShapes(t *testing.T) {
	yes := []string{
		// A prefix word, with and without flags.
		"export K=v", "export  K=v", "\texport K=v", "  export K=v", "EXPORT K=v", "export -n K=v", "export -nx K=v",
		"declare -x K=v", "declare -rx K=v", "typeset -x K=v", "readonly K=v", "readonly -p K=v", "local K=v", "local -r K=v",
		"set K=v", "SET K=v", `set "K=v"`, `set 'K=v'`, "ENV K=v", "ARG K=v", "env K=v", "arg K=v",
		// Several assignments on one line: the first one is read.
		"ENV A=1 K=v", "ENV A=1 B=2 K=v", `ENV A="x y" K=v`,
		// A prefix word and a key with a dot or a hyphen.
		"export a.b=v", "ENV db-password=v",
		// A YAML list item.
		"- K=v", "  - K=v", "      - K=v", "-\tK=v", "- key: v", "- key=v", "- key : v", "- export K=v",
		// A key with a dot or a hyphen.
		"a.b=v", "a.b: v", "a.b = v", "a.b.c.d=v", "db-password=v", "db-password: v", "  spring.datasource.password: v",
		"a-b.c_d=v", "_a.b=v",
	}
	no := []string{
		// A plain line is the line DetectStructure counts.
		"K=v", "key: v", "  key: v", "key = v", "\tK=v", "_K=v", "a1=v",
		// Not an assignment.
		"", " ", "export", "export ", "export K", "export PATH", "set -e", "set -ex", "ARG VERSION", "ARG", "ENV K v", "ENV K",
		"export -a_b=v", "export K: v", "ENV K:v", "set K: v", "export -n", "export -", "export K v=1", "local K", "- K", "- ", "-", "- v", "-K=v", "--K=v", "- -K=v", "-- key: v",
		// A command that holds an assignment, a sentence, a comment.
		"mysql --password=v -u root app", "cd /srv/app; K=v", "echo export K=v", "We export K=v", "export; K=v", "exportK=v",
		"# export K=v", "; a.b=v", "// a.b=v", "#a.b=v", "<a.b=v>", "http://a.b/c", "see a.b.c for details", "a.b",
		"Set K=v in the config", "Export K=v", "Env K=v", "Local K=v", "sEt K=v",
		// A key that does not end in a letter, a digit or `_`.
		"a.=v", "a-=v", "export a.=v", "- a-: v", ".a=v", "-a.b=v",
		// A key that is not an identifier.
		"1a.b=v", "- 1a=v", "export 1a=v", "a b.c=v", "a.b c=v", "a:b.c=v",
	}
	for _, line := range yes {
		if !AssignmentFormLine(line) {
			t.Errorf("AssignmentFormLine(%q) = false, want true", line)
		}
	}
	for _, line := range no {
		if AssignmentFormLine(line) {
			t.Errorf("AssignmentFormLine(%q) = true, want false", line)
		}
	}
}

// A line the function takes is never a line DetectStructure counts as Configuration, so the boost
// of a Configuration document and this one never describe the same line.
func TestAssignmentFormLineIsNotAConfigurationLine(t *testing.T) {
	re := NewStructureDetector().patterns["Configuration"].re
	for _, line := range []string{
		"export K=v", "declare -x K=v", "ENV A=1 K=v", `set "K=v"`, "- K=v", "- key: v", "a.b=v", "db-password: v",
		"  spring.datasource.password: v",
	} {
		if !AssignmentFormLine(line) {
			t.Fatalf("precondition: %q should be an assignment form", line)
		}
		if re.MatchString(line) {
			t.Errorf("the Configuration pattern takes %q, which AssignmentFormLine also takes", line)
		}
	}
}

// Only the head of a line is read: a long line costs what a short one does, and a key cut by the
// bound is not an assignment.
func TestAssignmentFormLineReadsOnlyTheHead(t *testing.T) {
	long := "export K=" + strings.Repeat("x", 1<<20)
	if !AssignmentFormLine(long) {
		t.Error("a long export line is an assignment form")
	}
	if AssignmentFormLine(strings.Repeat("a", assignmentFormMaxHead+10) + ".b=v") {
		t.Error("a key longer than the bound must not count")
	}
	if AssignmentFormLine(strings.Repeat(" ", assignmentFormMaxHead+10) + "export K=v") {
		t.Error("indentation longer than the bound must not count")
	}
	if n := testing.AllocsPerRun(50, func() { AssignmentFormLine(long) }); n != 0 {
		t.Errorf("AssignmentFormLine allocates %v times per call, want 0", n)
	}
}

// No input panics.
func TestAssignmentFormLineRandomBytes(t *testing.T) {
	r := rand.New(rand.NewSource(1280))
	alphabet := []byte("exportENVARGset -.=:\t\"'_aK1\xff\x00")
	for i := 0; i < 20000; i++ {
		b := make([]byte, r.Intn(40))
		for j := range b {
			b[j] = alphabet[r.Intn(len(alphabet))]
		}
		line := string(b)
		AssignmentFormLine(line)
	}
}

func TestIsSourcePathMatchesTheUnexportedForm(t *testing.T) {
	for _, p := range []string{"a.go", "A.PY", "x/y.rs", "deploy.sh", "Dockerfile", "run.bat", "app.yml", "", ".env"} {
		if IsSourcePath(p) != isSourcePath(p) {
			t.Errorf("IsSourcePath(%q) differs", p)
		}
	}
	if !IsSourcePath("a.go") || IsSourcePath("deploy.sh") || IsSourcePath("Dockerfile") {
		t.Error("a .go file is a source file; a shell script and a Dockerfile are not")
	}
}
