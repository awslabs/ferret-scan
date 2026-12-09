// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// The gate for #1167: --file was a flag.String, so `--file a --file b --file c` scanned c only and
// exited 0. It is repeatable now, and every value is scanned, as `a b c` is.

func TestAppendInputFileCollectsEveryValue(t *testing.T) {
	cases := []struct {
		args      []string
		wantAll   []string
		wantFirst string
		wantErr   bool
	}{
		{nil, nil, "", false},
		{[]string{"-f", "a"}, []string{"a"}, "a", false},
		{[]string{"-f", "a", "-f", "b", "-f=c"}, []string{"a", "b", "c"}, "a", false},
		{[]string{"-f", "", "-f", "b"}, []string{"b"}, "b", false},
		{[]string{"-f", "-"}, []string{"-"}, "-", false},
		{[]string{"-f", "a", "-f", "-"}, nil, "", true},
		{[]string{"-f", "-", "-f", "a"}, nil, "", true},
	}
	for _, c := range cases {
		fs := flag.NewFlagSet("f", flag.ContinueOnError)
		fs.SetOutput(&strings.Builder{})
		var all []string
		first := new(string)
		fs.Func("f", "", appendInputFile(first, &all))
		err := fs.Parse(c.args)
		if c.wantErr {
			if err == nil {
				t.Errorf("%q: want an error mixing - with another value", c.args)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%q: %v", c.args, err)
		}
		if !reflect.DeepEqual(all, c.wantAll) || *first != c.wantFirst {
			t.Errorf("%q gave all=%q first=%q, want %q %q", c.args, all, *first, c.wantAll, c.wantFirst)
		}
	}
}

// TestRepeatedFileFlagMatchesPositional runs the binary and requires --file a --file b to scan the
// same files as `a b`, with the same exit code.
func TestRepeatedFileFlagMatchesPositional(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the scanner")
	}
	bin := buildScanner(t)
	dir := t.TempDir()
	for _, n := range []string{"a", "b", "c"} {
		if err := os.WriteFile(filepath.Join(dir, n+".txt"), []byte("contact: "+n+"ice@anycompany.com\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	env := isolatedEnv(t, dir)
	base := []string{"--config", os.DevNull, "--format", "json", "--quiet", "--limit", "0"}
	run := func(args ...string) cliRun {
		return runCLI(t, bin, dir, env, "", append(append([]string{}, base...), args...)...)
	}

	pos := run("a.txt", "b.txt", "c.txt")
	for name, args := range map[string][]string{
		"space":           {"--file", "a.txt", "--file", "b.txt", "--file", "c.txt"},
		"equals":          {"--file=a.txt", "--file=b.txt", "--file=c.txt"},
		"file+positional": {"--file", "a.txt", "--file", "b.txt", "c.txt"},
	} {
		r := run(args...)
		if r.rc != pos.rc {
			t.Errorf("%s: exit %d, positional %d\n%s", name, r.rc, pos.rc, r.stderr)
		}
		if got, want := rlfView(t, r.stdout), rlfView(t, pos.stdout); got != want {
			t.Errorf("%s scanned differently from positional:\n got %s\nwant %s", name, got, want)
		}
	}
	if v := rlfView(t, pos.stdout); !strings.HasPrefix(v, "processed=3 files=[a.txt b.txt c.txt]") {
		t.Fatalf("positional form should scan all three files, got %s", v)
	}

	// A single --file is unchanged.
	if v := rlfView(t, run("--file", "b.txt").stdout); !strings.HasPrefix(v, "processed=1 files=[b.txt]") {
		t.Errorf("single --file: %s", v)
	}
	// - cannot be mixed with another input: refused, not silently dropped.
	if r := run("--file", "a.txt", "--file", "-"); r.rc == 0 || !strings.Contains(r.stderr, "cannot be combined") {
		t.Errorf("--file a --file - should be refused, rc=%d stderr=%q", r.rc, r.stderr)
	}
}
