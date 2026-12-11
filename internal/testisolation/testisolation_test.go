// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package testisolation

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestMain(m *testing.M) {
	os.Exit(Run(m))
}

// names is this file's own list of the variables Run must redirect, so that a variable dropped
// from Run's list fails the tests below instead of dropping out of them too.
var names = []string{"HOME", "USERPROFILE", "XDG_CONFIG_HOME", "APPDATA", "FERRET_CONFIG_DIR"}

// mFunc is a testing.M stand-in.
type mFunc func() int

func (f mFunc) Run() int { return f() }

// keepEnv restores the variables and the installed guard when t ends, for a test that runs
// isolate or Run itself.
func keepEnv(t *testing.T) {
	t.Helper()
	for _, name := range names {
		t.Setenv(name, os.Getenv(name))
	}
	saved := current
	t.Cleanup(func() { current = saved })
}

func TestTheRunIsIsolatedFromTheDevelopersFiles(t *testing.T) {
	if err := Check(names...); err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		entries, err := os.ReadDir(os.Getenv(name))
		if err != nil || len(entries) != 0 {
			t.Errorf("%s = %q: want an empty directory, got %d entries (%v)", name, os.Getenv(name), len(entries), err)
		}
	}
}

func TestCheckNamesEachVariableThatIsNotRedirected(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("APPDATA", "")
	err := Check(names...)
	if err == nil {
		t.Fatal("Check passed with HOME moved to another directory and APPDATA cleared")
	}
	for _, want := range []string{"HOME = ", "APPDATA is not set"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("Check's error lacks %q:\n%v", want, err)
		}
	}
	for _, still := range []string{"USERPROFILE", "XDG_CONFIG_HOME", "FERRET_CONFIG_DIR"} {
		if strings.Contains(err.Error(), still) {
			t.Errorf("Check named %s, which is still redirected:\n%v", still, err)
		}
	}
}

func TestHostEnvIsTheEnvironmentFromBeforeTheRedirect(t *testing.T) {
	host := HostEnv()
	if len(host) == 0 {
		t.Fatal("HostEnv is empty")
	}
	for _, kv := range host {
		if strings.Contains(kv, current.root) {
			t.Errorf("HostEnv holds %q, a value under the run's own directory %s", kv, current.root)
		}
	}
	host[0] = "TESTISOLATION_CHANGED=1"
	_ = append(host, "TESTISOLATION_APPENDED=1")
	if again := HostEnv(); slices.Contains(again, "TESTISOLATION_CHANGED=1") || slices.Contains(again, "TESTISOLATION_APPENDED=1") {
		t.Error("a change to one HostEnv result reached the next caller")
	}
}

// Each redirected variable's directory is watched, at any depth.
func TestTheGuardFailsARunThatLeftAFile(t *testing.T) {
	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			keepEnv(t)
			g, err := isolate()
			t.Cleanup(g.remove)
			if err != nil {
				t.Fatal(err)
			}
			var out bytes.Buffer
			if code := g.report(&out, 0); code != 0 || out.Len() != 0 {
				t.Fatalf("nothing left: got code %d and report %q, want 0 and none", code, out.String())
			}

			left := filepath.Join(os.Getenv(name), "ferret-scan", "config.yaml")
			if err := os.MkdirAll(filepath.Dir(left), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(left, []byte("defaults: {}\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			for _, tc := range []struct{ in, want int }{{0, 1}, {3, 3}} {
				out.Reset()
				if code := g.report(&out, tc.in); code != tc.want {
					t.Errorf("a file left under %s: report(%d) = %d, want %d", name, tc.in, code, tc.want)
				}
				if !strings.Contains(out.String(), left) {
					t.Errorf("the report does not name %s:\n%s", left, out.String())
				}
			}
		})
	}
}

func TestRunReturnsTheRunsCodeAndRemovesItsDirectories(t *testing.T) {
	for _, tc := range []struct {
		name      string
		code      int
		leaveFile bool
		want      int
	}{
		{"passing run", 0, false, 0},
		{"failing run", 3, false, 3},
		{"passing run that left a file", 0, true, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			keepEnv(t)
			var report bytes.Buffer
			stderr = &report
			t.Cleanup(func() { stderr = os.Stderr })
			var inside *guard
			got := Run(mFunc(func() int {
				inside = current
				if err := Check(names...); err != nil {
					t.Error(err)
				}
				if tc.leaveFile {
					if err := os.WriteFile(filepath.Join(os.Getenv("FERRET_CONFIG_DIR"), "suppressions.yaml"), nil, 0o600); err != nil {
						t.Error(err)
					}
				}
				return tc.code
			}))
			if got != tc.want {
				t.Errorf("Run = %d, want %d", got, tc.want)
			}
			if inside == nil {
				t.Fatal("Run did not install its guard before running m")
			}
			if named := strings.Contains(report.String(), "suppressions.yaml"); named != tc.leaveFile {
				t.Errorf("the report names the file left: %v, want %v; report:\n%s", named, tc.leaveFile, report.String())
			}
			if _, err := os.Stat(inside.root); !os.IsNotExist(err) {
				t.Errorf("Run left its directory %s behind (stat: %v)", inside.root, err)
			}
		})
	}
}
