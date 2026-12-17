// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package workflowguard_test

// Every pull request and every push to main runs every Go test once.
//
// .github/workflows/go-test.yml, the full matrix, starts only when a Go file, go.mod, go.sum, its own
// file or one of two testdata folders changes, and it leaves tests/integration/ out. Many tests read
// other files (a shell script, a workflow, the hook file, config.yaml, the suppression ledger, a page
// of docs/), so a pull request that changed only such a file ran no Go test, on the pull request and
// on main. .github/workflows/go-test-every-change.yml closes that: one Linux job, every pull request
// and every push to main, `go test ./...` with nothing taken out.
//
// What makes it worth having is what it does not have: a path filter, a branch filter, a package
// list, a test name pattern, a way to fail without failing the run. These tests pin each of those,
// so that a change that would bring the gap back fails here, and they pin that go-test.yml starts on
// a change to that workflow, so that this package runs on the pull request that makes one.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

const (
	everyChange = "go-test-every-change.yml"
	matrix      = "go-test.yml"
)

type step struct {
	Name            string         `yaml:"name"`
	Uses            string         `yaml:"uses"`
	Run             string         `yaml:"run"`
	If              string         `yaml:"if"`
	Shell           string         `yaml:"shell"`
	Env             map[string]any `yaml:"env"`
	With            map[string]any `yaml:"with"`
	ContinueOnError any            `yaml:"continue-on-error"`
	WorkingDir      string         `yaml:"working-directory"`
}

type job struct {
	RunsOn          any            `yaml:"runs-on"`
	If              string         `yaml:"if"`
	Needs           any            `yaml:"needs"`
	Strategy        any            `yaml:"strategy"`
	Env             map[string]any `yaml:"env"`
	Container       any            `yaml:"container"`
	ContinueOnError any            `yaml:"continue-on-error"`
	TimeoutMinutes  int            `yaml:"timeout-minutes"`
	Steps           []step         `yaml:"steps"`
}

type workflow struct {
	On          map[string]any    `yaml:"on"`
	Permissions map[string]string `yaml:"permissions"`
	Env         map[string]any    `yaml:"env"`
	Defaults    any               `yaml:"defaults"`
	Jobs        map[string]job    `yaml:"jobs"`
}

func load(t *testing.T, name string) workflow {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", ".github", "workflows", name)) // #nosec G304 -- a fixed path in this repository
	if err != nil {
		t.Fatal(err)
	}
	var w workflow
	if err := yaml.Unmarshal(raw, &w); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return w
}

// The triggers: every pull request, whatever it changes and whatever its base, and every push to
// main, whatever it changes. Nothing else starts it, and nothing narrows it.
func TestEveryChangeStartsTheWorkflow(t *testing.T) {
	w := load(t, everyChange)
	if pr, ok := w.On["pull_request"]; !ok || pr != nil {
		t.Errorf("on.pull_request is %v (present %v), want the event with no filter: a paths, branches or types filter is how a pull request ran no Go test", pr, ok)
	}
	push, _ := w.On["push"].(map[string]any)
	branches, _ := push["branches"].([]any)
	if len(push) != 1 || len(branches) != 1 || branches[0] != "main" {
		t.Errorf("on.push is %v, want pushes to main and no other key (no paths, no tags)", w.On["push"])
	}
	if len(w.On) != 2 {
		t.Errorf("the triggers are %v, want pull_request and push", w.On)
	}
}

// The job: one, on Linux, that cannot be skipped and cannot fail without failing the run, with a
// read-only token.
func TestTheJobRunsEveryTestAndCanFail(t *testing.T) {
	w := load(t, everyChange)
	if len(w.Permissions) != 1 || w.Permissions["contents"] != "read" {
		t.Errorf("permissions are %v, want contents: read and nothing else", w.Permissions)
	}
	if w.Env != nil || w.Defaults != nil {
		t.Errorf("the workflow sets env %v or defaults %v: GOFLAGS or a shell set there changes what the test step runs", w.Env, w.Defaults)
	}
	if len(w.Jobs) != 1 {
		t.Fatalf("%d jobs, want one", len(w.Jobs))
	}
	for name, j := range w.Jobs {
		if j.RunsOn != "ubuntu-24.04" {
			t.Errorf("job %s runs on %v, want ubuntu-24.04, the Linux runner go-test.yml pins", name, j.RunsOn)
		}
		if j.If != "" || j.Needs != nil || j.Strategy != nil || j.Container != nil || j.ContinueOnError != nil || j.Env != nil {
			t.Errorf("job %s: if %q, needs %v, strategy %v, container %v, continue-on-error %v, env %v; want none of them",
				name, j.If, j.Needs, j.Strategy, j.Container, j.ContinueOnError, j.Env)
		}
		if j.TimeoutMinutes < 20 || j.TimeoutMinutes > 60 {
			t.Errorf("job %s: timeout-minutes %d, want a bound above the 20 minutes one package may take and under an hour", name, j.TimeoutMinutes)
		}
		if len(j.Steps) != 3 {
			t.Fatalf("job %s has %d steps, want a checkout, the Go toolchain and the tests", name, len(j.Steps))
		}
		checkout, setup, test := j.Steps[0], j.Steps[1], j.Steps[2]
		if !strings.HasPrefix(checkout.Uses, "actions/checkout@") || checkout.With["persist-credentials"] != false || len(checkout.With) != 1 {
			t.Errorf("the first step is %q with %v, want a checkout that leaves no credential and takes no other input", checkout.Uses, checkout.With)
		}
		if !strings.HasPrefix(setup.Uses, "actions/setup-go@") || setup.With["go-version-file"] != ".go-version" || len(setup.With) != 1 {
			t.Errorf("the second step is %q with %v, want the Go toolchain of .go-version", setup.Uses, setup.With)
		}
		// The command, whole. A package list, -run, -skip, -short or a `| grep -v` would each leave
		// tests out, and `|| true` would hide a failure.
		if test.Run != "go test -count=1 -timeout 20m ./..." {
			t.Errorf("the test step runs %q, want `go test -count=1 -timeout 20m ./...`", test.Run)
		}
		for _, s := range j.Steps {
			if s.If != "" || s.ContinueOnError != nil || s.Env != nil || s.Shell != "" || s.WorkingDir != "" {
				t.Errorf("step %q: if %q, continue-on-error %v, env %v, shell %q, working-directory %q; want none of them",
					s.Name, s.If, s.ContinueOnError, s.Env, s.Shell, s.WorkingDir)
			}
		}
	}
}

// A change to the workflow starts the full matrix too. This package is part of what the matrix runs,
// so a pull request that gave the workflow a filter it does not itself match would still fail here.
func TestTheMatrixStartsOnAChangeToTheWorkflow(t *testing.T) {
	w := load(t, matrix)
	want := ".github/workflows/" + everyChange
	for _, event := range []string{"pull_request", "push"} {
		e, _ := w.On[event].(map[string]any)
		paths, _ := e["paths"].([]any)
		found := false
		for _, p := range paths {
			if p == want {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: on.%s.paths does not name %s: %v", matrix, event, want, paths)
		}
	}
}
