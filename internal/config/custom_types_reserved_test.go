// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

// External test package on purpose: internal/config cannot import internal/core in production
// code (core imports config), so the reserved custom type names are a local copy. This test
// compares the copy with the registries it mirrors, so a type added to core fails here.
package config_test

import (
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/config"
	"github.com/awslabs/ferret-scan/v2/internal/core"
)

func TestReservedCustomTypeNames_MatchTheRegistries(t *testing.T) {
	detection, social := config.ReservedCustomTypeNamesForTest()

	if want := core.KnownTypes(); !reflect.DeepEqual(detection, want) {
		t.Errorf("reservedDetectionTypes in custom_types.go differs from core.KnownTypes():\n only in config: %v\n only in core:   %v",
			difference(detection, want), difference(want, detection))
	}

	// The social display names live in a map literal inside a method, so read them from the source.
	src, err := os.ReadFile(filepath.Join("..", "validators", "socialmedia", "validator.go"))
	if err != nil {
		t.Fatal(err)
	}
	start := strings.Index(string(src), "func (v *Validator) getPlatformDisplayName(")
	if start < 0 {
		t.Fatal("getPlatformDisplayName not found: update this guard")
	}
	body := string(src)[start:]
	body = body[:strings.Index(body, "\n}\n")]
	seen := map[string]bool{}
	for _, m := range regexp.MustCompile(`"[a-z]+_patterns":\s+"([A-Z]+)"`).FindAllStringSubmatch(body, -1) {
		seen[m[1]] = true
	}
	var want []string
	for n := range seen {
		want = append(want, n)
	}
	sort.Strings(want)
	if len(want) < 19 {
		t.Fatalf("found %d social display names in the source, want at least 19: the regexp stopped matching", len(want))
	}
	if !reflect.DeepEqual(social, want) {
		t.Errorf("reservedSocialDisplayNames differs from getPlatformDisplayName:\n only in config: %v\n only in source: %v",
			difference(social, want), difference(want, social))
	}
}

// Every reserved name is refused through the public loader, not just present in a set.
func TestEveryReservedCustomTypeNameIsRefused(t *testing.T) {
	detection, social := config.ReservedCustomTypeNamesForTest()
	names := append(append([]string{}, detection...), social...)
	names = append(names, core.CheckNames()...)
	names = append(names, "CUSTOM_TYPES")
	dir := t.TempDir()
	for _, n := range names {
		path := filepath.Join(dir, "c.yaml")
		body := "custom_types:\n  - name: " + n + "\n    description: d\n    patterns: ['EMP-[0-9]{6}']\n    confidence: 90\n" +
			"    examples: {match: ['EMP-000001'], no_match: ['x']}\n"
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := config.LoadConfig(path)
		cte, ok := config.AsCustomTypesError(err)
		if !ok {
			t.Errorf("name %s was not refused: %v", n, err)
			continue
		}
		if len(cte.Problems) != 1 || cte.Problems[0].Field != "name" {
			t.Errorf("name %s: problems = %+v", n, cte.Problems)
		}
	}
}

func difference(a, b []string) []string {
	in := map[string]bool{}
	for _, x := range b {
		in[x] = true
	}
	var out []string
	for _, x := range a {
		if !in[x] {
			out = append(out, x)
		}
	}
	return out
}
