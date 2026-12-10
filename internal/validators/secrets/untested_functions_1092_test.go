// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package secrets

import (
	"reflect"
	"testing"
)

// Tests for the functions of this package that no earlier test executed
// (#1092, second pass). The entropy value below is the one this package's
// other tests use: mixed-case letters and digits, no provider prefix.

// sourceLanguage.String names the grammar in diagnostics; nothing in production
// formats a language, so each name is pinned here. A value outside the enum
// reads as "none", the same as the zero value.
func TestSourceLanguageString(t *testing.T) {
	cases := map[sourceLanguage]string{
		langNone:   "none",
		langPython: "python",
		langJS:     "js",
		langTS:     "ts",
		langGo:     "go",
		langHCL:    "hcl",

		sourceLanguage(200): "none",
	}
	for lang, want := range cases {
		if got := lang.String(); got != want {
			t.Errorf("sourceLanguage(%d).String() = %q, want %q", uint8(lang), got, want)
		}
	}

	// Every language the extension table can return has a name of its own.
	seen := map[string]string{}
	for _, path := range []string{"a.py", "a.js", "a.ts", "a.go", "a.tf", "a.txt"} {
		name := sourceLanguageFor(path).String()
		if prev, dup := seen[name]; dup && name != "none" {
			t.Errorf("%s and %s are both named %q", prev, path, name)
		}
		seen[name] = path
	}
	if got := sourceLanguageFor("a.txt").String(); got != "none" {
		t.Errorf("an unlisted extension is named %q, want none", got)
	}
}

// CalculateEnhancedConfidence is the exported entry point for scoring a match
// within its whole content. It derives the shell-script flag and the
// environment verdict from the content, then scores through
// calculateEnhancedConfidenceWithCache; production scoring passes values
// computed once per file to the cached form, so the exported form is called
// only from outside this package.
func TestCalculateEnhancedConfidenceDerivesContextFromContent(t *testing.T) {
	v := NewValidator()
	const value = "aB3cD4eF5gH6iJ7kL8mN9oP0qR1sT2u"
	ci := contextInsightsForTest("Configuration")

	cases := []struct {
		name        string
		content     string
		wantEnv     string
		wantPenalty bool
		wantBoost   bool
	}{
		{"neutral content", "x = " + value, "unknown", false, false},
		{"test markers lower an uncorroborated value", "x = " + value + "\nthis is example mock fake sample data", "test", true, false},
		{"production markers raise it", "x = " + value + "\nprod production live", "production", false, true},
		{"a secret keyword on the line waives the test penalty", "api_secret = " + value + "\nthis is example mock fake sample data", "test", false, false},
		{"shell script content", "#!/bin/bash\nset -e\nx = " + value, "unknown", false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := v.detectEnvironmentType(tc.content); got != tc.wantEnv {
				t.Fatalf("test input is classified %q, want %q", got, tc.wantEnv)
			}
			conf, checks := v.CalculateEnhancedConfidence(value, tc.content, ci)

			// The exported form is the cached form fed the values it derives.
			wantConf, wantChecks := v.calculateEnhancedConfidenceWithCache(value, tc.content, ci,
				v.IsShellScriptContext(tc.content), tc.wantEnv)
			if conf != wantConf || !reflect.DeepEqual(checks, wantChecks) {
				t.Errorf("CalculateEnhancedConfidence = (%v, %v), cached form = (%v, %v)", conf, checks, wantConf, wantChecks)
			}
			if checks["test_environment_penalty"] != tc.wantPenalty {
				t.Errorf("test_environment_penalty = %v, want %v", checks["test_environment_penalty"], tc.wantPenalty)
			}
			if checks["prod_environment_boost"] != tc.wantBoost {
				t.Errorf("prod_environment_boost = %v, want %v", checks["prod_environment_boost"], tc.wantBoost)
			}
			if conf < 0 || conf > 100 {
				t.Errorf("confidence %v is outside 0..100", conf)
			}
		})
	}

	// Shell-script content: a match shaped like a variable name (an underscore
	// name ending in _token) loses 20 and records shell_variable_penalty, which
	// the same line outside a script does not.
	const varName = "MY_API_TOKEN"
	shell := "#!/bin/bash\nset -e\necho x\n" + varName + "=1"
	plain := varName + "=1"
	if !v.IsShellScriptContext(shell) || v.IsShellScriptContext(plain) {
		t.Fatal("test inputs: the first must read as a shell script and the second must not")
	}
	shellConf, shellChecks := v.CalculateEnhancedConfidence(varName, shell, ci)
	plainConf, plainChecks := v.CalculateEnhancedConfidence(varName, plain, ci)
	if !shellChecks["shell_variable_penalty"] || plainChecks["shell_variable_penalty"] {
		t.Errorf("shell_variable_penalty: script %v, plain %v; want true and false",
			shellChecks["shell_variable_penalty"], plainChecks["shell_variable_penalty"])
	}
	if shellConf != plainConf-20 {
		t.Errorf("script scored %v, plain %v; want exactly 20 lower in the script", shellConf, plainConf)
	}

	// A secret keyword on the line makes the same value score higher than a
	// bare assignment does.
	bare, _ := v.CalculateEnhancedConfidence(value, "x = "+value, ci)
	labelled, _ := v.CalculateEnhancedConfidence(value, "api_secret = "+value, ci)
	if labelled <= bare {
		t.Errorf("with a secret keyword the score is %v, without %v: the keyword must raise it", labelled, bare)
	}
}

// calculateEnhancedConfidenceWithCache passes its pre-computed flags to the
// multi-line scoring function unchanged.
func TestCalculateEnhancedConfidenceWithCachePassesTheEnvironmentThrough(t *testing.T) {
	v := NewValidator()
	const value = "aB3cD4eF5gH6iJ7kL8mN9oP0qR1sT2u"
	ci := contextInsightsForTest("Configuration")
	line := "x = " + value

	for _, env := range []string{"", "unknown", "test", "development", "production"} {
		gotConf, gotChecks := v.calculateEnhancedConfidenceWithCache(value, line, ci, false, env)
		wantConf, wantChecks := v.calculateEnhancedConfidenceWithCacheAndEnv(value, line, ci, false, env)
		if gotConf != wantConf || !reflect.DeepEqual(gotChecks, wantChecks) {
			t.Errorf("env %q: (%v, %v), want the Env form's (%v, %v)", env, gotConf, gotChecks, wantConf, wantChecks)
		}
	}

	// The environment given decides the result, so the pass-through is not a
	// constant: a test environment penalises an uncorroborated value, a
	// production one does not.
	_, testChecks := v.calculateEnhancedConfidenceWithCache(value, line, ci, false, "test")
	_, prodChecks := v.calculateEnhancedConfidenceWithCache(value, line, ci, false, "production")
	if !testChecks["test_environment_penalty"] || prodChecks["test_environment_penalty"] {
		t.Errorf("test penalty: test env %v, production env %v; want true and false",
			testChecks["test_environment_penalty"], prodChecks["test_environment_penalty"])
	}
	if !prodChecks["prod_environment_boost"] {
		t.Error("a production environment must record prod_environment_boost")
	}
}
