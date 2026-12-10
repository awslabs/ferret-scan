// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"strings"
	"testing"
)

// #1124: Finding.Text and the json:"-" context fields are printed by fmt and slog unless the
// types implement fmt.Formatter and slog.LogValuer.

func plantedFinding() (Finding, []string) {
	text := "123-45-" + "0101"
	before, after := "zqxbefore"+"-ctx", "zqxafter"+"-ctx"
	line := "zqxline " + before + " " + text + " " + after
	why := "zqxwhy " + text
	member := Finding{Text: "zqxmember" + "-text", FullLine: "zqxmemberline"}
	f := Finding{Type: "SSN", Validator: "ssn", Confidence: 90, LineNumber: 3, Text: text,
		Filename: "doc.txt", Rationale: why, Verdict: "likely_real", ClusterMembers: []Finding{member},
		ContextBefore: before, ContextAfter: after, FullLine: line}
	return f, []string{text, before, after, line, why, member.Text, member.FullLine, "zqxline", "zqxmember"}
}

func assertNone(t *testing.T, label, out string, secrets []string) {
	t.Helper()
	for _, s := range secrets {
		for _, form := range []string{s, hex.EncodeToString([]byte(s)), strings.ToUpper(hex.EncodeToString([]byte(s)))} {
			if strings.Contains(out, form) {
				t.Errorf("%s printed a planted value (%d bytes)", label, len(s))
			}
		}
	}
}

func TestFormatHidesPayload(t *testing.T) {
	f, secrets := plantedFinding()
	res := Result{Findings: []Finding{f}, Incomplete: true, IncompleteReason: "cap hit",
		NotExamined: []NotExaminedFile{{Path: "a.txt", Cause: "cannot read"}}, ConfigWarnings: []string{"w"}}
	b, _ := json.Marshal(f)
	if !strings.Contains(string(b), secrets[0]) {
		t.Fatal("control: json.Marshal(Finding) must still hold Text")
	}
	if strings.Contains(string(b), secrets[1]) {
		t.Fatal("control: json.Marshal(Finding) must not hold json:\"-\" context")
	}
	values := map[string]any{
		"Finding": f, "*Finding": &f, "[]Finding": []Finding{f}, "[]*Finding": []*Finding{&f},
		"Result": res, "*Result": &res,
	}
	verbs := []string{"%v", "%+v", "%#v", "%s", "%q", "%d", "%x", "%X"}
	for name, v := range values {
		for _, verb := range verbs {
			assertNone(t, name+" "+verb, fmt.Sprintf(verb, v), secrets)
		}
		assertNone(t, name+" Errorf", fmt.Errorf("x %v", v).Error(), secrets)
		assertNone(t, name+" errors.New", errors.New(fmt.Sprint(v)).Error(), secrets)
		var lb bytes.Buffer
		log.New(&lb, "", 0).Printf("%+v", v)
		assertNone(t, name+" log", lb.String(), secrets)
		var tb bytes.Buffer
		slog.New(slog.NewTextHandler(&tb, nil)).Info("m", "v", v)
		assertNone(t, name+" slog text", tb.String(), secrets)
	}
	for name, v := range map[string]any{"Finding": f, "*Finding": &f, "Result": res, "*Result": &res} {
		var jb bytes.Buffer
		slog.New(slog.NewJSONHandler(&jb, nil)).Info("m", "v", v)
		assertNone(t, name+" slog json", jb.String(), secrets)
	}
}

// pVerb is a variable so that the format is not a constant go vet would have to judge.
var pVerb = "%p"

// %p never reaches Format: fmt handles it before it looks for a Formatter. The safe half is
// asserted: a pointer and a slice print an address. The other half is the documented limit: %p
// of a value is a bad verb, and fmt prints the raw fields inside "%!p(...)". It is logged, not
// asserted, so a Go release that changes it shows up here.
func TestPercentPIsOutsideFormat(t *testing.T) {
	f, secrets := plantedFinding()
	res := Result{Findings: []Finding{f}}
	for name, v := range map[string]any{"*Finding": &f, "[]Finding": []Finding{f}, "*Result": &res} {
		assertNone(t, name+" %p", fmt.Sprintf(pVerb, v), secrets)
	}
	if out := fmt.Sprintf(pVerb, f); !strings.Contains(out, secrets[0]) {
		t.Log("the p verb on a Finding value no longer prints Text; update the comment in format.go")
	}
}

func TestFormatKeepsSafeFields(t *testing.T) {
	f, _ := plantedFinding()
	got := fmt.Sprintf("%+v", f)
	for _, want := range []string{`Type:"SSN"`, "Line:3", "Confidence:90", `Filename:"doc.txt"`, "Text:[11 bytes]", "ClusterMembers:1"} {
		if !strings.Contains(got, want) {
			t.Errorf("Finding %%+v lacks %q: %s", want, got)
		}
	}
	res := Result{Findings: []Finding{f, f}, Incomplete: true, IncompleteReason: "cap hit", ConfigWarnings: []string{"w"}}
	got = fmt.Sprintf("%v", &res)
	for _, want := range []string{"Findings:2", "Incomplete:true", `IncompleteReason:"cap hit"`, "ConfigWarnings:1"} {
		if !strings.Contains(got, want) {
			t.Errorf("Result lacks %q: %s", want, got)
		}
	}
	rf := RedactFileResult{RedactionCount: 2, Strategy: "simple",
		Coverage:       &RedactCoverage{Incomplete: true, IncompleteReason: "cut short", NotExamined: []NotExaminedFile{{Path: "p"}}},
		ConfigWarnings: &RedactConfigWarnings{Lines: []string{"a", "b"}}}
	got = fmt.Sprintf("%+v", rf)
	for _, want := range []string{"RedactionCount:2", `IncompleteReason:"cut short"`, "NotExamined:1", "Lines:2"} {
		if !strings.Contains(got, want) {
			t.Errorf("RedactFileResult lacks %q: %s", want, got)
		}
	}
	var tb bytes.Buffer
	slog.New(slog.NewTextHandler(&tb, nil)).Info("m", "v", rf)
	if !strings.Contains(tb.String(), "v.coverage.not_examined=1") {
		t.Errorf("slog RedactFileResult lacks coverage: %s", tb.String())
	}
}

// json.Marshal of a Finding is unchanged by Format/LogValue: no marshaller was added, and the
// json:"-" context fields stay out of it. The literal was produced on main before this change.
func TestFindingJSONUnchanged(t *testing.T) {
	f := Finding{Type: "SSN", Validator: "ssn", Confidence: 90, LineNumber: 3, Text: "t", Filename: "f.txt",
		ContextBefore: "b", ContextAfter: "a", FullLine: "l"}
	got, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"Type":"SSN","Validator":"ssn","Confidence":90,"LineNumber":3,"Text":"t","Filename":"f.txt","Rationale":"","Verdict":"","SuppressedBy":"","ClusterMembers":null}`
	if string(got) != want {
		t.Errorf("json.Marshal(Finding) changed:\n got %s\nwant %s", got, want)
	}
}
