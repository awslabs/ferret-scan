// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package detector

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

// #1124: fmt and slog read fields by reflection. These tests print Match, ContextInfo and
// SuppressedMatch through every verb and both slog handlers and assert that no planted value,
// no hex form of it and no context text appears, while the safe metadata still renders.

func plantedMatch() (Match, []string) {
	// Built at run time so the source holds no whole value.
	text := "123-45-" + "0101"
	before := "zqxbefore" + "-ctx"
	after := "zqxafter" + "-ctx"
	line := "zqxline " + before + " " + text + " " + after
	mval := "zqxmeta" + "-value"
	member := Match{Text: "zqxmember" + "-text", Context: ContextInfo{FullLine: "zqxmemberline"}}
	m := Match{
		Text: text, LineNumber: 7, Type: "SSN", Confidence: 88.5, Validator: "ssn", Filename: "doc.txt",
		StartColumn: 5, EndColumn: 16,
		Metadata: map[string]any{"source": mval, "cluster_members": []Match{member}},
		Context:  ContextInfo{BeforeText: before, AfterText: after, FullLine: line, PositiveKeywords: []string{"ssn"}},
	}
	return m, []string{text, before, after, line, mval, member.Text, member.Context.FullLine, "zqxmember", "zqxline"}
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
	m, secrets := plantedMatch()
	sm := SuppressedMatch{Match: m, SuppressedBy: "rule-1", RuleReason: "fixture"}
	// Control: the planted values are really reachable the deliberate way.
	if !strings.Contains(m.Text, secrets[0]) || m.Context.FullLine == "" {
		t.Fatal("control: planted values missing")
	}
	b, _ := json.Marshal(m)
	if !strings.Contains(string(b), secrets[0]) {
		t.Fatal("control: json.Marshal(Match) must still hold Text")
	}

	values := map[string]any{
		"Match": m, "*Match": &m, "ContextInfo": m.Context, "*ContextInfo": &m.Context,
		"SuppressedMatch": sm, "*SuppressedMatch": &sm,
		"[]Match": []Match{m}, "[]*Match": []*Match{&m},
		"map": map[string]any{"cluster_members": []Match{m}},
	}
	verbs := []string{"%v", "%+v", "%#v", "%s", "%q", "%d", "%x", "%X"}
	for name, v := range values {
		for _, verb := range verbs {
			assertNone(t, name+" "+verb, fmt.Sprintf(verb, v), secrets)
		}
		assertNone(t, name+" Sprint", fmt.Sprint(v), secrets)
		assertNone(t, name+" Errorf", fmt.Errorf("x %v", v).Error(), secrets)
		assertNone(t, name+" errors.New", errors.New(fmt.Sprint(v)).Error(), secrets)
		var lb bytes.Buffer
		log.New(&lb, "", 0).Printf("%+v", v)
		assertNone(t, name+" log", lb.String(), secrets)
		var tb bytes.Buffer
		slog.New(slog.NewTextHandler(&tb, nil)).Info("m", "v", v)
		assertNone(t, name+" slog text", tb.String(), secrets)
		slog.New(slog.NewTextHandler(&tb, nil)).Info("m", slog.Group("g", slog.Any("v", v)))
		assertNone(t, name+" slog text group", tb.String(), secrets)
	}
	// JSON handler: the types with their own LogValue are safe as an attribute's own value.
	for name, v := range map[string]any{"Match": m, "*Match": &m, "ContextInfo": m.Context, "SuppressedMatch": sm} {
		var jb bytes.Buffer
		slog.New(slog.NewJSONHandler(&jb, nil)).Info("m", "v", v)
		assertNone(t, name+" slog json", jb.String(), secrets)
	}
	// The pinned limit: a bare slice through the JSON handler still marshals Text (as json.Marshal
	// does); the static guard and the type docs say not to log one.
	var jb bytes.Buffer
	slog.New(slog.NewJSONHandler(&jb, nil)).Info("m", "v", []Match{m})
	if !strings.Contains(jb.String(), secrets[0]) {
		t.Log("[]Match through the JSON handler no longer holds Text; update the documented limit")
	}
}

// pVerb is a variable so that the format is not a constant go vet would have to judge.
var pVerb = "%p"

// %p never reaches Format: fmt handles it before it looks for a Formatter. The safe half is
// asserted: a pointer, a slice and a map print an address. The other half is the documented
// limit: %p of a value is a bad verb, and fmt prints the raw fields inside "%!p(...)". It is
// logged, not asserted, so a Go release that changes it shows up here.
func TestPercentPIsOutsideFormat(t *testing.T) {
	m, secrets := plantedMatch()
	for name, v := range map[string]any{"*Match": &m, "[]Match": []Match{m}, "map": map[string]Match{"k": m}} {
		assertNone(t, name+" %p", fmt.Sprintf(pVerb, v), secrets)
	}
	if out := fmt.Sprintf(pVerb, m); !strings.Contains(out, secrets[0]) {
		t.Log("the p verb on a Match value no longer prints Text; update the Limits comment in format.go")
	}
}

func TestFormatKeepsSafeFields(t *testing.T) {
	m, _ := plantedMatch()
	got := fmt.Sprintf("%+v", m)
	for _, want := range []string{`Type:"SSN"`, "Line:7", "Confidence:88.5", `Validator:"ssn"`, `Filename:"doc.txt"`,
		"Columns:5-16", "Text:[11 bytes]", "Metadata:[cluster_members,source]", "PositiveKeywords:1"} {
		if !strings.Contains(got, want) {
			t.Errorf("%%+v of Match lacks %q: %s", want, got)
		}
	}
	var tb bytes.Buffer
	slog.New(slog.NewTextHandler(&tb, nil)).Info("m", "v", m)
	for _, want := range []string{"v.type=SSN", "v.line=7", "v.text_bytes=11", "v.filename=doc.txt"} {
		if !strings.Contains(tb.String(), want) {
			t.Errorf("slog text lacks %q: %s", want, tb.String())
		}
	}
	sm := SuppressedMatch{Match: m, SuppressedBy: "rule-1", RuleReason: "fixture"}
	if s := fmt.Sprintf("%v", sm); !strings.Contains(s, `SuppressedBy:"rule-1"`) || !strings.Contains(s, `Type:"SSN"`) {
		t.Errorf("SuppressedMatch summary: %s", s)
	}
}
