// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package redact_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/pkg/redact"
)

// #1124: fmt and slog read unexported fields by reflection, so a Result printed with %+v or by
// slog's text handler used to carry every matched substring. These tests format a Result and a
// Request through every verb and both slog handlers and assert that no planted value, no hex
// form of it, no redacted body and no bystander word appears.

const bystander = "zqxbystander"

// plantedValues are built at run time so the source file holds no whole value.
func plantedValues() []string {
	return []string{
		"5500-0000-" + "0000-0004",
		"alice@" + "example.com",
		"123-45-" + "0101",
	}
}

func redactPlanted(t *testing.T) (redact.Result, redact.Request, []string) {
	t.Helper()
	eng, err := redact.NewEngine(redact.EngineOptions{
		Checks: []string{"CREDIT_CARD", "EMAIL", "SSN"}, Strategy: redact.FormatPreserving})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = eng.Close() })
	v := plantedValues()
	in := "card " + v[0] + " from " + v[1] + "\nSSN " + v[2] + " on file " + bystander + "\n"
	req := redact.Request{Text: in, Label: "req-1", AllowSuppressions: []redact.Rule{{Type: "SSN", Scope: "x", Reason: "r"}}}
	res, err := eng.Redact(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	// Non-vacuity: every planted value really was found, and the body is not empty.
	held := ""
	for _, f := range res.FindingsWithMatchText() {
		held += f.MatchText + "\n"
	}
	for _, p := range v {
		if !strings.Contains(held, p) {
			t.Fatalf("control: FindingsWithMatchText lacks %q; got %q", p, held)
		}
	}
	if res.Redacted == "" {
		t.Fatal("control: empty redacted body")
	}
	return *res, req, v
}

// forbidden lists every string no printed form may contain.
func forbidden(res redact.Result, req redact.Request, v []string) []string {
	out := []string{bystander, res.Redacted, req.Text}
	for _, p := range v {
		out = append(out, p, hex.EncodeToString([]byte(p)), strings.ToUpper(hex.EncodeToString([]byte(p))))
	}
	return out
}

func printings(res redact.Result, req redact.Request) map[string]string {
	out := map[string]string{}
	resPtr, reqPtr := &res, &req
	for name, val := range map[string]any{"Result": res, "*Result": resPtr, "Request": req, "*Request": reqPtr,
		"[]Result": []redact.Result{res}, "map": map[string]redact.Result{"k": res},
		"struct": struct{ R redact.Result }{res}, "[]*Request": []*redact.Request{reqPtr}} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%d", "%x", "%X", "%10.3v"} {
			out[name+" "+verb] = fmt.Sprintf(verb, val)
		}
		out[name+" Sprint"] = fmt.Sprint(val)
		out[name+" Sprintln"] = fmt.Sprintln(val)
		out[name+" Errorf"] = fmt.Errorf("upstream rejected %v", val).Error()
		out[name+" Errorf %w"] = fmt.Errorf("wrapped %w", errors.New(fmt.Sprint(val))).Error()
		var lb bytes.Buffer
		log.New(&lb, "", 0).Printf("redacted: %+v", val)
		out[name+" log"] = lb.String()
		for hname, mk := range map[string]func(*bytes.Buffer) *slog.Logger{
			"text": func(b *bytes.Buffer) *slog.Logger { return slog.New(slog.NewTextHandler(b, nil)) },
			"json": func(b *bytes.Buffer) *slog.Logger { return slog.New(slog.NewJSONHandler(b, nil)) },
		} {
			var b bytes.Buffer
			l := mk(&b)
			l.Info("m", "v", val)
			l.Info("m", slog.Group("g", slog.Any("v", val)))
			l.With("v", val).Info("m")
			out[name+" slog "+hname] = b.String()
		}
	}
	return out
}

func TestPrintedResultAndRequestHoldNoPayload(t *testing.T) {
	res, req, v := redactPlanted(t)
	bad := forbidden(res, req, v)
	seen := 0
	for name, got := range printings(res, req) {
		seen++
		if got == "" {
			t.Errorf("%s: printed nothing (vacuous)", name)
		}
		for _, b := range bad {
			// Pinned limit: slog resolves LogValuer only on an attribute's own value, so the
			// JSON handler marshals a slice, map or struct WRAPPING a Result or Request with
			// encoding/json, which prints their exported Redacted and Text. json.Marshal does
			// the same by design (no MarshalJSON is added), so those rows are not asserted.
			if strings.Contains(name, "slog json") && wrapped(name) {
				continue
			}
			if strings.Contains(got, b) {
				t.Errorf("%s printed %q: %s", name, b, got)
			}
		}
	}
	if seen < 100 {
		t.Fatalf("only %d printings checked", seen)
	}
}

func TestPrintedFormShowsOnlyCounts(t *testing.T) {
	res, req, _ := redactPlanted(t)
	if got, want := fmt.Sprintf("%+v", res), fmt.Sprintf("redact.Result{Redacted:[%d bytes] Findings:3 Suppressed:0 Incomplete:false}", len(res.Redacted)); got != want {
		t.Errorf("Result = %q, want %q", got, want)
	}
	if got, want := fmt.Sprintf("%v", &req), fmt.Sprintf(`redact.Request{Label:"req-1" Text:[%d bytes] Strategy:engine-default Rules:1}`, len(req.Text)); got != want {
		t.Errorf("Request = %q, want %q", got, want)
	}
	var b bytes.Buffer
	slog.New(slog.NewTextHandler(&b, nil)).Info("m", "result", res)
	for _, w := range []string{"result.findings=3", "result.redacted_bytes=", "result.incomplete=false"} {
		if !strings.Contains(b.String(), w) {
			t.Errorf("slog text %q lacks %q", b.String(), w)
		}
	}
}

// A nil *Result must not panic and must not print a payload: fmt prints <nil>.
func TestPrintedNilResultPointer(t *testing.T) {
	var r *redact.Result
	if got := fmt.Sprintf("%v", r); got != "<nil>" {
		t.Errorf("nil *Result printed %q", got)
	}
}

// The deliberate accessors are unchanged: Findings and AuditRecord hold no value, and
// FindingsWithMatchText holds every one (the opt-in).
func TestAccessorsUnchanged(t *testing.T) {
	res, req, v := redactPlanted(t)
	for _, s := range []string{fmt.Sprintf("%+v", res.Findings()), fmt.Sprintf("%+v", res.AuditRecord())} {
		for _, p := range v {
			if strings.Contains(s, p) {
				t.Errorf("accessor printed %q", p)
			}
		}
	}
	if got := fmt.Sprintf("%+v", res.FindingsWithMatchText()); !strings.Contains(got, v[0]) {
		t.Errorf("opt-in accessor lost its value: %s", got)
	}
	_ = req
}

func wrapped(name string) bool {
	for _, p := range []string{"[]", "map", "struct"} {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}
