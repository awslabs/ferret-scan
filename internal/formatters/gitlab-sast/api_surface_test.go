// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package gitlabsast

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestFormatterError(t *testing.T) {
	cause := errors.New("disk full")
	withCause := NewFormatterError("write failed", cause)
	if withCause.Message != "write failed" || withCause.Cause != cause {
		t.Fatalf("NewFormatterError fields = %+v", withCause)
	}
	if got, want := withCause.Error(), "formatter error: write failed: disk full"; got != want {
		t.Errorf("Error() with cause = %q, want %q", got, want)
	}
	if !errors.Is(withCause, cause) {
		t.Error("errors.Is must reach the cause through Unwrap")
	}
	if withCause.Unwrap() != cause {
		t.Error("Unwrap() must return the cause")
	}

	bare := NewFormatterError("no cause", nil)
	if got, want := bare.Error(), "formatter error: no cause"; got != want {
		t.Errorf("Error() without cause = %q, want %q", got, want)
	}
	if bare.Unwrap() != nil {
		t.Error("Unwrap() without a cause must be nil")
	}
}

func TestMappingError(t *testing.T) {
	err := NewMappingError("unknown type")
	if err.Message != "unknown type" {
		t.Errorf("Message = %q", err.Message)
	}
	if got, want := err.Error(), "mapping error: unknown type"; got != want {
		t.Errorf("Error() = %q, want %q", got, want)
	}
}

func TestFormatterNameDescriptionExtension(t *testing.T) {
	f := NewFormatter()
	if got := f.Name(); got != "gitlab-sast" {
		t.Errorf("Name() = %q", got)
	}
	if got := f.FileExtension(); got != "json" {
		t.Errorf("FileExtension() = %q, want json", got)
	}
	if got := f.Description(); !strings.Contains(got, "GitLab Security") {
		t.Errorf("Description() = %q, want it to name the GitLab Security format", got)
	}
}

func TestReportToJSON(t *testing.T) {
	report := &GitLabSecurityReport{
		Version:         GitLabSASTSchemaVersion,
		Vulnerabilities: []GitLabVulnerability{{ID: "v1", Severity: "High"}},
		Remediations:    []GitLabRemediation{},
	}
	out, err := report.ToJSON()
	if err != nil {
		t.Fatalf("ToJSON: %v", err)
	}
	if !strings.Contains(string(out), "\n  \"version\": \"15.0.4\"") {
		t.Errorf("ToJSON must indent with two spaces, got:\n%s", out)
	}
	var back GitLabSecurityReport
	if err := json.Unmarshal(out, &back); err != nil {
		t.Fatalf("ToJSON output is not JSON: %v", err)
	}
	if back.Version != report.Version || len(back.Vulnerabilities) != 1 || back.Vulnerabilities[0].ID != "v1" {
		t.Errorf("round trip lost data: %+v", back)
	}
}

func TestEnsureNoSensitiveData(t *testing.T) {
	s := &DataSanitizer{}
	cases := []struct{ name, in, want string }{
		{"empty", "", ""},
		{"nothing sensitive", "plain words only", "plain words only"},
		{"card", "pay 4111 1111 1111 1111 now", "pay [CREDIT-CARD] now"},
		{"ssn", "id 123-45-6789 end", "id [SSN] end"},
		{"phone", "call 555-123-4567 today", "call [PHONE] today"},
		{"email", "mail user@example.com now", "mail [EMAIL] now"},
		{"aws access key", "key AKIAIOSFODNN7EXAMPLE end", "key [AWS-ACCESS-KEY] end"},
		{"aws secret key", "secret ABCDEFGHIJ/KLMNOPQRST+uvwxyz0123456789=a end", "secret [AWS-SECRET-KEY] end"},
		{"api key", "token " + strings.Repeat("a1_", 11) + " end", "token [API-KEY] end"},
		{"ip", "host 10.20.30.40 up", "host [IP-ADDRESS] up"},
		{"vin", "car 1HGCM82633A004352 sold", "car [VIN] sold"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := s.EnsureNoSensitiveData(tc.in); got != tc.want {
				t.Errorf("EnsureNoSensitiveData(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestReplacePattern(t *testing.T) {
	s := &DataSanitizer{}
	if got := s.replacePattern("a1b22c333", `\d+`, "#"); got != "a#b#c#" {
		t.Errorf("replacePattern = %q, want a#b#c#", got)
	}
	// An invalid pattern must leave the text untouched rather than fail.
	if got := s.replacePattern("keep (me", `(`, "x"); got != "keep (me" {
		t.Errorf("replacePattern with a bad pattern = %q, want the input unchanged", got)
	}
}

func TestIsValidSeverity(t *testing.T) {
	v := NewSchemaValidator()
	for _, ok := range []string{"Critical", "High", "Medium", "Low", "Info"} {
		if !v.IsValidSeverity(ok) {
			t.Errorf("IsValidSeverity(%q) = false, want true", ok)
		}
	}
	// The GitLab schema is case sensitive and has no "Unknown" here.
	for _, bad := range []string{"", "high", "HIGH", "Unknown", "Severe"} {
		if v.IsValidSeverity(bad) {
			t.Errorf("IsValidSeverity(%q) = true, want false", bad)
		}
	}
}

func TestIsValidVersionFormat(t *testing.T) {
	for _, ok := range []string{"15.0.4", "0.0.0", "1.22.333"} {
		if !isValidVersionFormat(ok) {
			t.Errorf("isValidVersionFormat(%q) = false", ok)
		}
	}
	for _, bad := range []string{"", "15.0", "15.0.4.1", "v15.0.4", "15.0.x", "15.0.4-rc1", " 15.0.4"} {
		if isValidVersionFormat(bad) {
			t.Errorf("isValidVersionFormat(%q) = true", bad)
		}
	}
}

func TestValidateSchemaVersion(t *testing.T) {
	lenient := NewSchemaValidator()
	strict := NewSchemaValidator()
	strict.strictMode = true

	cases := []struct {
		name    string
		v       *SchemaValidator
		version string
		want    string // substring of the error; "" means no error
	}{
		{"supported", lenient, "15.0.4", ""},
		{"empty", lenient, "", "schema version is required"},
		{"unknown but well formed, lenient", lenient, "16.1.0", ""},
		{"malformed, lenient", lenient, "sixteen", "invalid version format: sixteen"},
		{"unknown, strict", strict, "16.1.0", "unsupported schema version: 16.1.0"},
		{"supported, strict", strict, "15.0.0", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.v.ValidateSchemaVersion(tc.version)
			if tc.want == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			var sve *SchemaValidationError
			if !errors.As(err, &sve) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want a *SchemaValidationError containing %q", err, tc.want)
			}
		})
	}
}

func TestSchemaValidationError(t *testing.T) {
	e := NewSchemaValidationError("bad %s %d", "thing", 7)
	if e.Message != "bad thing 7" {
		t.Errorf("Message = %q", e.Message)
	}
	if e.Context == nil || len(e.Context) != 0 {
		t.Errorf("Context must start as an empty non-nil map, got %#v", e.Context)
	}
	if got, want := e.Error(), "schema validation error: bad thing 7"; got != want {
		t.Errorf("Error() = %q, want %q", got, want)
	}
	if d := e.GetDetails(); !reflect.DeepEqual(d, map[string]interface{}{"message": "bad thing 7"}) {
		t.Errorf("GetDetails() on a bare error = %#v", d)
	}

	// The With* methods mutate and return the receiver so calls chain.
	chained := e.WithField("severity").WithValue("Bogus").WithContext("index", 3)
	if chained != e {
		t.Error("With* methods must return the receiver")
	}
	if got, want := e.Error(), "schema validation error: bad thing 7 (field: severity) (value: Bogus)"; got != want {
		t.Errorf("Error() = %q, want %q", got, want)
	}
	want := map[string]interface{}{
		"message": "bad thing 7",
		"field":   "severity",
		"value":   "Bogus",
		"context": map[string]interface{}{"index": 3},
	}
	if d := e.GetDetails(); !reflect.DeepEqual(d, want) {
		t.Errorf("GetDetails() = %#v, want %#v", d, want)
	}

	// WithContext must tolerate a zero-value error whose Context map is nil.
	zero := &SchemaValidationError{Message: "m"}
	zero.WithContext("k", "v")
	if zero.Context["k"] != "v" {
		t.Errorf("WithContext on a nil map lost the entry: %#v", zero.Context)
	}
}
