// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package validators

import (
	stdctx "context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/awslabs/ferret-scan/v2/internal/context"
	"github.com/awslabs/ferret-scan/v2/internal/detector"
	"github.com/awslabs/ferret-scan/v2/internal/execguard"
	"github.com/awslabs/ferret-scan/v2/internal/observability"
	"github.com/awslabs/ferret-scan/v2/internal/preprocessors"
	"github.com/awslabs/ferret-scan/v2/internal/router"
)

// Tests for the functions of this package that no earlier test executed (#1092,
// second pass). Each test says how production reaches the function, or that
// nothing does.

// fixedValidator returns recognisable values from every method, so a test can
// tell a delegated call from a default.
type fixedValidator struct {
	conf    float64
	checks  map[string]bool
	ctxAdj  float64
	matches []detector.Match
	err     error
}

func (v fixedValidator) CalculateConfidence(string) (float64, map[string]bool) {
	return v.conf, v.checks
}
func (v fixedValidator) AnalyzeContext(string, detector.ContextInfo) float64 { return v.ctxAdj }
func (v fixedValidator) ValidateContent(string, string) ([]detector.Match, error) {
	return v.matches, v.err
}

// anonPanicValidator panics; it is registered WITHOUT a name below so the
// dispatch falls back to validatorName.
type anonPanicValidator struct{}

func (anonPanicValidator) CalculateConfidence(string) (float64, map[string]bool) { return 0, nil }
func (anonPanicValidator) AnalyzeContext(string, detector.ContextInfo) float64   { return 0 }
func (anonPanicValidator) ValidateContent(string, string) ([]detector.Match, error) {
	panic("boom in unnamed validator")
}

// debugObserver returns an observer whose --debug channel writes into the
// returned buffer.
func debugObserver() (observability.Observer, *lockedBuffer) {
	var log lockedBuffer
	obs := observability.New(true, &log)
	return obs, &log
}

// detector.Validator is an interface the Detector must satisfy for the scan
// pipeline (parallel.RunValidators). It never asks the facade for a confidence
// or a context score: the facade scores nothing itself, so both methods return
// the zero value today.
func TestDetectorValidatorInterfaceMethodsReturnZero(t *testing.T) {
	var v detector.Validator = NewDetector(nil)

	conf, checks := v.CalculateConfidence("123-45-6789")
	if conf != 0.0 || checks != nil {
		t.Errorf("CalculateConfidence = (%v, %v), want (0, nil)", conf, checks)
	}
	if got := v.AnalyzeContext("123-45-6789", detector.ContextInfo{FullLine: "ssn 123-45-6789"}); got != 0.0 {
		t.Errorf("AnalyzeContext = %v, want 0", got)
	}
}

// MetadataValidatorAdapter implements detector.Validator and
// PreprocessorAwareValidator for the metadata bridge. Detector.SetupValidators
// wraps a METADATA validator that is not preprocessor-aware in it.
func TestMetadataValidatorAdapterDelegatesAndAdvertises(t *testing.T) {
	inner := fixedValidator{conf: 77.5, checks: map[string]bool{"shape": true}, ctxAdj: -12.5}
	var adapter PreprocessorAwareValidator = &MetadataValidatorAdapter{validator: inner}

	conf, checks := adapter.CalculateConfidence("value")
	if conf != 77.5 || !reflect.DeepEqual(checks, map[string]bool{"shape": true}) {
		t.Errorf("CalculateConfidence = (%v, %v), want the inner validator's (77.5, map[shape:true])", conf, checks)
	}
	if got := adapter.AnalyzeContext("value", detector.ContextInfo{}); got != -12.5 {
		t.Errorf("AnalyzeContext = %v, want the inner validator's -12.5", got)
	}

	want := []string{
		router.PreprocessorTypeImageMetadata,
		router.PreprocessorTypeDocumentMetadata,
		router.PreprocessorTypeOfficeMetadata,
		router.PreprocessorTypeAudioMetadata,
		router.PreprocessorTypeVideoMetadata,
	}
	if got := adapter.GetSupportedPreprocessors(); !reflect.DeepEqual(got, want) {
		t.Errorf("GetSupportedPreprocessors = %v, want all five metadata preprocessor types %v", got, want)
	}
}

func TestMetadataValidatorAdapterSetPreprocessorValidationRules(t *testing.T) {
	rules := map[string]ValidationRule{
		router.PreprocessorTypeImageMetadata:    {SensitiveFields: []string{"GPS"}},
		router.PreprocessorTypeDocumentMetadata: {SensitiveFields: []string{"Author"}},
	}

	t.Run("no observer is a no-op", func(t *testing.T) {
		a := &MetadataValidatorAdapter{validator: fixedValidator{}}
		a.SetPreprocessorValidationRules(rules) // must not panic
		if a.validator == nil {
			t.Error("the adapter lost its inner validator")
		}
	})

	t.Run("observer without debug stays silent", func(t *testing.T) {
		var log lockedBuffer
		a := &MetadataValidatorAdapter{validator: fixedValidator{}, observer: observability.New(false, &log)}
		a.SetPreprocessorValidationRules(rules)
		if log.String() != "" {
			t.Errorf("debug off but the adapter wrote %q", log.String())
		}
	})

	t.Run("debug observer is told the rules are ignored", func(t *testing.T) {
		obs, log := debugObserver()
		a := &MetadataValidatorAdapter{validator: fixedValidator{}, observer: obs}
		a.SetPreprocessorValidationRules(rules)
		if !strings.Contains(log.String(), "SetPreprocessorValidationRules called with 2 rules (no-op for standard validator)") {
			t.Errorf("debug log = %q, want the no-op notice naming 2 rules", log.String())
		}
	})
}

// The three non-Ctx wrappers below have no production caller (core and cmd use
// the Ctx forms). Each must return exactly what its Ctx twin returns on a
// background context.
func TestEnhancedValidatorBridgeProcessContentMatchesCtxForm(t *testing.T) {
	newBridge := func() *EnhancedValidatorBridge {
		b := NewEnhancedValidatorBridge(nil)
		b.RegisterDocumentValidator("OK", okDocValidator{})
		return b
	}
	content := &preprocessors.ProcessedContent{Text: "body text", OriginalPath: "note.txt", Filename: "note.txt", ProcessorType: "plaintext", Success: true}

	got, err := newBridge().ProcessContent(content)
	if err != nil {
		t.Fatalf("ProcessContent: %v", err)
	}
	want, err := newBridge().ProcessContentCtx(stdctx.Background(), content)
	if err != nil {
		t.Fatalf("ProcessContentCtx: %v", err)
	}
	if len(got) != 1 || got[0].Type != "OKTYPE" || got[0].Filename != "note.txt" {
		t.Fatalf("ProcessContent = %+v, want the one OKTYPE match for note.txt", got)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("ProcessContent = %+v, ProcessContentCtx = %+v: the wrapper must not differ", got, want)
	}

	if _, err := newBridge().ProcessContent(nil); err == nil || !strings.Contains(err.Error(), "nil") {
		t.Errorf("ProcessContent(nil) error = %v, want the nil-content error", err)
	}
}

func TestDocumentValidatorBridgeProcessDocumentContentMatchesCtxForm(t *testing.T) {
	newBridge := func() *DocumentValidatorBridge {
		d := NewDocumentValidatorBridge()
		d.RegisterValidator("OK", okDocValidator{})
		return d
	}
	insights := context.ContextInsights{}

	got, err := newBridge().ProcessDocumentContent("body", "doc.txt", insights)
	if err != nil {
		t.Fatalf("ProcessDocumentContent: %v", err)
	}
	want, err := newBridge().ProcessDocumentContentCtx(stdctx.Background(), "body", "doc.txt", insights)
	if err != nil {
		t.Fatalf("ProcessDocumentContentCtx: %v", err)
	}
	if len(got) != 1 || got[0].Type != "OKTYPE" {
		t.Fatalf("ProcessDocumentContent = %+v, want the one OKTYPE match", got)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("wrapper = %+v, Ctx form = %+v: they must not differ", got, want)
	}
	if got[0].Metadata["validation_path"] != "document" {
		t.Errorf("validation_path = %v, want \"document\"", got[0].Metadata["validation_path"])
	}
}

func TestMetadataValidatorBridgeProcessMetadataContentMatchesCtxForm(t *testing.T) {
	items := []router.MetadataContent{{
		Content:          "Author: Jane Q. Public",
		PreprocessorType: router.PreprocessorTypeDocumentMetadata,
		PreprocessorName: "Document Metadata",
		SourceFile:       "report.docx",
	}}
	newBridge := func() *MetadataValidatorBridge {
		b := NewMetadataValidatorBridge()
		b.SetValidator(&MetadataValidatorAdapter{validator: metaItemStub{}})
		return b
	}

	got, err := newBridge().ProcessMetadataContent(items, context.ContextInsights{})
	if err != nil {
		t.Fatalf("ProcessMetadataContent: %v", err)
	}
	want, err := newBridge().ProcessMetadataContentCtx(stdctx.Background(), items, context.ContextInsights{})
	if err != nil {
		t.Fatalf("ProcessMetadataContentCtx: %v", err)
	}
	if len(got) != 1 || got[0].Type != "METATYPE" || got[0].Text != "Author: Jane Q. Public" {
		t.Fatalf("ProcessMetadataContent = %+v, want one METATYPE match carrying the item's content", got)
	}
	if got[0].Metadata["preprocessor_type"] != router.PreprocessorTypeDocumentMetadata {
		t.Errorf("preprocessor_type = %v, want %q", got[0].Metadata["preprocessor_type"], router.PreprocessorTypeDocumentMetadata)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("wrapper = %+v, Ctx form = %+v: they must not differ", got, want)
	}
}

// validatorName is the label a document validator registered without a name
// gets at the dispatch chokepoint (dual_path_bridge.go, the `name == ""`
// fallback). The label is visible in the cut-short error of a panicking one.
func TestUnnamedDocumentValidatorIsLabelledByItsGoType(t *testing.T) {
	if got, want := validatorName(anonPanicValidator{}), "validators.anonPanicValidator"; got != want {
		t.Errorf("validatorName = %q, want %q", got, want)
	}
	if got, want := validatorName(&anonPanicValidator{}), "*validators.anonPanicValidator"; got != want {
		t.Errorf("validatorName(pointer) = %q, want %q", got, want)
	}

	dvb := NewDocumentValidatorBridge()
	dvb.RegisterValidator("", anonPanicValidator{})
	matches, err := dvb.ProcessDocumentContentCtx(stdctx.Background(), "text", "f.txt", context.ContextInsights{})
	if !errors.Is(err, execguard.ErrValidatorPanicked) {
		t.Fatalf("err = %v, want ErrValidatorPanicked", err)
	}
	if len(matches) != 0 {
		t.Errorf("matches = %v, want none from a panicking validator", matches)
	}
	if want := fmt.Sprintf("validator %q panicked", "validators.anonPanicValidator"); !strings.Contains(err.Error(), want) {
		t.Errorf("error %q does not name the validator by its Go type (%s)", err, want)
	}

	// A named registration is labelled by its check name, not the type.
	named := NewDocumentValidatorBridge()
	named.RegisterValidator("PANIC_CHECK", anonPanicValidator{})
	_, err = named.ProcessDocumentContentCtx(stdctx.Background(), "text", "f.txt", context.ContextInsights{})
	if err == nil || !strings.Contains(err.Error(), `validator "PANIC_CHECK" panicked`) {
		t.Errorf("named registration error = %v, want it to name PANIC_CHECK", err)
	}
}

// A metadata validator is set but the file has no metadata items (a plain
// document the router matched to the metadata path): the bridge records the
// skip and reports an empty, non-nil result.
func TestMetadataBridgeCountsFilesWithNoMetadataItems(t *testing.T) {
	evb := NewEnhancedValidatorBridge(nil)
	evb.SetMetadataValidator(&MetadataValidatorAdapter{validator: metaItemStub{}})

	for i := 0; i < 2; i++ {
		matches, err := evb.metadataBridge.ProcessMetadataContentCtx(stdctx.Background(), nil, context.ContextInsights{})
		if err != nil {
			t.Fatalf("call %d: %v", i, err)
		}
		if matches == nil || len(matches) != 0 {
			t.Fatalf("call %d: matches = %#v, want an empty non-nil slice", i, matches)
		}
	}

	m := evb.GetDetailedMetrics()
	if got := m["metadata_files_skipped"]; got != int64(2) {
		t.Errorf("metadata_files_skipped = %v, want 2", got)
	}
	reasons, ok := m["metadata_skip_reasons"].(map[string]int64)
	if !ok || reasons["no_metadata_items"] != 2 {
		t.Errorf("metadata_skip_reasons = %v, want no_metadata_items=2", m["metadata_skip_reasons"])
	}
}

// NewEnhancedValidatorBridge(nil) takes getDefaultDualPathConfig.
func TestNewEnhancedValidatorBridgeNilConfigGetsDefaults(t *testing.T) {
	got := NewEnhancedValidatorBridge(nil).config
	want := &DualPathConfig{
		EnableContextIntegration: true,
		EnableFallbackMode:       true,
		EnableMetrics:            true,
		EnableDebugLogging:       true,
		MaxRetries:               3,
		TimeoutDuration:          30 * time.Second,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("default config = %+v, want %+v", got, want)
	}

	// A config the caller supplies is used as given, not replaced.
	custom := &DualPathConfig{MaxRetries: 9}
	if NewEnhancedValidatorBridge(custom).config != custom {
		t.Error("a non-nil config must be kept as is")
	}
	// Each call hands out its own copy, so one bridge cannot change another's.
	a, b := getDefaultDualPathConfig(), getDefaultDualPathConfig()
	a.MaxRetries = 0
	if b.MaxRetries != 3 {
		t.Errorf("defaults share state: second copy MaxRetries = %d, want 3", b.MaxRetries)
	}
}

// One run through the bridge moves the counters; GetMetrics returns a copy of
// them; GetDetailedMetrics reports the same numbers by name; ResetMetrics sets
// the counters back. (These are reached by nothing in production today.)
func TestBridgeMetricsLifecycle(t *testing.T) {
	evb := NewEnhancedValidatorBridge(nil)
	evb.RegisterDocumentValidator("OK", okDocValidator{})
	evb.SetMetadataValidator(&MetadataValidatorAdapter{validator: metaItemStub{}})

	fresh := evb.GetMetrics()
	if fresh.TotalValidations != 0 || fresh.RoutingSuccesses != 0 {
		t.Fatalf("a new bridge has metrics %+v, want zeros", fresh)
	}

	content := &preprocessors.ProcessedContent{Text: "body text", OriginalPath: "note.txt", Filename: "note.txt", ProcessorType: "plaintext", Success: true}
	if _, err := evb.ProcessContentCtx(stdctx.Background(), content); err != nil {
		t.Fatalf("ProcessContentCtx: %v", err)
	}
	// And one metadata-less pass, which counts a skipped file.
	if _, err := evb.metadataBridge.ProcessMetadataContentCtx(stdctx.Background(), nil, context.ContextInsights{}); err != nil {
		t.Fatal(err)
	}

	m := evb.GetMetrics()
	if m.TotalValidations != 1 || m.SuccessfulValidations != 1 || m.FailedValidations != 0 {
		t.Errorf("after one run: total/ok/failed = %d/%d/%d, want 1/1/0", m.TotalValidations, m.SuccessfulValidations, m.FailedValidations)
	}
	if m.RoutingSuccesses != 1 || m.RoutingFailures != 0 {
		t.Errorf("routing success/failure = %d/%d, want 1/0", m.RoutingSuccesses, m.RoutingFailures)
	}
	// The returned value is a copy: changing it does not change the bridge.
	m.TotalValidations = 99
	if got := evb.GetMetrics().TotalValidations; got != 1 {
		t.Errorf("GetMetrics hands out live state: TotalValidations became %d after editing the copy", got)
	}

	d := evb.GetDetailedMetrics()
	for key, want := range map[string]interface{}{
		"total_validations":              int64(1),
		"successful_validations":         int64(1),
		"failed_validations":             int64(0),
		"fallback_activations":           int64(0),
		"routing_successes":              int64(1),
		"routing_failures":               int64(0),
		"routing_success_rate":           1.0,
		"document_validations_processed": int64(1),
		"document_matches_found":         int64(1),
		"metadata_files_skipped":         int64(1),
	} {
		if got, ok := d[key]; !ok || got != want {
			t.Errorf("detailed metric %q = %v (present %v), want %v", key, got, ok, want)
		}
	}
	if d["document_average_confidence"] != 35.0 {
		t.Errorf("document_average_confidence = %v, want 35 ((0+70)/2 for the first match)", d["document_average_confidence"])
	}
	for _, key := range []string{"average_processing_time_ms", "document_path_time_ms", "metadata_path_time_ms", "routing_time_ms",
		"context_analysis_time_ms", "context_boosts", "context_penalties", "document_processing_time_ms",
		"metadata_items_processed", "metadata_matches_found", "metadata_average_confidence", "metadata_processing_time_ms",
		"preprocessor_breakdown", "metadata_skip_reasons"} {
		if _, ok := d[key]; !ok {
			t.Errorf("detailed metrics lack %q", key)
		}
	}

	evb.ResetMetrics()
	after := evb.GetMetrics()
	if after.TotalValidations != 0 || after.SuccessfulValidations != 0 || after.RoutingSuccesses != 0 || after.FallbackActivations != 0 {
		t.Errorf("after ResetMetrics the bridge counters are %+v, want zeros", after)
	}
	d = evb.GetDetailedMetrics()
	for _, key := range []string{"document_validations_processed", "document_matches_found", "metadata_files_skipped", "metadata_items_processed"} {
		if d[key] != int64(0) {
			t.Errorf("after ResetMetrics %q = %v, want 0", key, d[key])
		}
	}
	if reasons := d["metadata_skip_reasons"].(map[string]int64); len(reasons) != 0 {
		t.Errorf("after ResetMetrics skip reasons = %v, want none", reasons)
	}
	if _, ok := d["routing_success_rate"]; ok {
		t.Error("with no routings counted there is no success rate to report")
	}
}

func TestBridgeMetricsOnBridgeWithoutSubBridges(t *testing.T) {
	evb := &EnhancedValidatorBridge{metrics: &DualPathMetrics{TotalValidations: 4}}

	d := evb.GetDetailedMetrics()
	if d["total_validations"] != int64(4) {
		t.Errorf("total_validations = %v, want 4", d["total_validations"])
	}
	if _, ok := d["document_matches_found"]; ok {
		t.Error("no document bridge, but document metrics were reported")
	}
	if _, ok := d["metadata_files_skipped"]; ok {
		t.Error("no metadata bridge, but metadata metrics were reported")
	}
	evb.ResetMetrics() // must not dereference the missing sub-bridges
	if evb.metrics.TotalValidations != 0 {
		t.Errorf("TotalValidations = %d after reset, want 0", evb.metrics.TotalValidations)
	}
}

// LogOperationalStatus writes the status block through the debug channel. It
// has no production caller.
func TestLogOperationalStatus(t *testing.T) {
	t.Run("no observer", func(t *testing.T) {
		NewEnhancedValidatorBridge(nil).LogOperationalStatus() // must return quietly
	})

	t.Run("observer with debug off", func(t *testing.T) {
		var log lockedBuffer
		evb := NewEnhancedValidatorBridge(nil)
		evb.SetObserver(observability.New(false, &log))
		evb.LogOperationalStatus()
		if log.String() != "" {
			t.Errorf("debug off but the status wrote %q", log.String())
		}
	})

	t.Run("debug observer after one run", func(t *testing.T) {
		obs, log := debugObserver()
		evb := NewEnhancedValidatorBridge(nil)
		evb.SetObserver(obs)
		evb.RegisterDocumentValidator("OK", okDocValidator{})
		content := &preprocessors.ProcessedContent{Text: "body", OriginalPath: "a.txt", Filename: "a.txt", ProcessorType: "plaintext", Success: true}
		if _, err := evb.ProcessContent(content); err != nil {
			t.Fatal(err)
		}

		before := log.String()
		evb.LogOperationalStatus()
		status := strings.TrimPrefix(log.String(), before)
		for _, want := range []string{
			"Enhanced Validator Bridge Status:",
			"Total Validations: 1",
			"operational_status:   Success Rate: 100.00%", // not the routing line, which ends the same way
			"Fallback Activations: 0",
			"Routing Success Rate: 100.00%",
			"Average Processing Time: ",
		} {
			if !strings.Contains(status, want) {
				t.Errorf("status block lacks %q:\n%s", want, status)
			}
		}
	})
}
