// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package preprocessors

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

// These tests execute the base preprocessor, error-handling, resource-limit, shared-utility and
// position-mapping helpers that nothing else in the package called (#1092).

func TestCovBaseAccessorsAndLogging(t *testing.T) {
	bmp := NewBaseMetadataPreprocessor("unit", "unit_metadata")
	if bmp.GetName() != "unit" {
		t.Errorf("GetName = %q", bmp.GetName())
	}
	if bmp.GetObserver() != nil || bmp.GetRouter() != nil {
		t.Error("a fresh preprocessor has neither observer nor router")
	}
	// With no observer every logger is a silent no-op.
	bmp.LogDebugInfo("x")
	bmp.LogFileSystemInfo("a.bin", 1, "m")
	bmp.LogSuccessfulProcessing("a.bin", 1, "m")
	bmp.LogRetryAttempt("a.bin", 0)

	var log bytes.Buffer
	obs := debugObserver(&log)
	bmp.SetObserver(obs)
	if bmp.GetObserver() != obs {
		t.Error("GetObserver must return the observer that was set")
	}
	router := &stubRouter{}
	bmp.SetRouter(router)
	if bmp.GetRouter() != RouterInterface(router) {
		t.Error("GetRouter must return the router that was set")
	}

	bmp.LogDebugInfo("debug-line")
	bmp.LogFileSystemInfo("a.bin", 42, "application/x-test")
	bmp.LogSuccessfulProcessing("a.bin", 42, "application/x-test")
	bmp.LogRetryAttempt("a.bin", 1)
	got := log.String()
	for _, want := range []string{
		"debug-line",
		"File system info - Name: a.bin, Size: 42 bytes, Type: application/x-test",
		"Successfully extracted unit_metadata metadata - Name: a.bin, Size: 42 bytes, Type: application/x-test",
		"Retrying unit_metadata metadata extraction for a.bin (attempt 2)",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("debug log missing %q\n%s", want, got)
		}
	}
}

func TestCovBaseValidateAndContext(t *testing.T) {
	bmp := NewBaseMetadataPreprocessor("unit", "unit_metadata")
	dir := t.TempDir()
	small := filepath.Join(dir, "s.bin")
	if err := os.WriteFile(small, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := bmp.ValidateFileSize(small, true); err != nil {
		t.Errorf("small video file: %v", err)
	}
	if err := bmp.ValidateFileSize(small, false); err != nil {
		t.Errorf("small audio file: %v", err)
	}
	if err := bmp.ValidateFileSize(filepath.Join(dir, "missing"), false); err == nil ||
		!strings.Contains(err.Error(), "failed to get file info") {
		t.Errorf("missing file: %v", err)
	}

	ctx, cancel := bmp.CreateProcessingContext()
	defer cancel()
	if _, ok := ctx.Deadline(); !ok || ctx.Err() != nil {
		t.Error("processing context must carry a live deadline")
	}
}

func TestCovResourceLimits(t *testing.T) {
	rm := NewMediaResourceManager()
	def := rm.GetLimits()
	if def.MaxVideoFileSize != 500<<20 || def.MaxAudioFileSize != 100<<20 ||
		def.ProcessingTimeout != 30*time.Second || def.MaxMemoryUsage != 50<<20 {
		t.Errorf("default limits = %+v", def)
	}

	// SetLimits replaces what ValidateFileSize and CreateProcessingContext enforce.
	rm.SetLimits(&ResourceLimits{MaxVideoFileSize: 3, MaxAudioFileSize: 5, ProcessingTimeout: time.Hour})
	if rm.GetLimits().MaxAudioFileSize != 5 {
		t.Error("SetLimits did not take effect")
	}
	f := filepath.Join(t.TempDir(), "f.bin")
	if err := os.WriteFile(f, []byte("123456"), 0o600); err != nil {
		t.Fatal(err)
	}
	// A file exactly at the limit is accepted; one byte over is not.
	rm.SetLimits(&ResourceLimits{MaxVideoFileSize: 6, MaxAudioFileSize: 6, ProcessingTimeout: time.Hour})
	if err := rm.ValidateFileSize(f, false); err != nil {
		t.Errorf("a file at the limit: %v", err)
	}
	rm.SetLimits(&ResourceLimits{MaxVideoFileSize: 3, MaxAudioFileSize: 5, ProcessingTimeout: time.Hour})
	if err := rm.ValidateFileSize(f, false); err == nil || !strings.Contains(err.Error(), "max 5 bytes for audio files") {
		t.Errorf("audio limit: %v", err)
	}
	if err := rm.ValidateFileSize(f, true); err == nil || !strings.Contains(err.Error(), "max 3 bytes for video files") {
		t.Errorf("video limit: %v", err)
	}
	ctx, cancel := rm.CreateProcessingContext()
	defer cancel()
	if dl, _ := ctx.Deadline(); time.Until(dl) < 30*time.Minute {
		t.Error("CreateProcessingContext must use the configured timeout")
	}
	if getFileTypeString(true) != "video" || getFileTypeString(false) != "audio" {
		t.Error("getFileTypeString")
	}
}

func TestCovHandleErrorAndBuilders(t *testing.T) {
	bmp := NewBaseMetadataPreprocessor("unit", "unit_metadata")
	var content *ProcessedContent
	stderr := captureLogOutput(t, func() {
		content = bmp.HandleError("/a/b/clip.mp4", "video", errors.New("file too large: 9 bytes"))
	})
	if content.Success || content.ProcessorType != "unit_metadata" || content.Format != "video_metadata" ||
		content.Filename != "clip.mp4" {
		t.Errorf("content = %+v", content)
	}
	var mpe *MediaProcessingError
	if !errors.As(content.Error, &mpe) || mpe.GetErrorType() != ErrorTypeFileSize {
		t.Fatalf("error = %v", content.Error)
	}
	if mpe.GetContext()["suggestion"] == nil {
		t.Error("a file-size error carries a suggestion")
	}
	if !strings.Contains(stderr, "[WARN]") || !strings.Contains(stderr, "clip.mp4") {
		t.Errorf("stderr = %q", stderr)
	}
	// The embedded handler returns nil for a nil error (asserted in TestCovGracefulDegradationSuggestions);
	// BaseMetadataPreprocessor.HandleError dereferences that nil, so it is only ever called with an error.

	ok := bmp.BuildSuccessContent("/d/f.txt", "one two\nthree", "fmt", 4)
	if !ok.Success || ok.WordCount != 3 || ok.LineCount != 2 || ok.CharCount != 13 || ok.PageCount != 4 ||
		ok.ProcessorType != "unit_metadata" || ok.Filename != "f.txt" || ok.Metadata == nil {
		t.Errorf("success content = %+v", ok)
	}
	cause := errors.New("boom")
	bad := bmp.BuildErrorContent("/d/f.txt", "fmt", cause)
	if bad.Success || bad.Error != cause || bad.ProcessorType != "unit_metadata" || bad.Text != "" {
		t.Errorf("error content = %+v", bad)
	}
}

func TestCovShouldRetryAndProcessWithRetry(t *testing.T) {
	bmp := NewBaseMetadataPreprocessor("unit", "unit_metadata")

	retryable := NewMediaProcessingError("f", "x", ErrorTypeFileAccess, "m", nil)
	if !bmp.ShouldRetry(retryable, 0) || !bmp.ShouldRetry(retryable, 2) {
		t.Error("file_access is retried below the cap")
	}
	if bmp.ShouldRetry(retryable, 3) {
		t.Error("attempt 3 reaches the default cap of 3")
	}
	if bmp.ShouldRetry(NewMediaProcessingError("f", "x", ErrorTypeFileSize, "m", nil), 0) {
		t.Error("file_size is skipped, not retried")
	}
	// A plain error is classified first.
	if !bmp.ShouldRetry(errors.New("open x: permission denied"), 0) {
		t.Error("a permission error classifies as file_access and is retried")
	}
	if bmp.ShouldRetry(errors.New("something odd"), 0) {
		t.Error("an unknown error is not retried")
	}

	// ApplyConfig changes the cap; a zero MaxRetries leaves it alone.
	bmp.ApplyConfig(&MetadataProcessingConfig{MaxRetries: 1})
	if bmp.ShouldRetry(retryable, 1) {
		t.Error("cap of 1 must stop the retry at attempt 1")
	}
	bmp.ApplyConfig(&MetadataProcessingConfig{})
	if !bmp.ShouldRetry(retryable, 0) || bmp.ShouldRetry(retryable, 1) {
		t.Error("an empty config must not change the cap")
	}

	// One retry: the first call fails with a retryable error, the second succeeds.
	calls := 0
	want := &ProcessedContent{Text: "ok", Success: true}
	got, err := bmp.ProcessWithRetry("f", func() (*ProcessedContent, error) {
		calls++
		if calls == 1 {
			return nil, retryable
		}
		return want, nil
	})
	if err != nil || got != want || calls != 2 {
		t.Errorf("got=%v err=%v calls=%d, want a success on the second call", got, err, calls)
	}

	// A non-retryable failure comes back after one call.
	calls = 0
	_, err = bmp.ProcessWithRetry("f", func() (*ProcessedContent, error) {
		calls++
		return nil, errors.New("unknown")
	})
	if err == nil || calls != 1 {
		t.Errorf("err=%v calls=%d, want one call", err, calls)
	}

	bmp.AddRetryDelay(0) // a 100ms sleep; nothing to assert but that it returns
}

func TestCovMediaProcessingError(t *testing.T) {
	cause := errors.New("root cause")
	e := NewMediaProcessingError("/p/a.pdf", "pdf", ErrorTypeTimeout, "slow", cause)
	if got, want := e.Error(), "media processing failed for /p/a.pdf type=pdf error=timeout message=slow cause=root cause"; got != want {
		t.Errorf("Error() = %q, want %q", got, want)
	}
	if !errors.Is(e, cause) || e.Unwrap() != cause || !e.IsRecoverable() {
		t.Error("Unwrap/IsRecoverable")
	}
	bare := NewMediaProcessingError("/p/b", "", ErrorTypeUnknown, "", nil)
	if got, want := bare.Error(), "media processing failed for /p/b error=unknown"; got != want {
		t.Errorf("Error() = %q, want %q", got, want)
	}
	if bare.WithContext("k", "v") != bare || bare.GetContext()["k"] != "v" {
		t.Error("WithContext")
	}

	recoverable := map[ErrorType]bool{
		ErrorTypeFileAccess: true, ErrorTypeTimeout: true, ErrorTypeCancelled: true,
		ErrorTypeParsingFailed: true, ErrorTypeExtractionFailed: true,
		ErrorTypeFileSize: false, ErrorTypeUnsupportedFormat: false, ErrorTypeMemoryLimit: false,
		ErrorTypeFileCorrupted: false, ErrorTypeInvalidFormat: false, ErrorTypeFormatCorrupted: false,
		ErrorTypeUnknown: false, ErrorType("brand_new"): false,
	}
	for typ, want := range recoverable {
		if got := isRecoverableError(typ); got != want {
			t.Errorf("isRecoverableError(%q) = %v, want %v", typ, got, want)
		}
	}
}

func TestCovClassifyError(t *testing.T) {
	c := NewErrorClassifier()
	cases := []struct {
		err  error
		want ErrorType
	}{
		{nil, ErrorTypeUnknown},
		{context.DeadlineExceeded, ErrorTypeTimeout},
		{context.Canceled, ErrorTypeCancelled},
		{errors.New("open: no such file or directory"), ErrorTypeFileAccess},
		{errors.New("Permission Denied"), ErrorTypeFileAccess},
		{errors.New("file too large"), ErrorTypeFileSize},
		{errors.New("over the size limit"), ErrorTypeFileSize},
		{errors.New("memory limit hit"), ErrorTypeMemoryLimit},
		{errors.New("out of memory"), ErrorTypeMemoryLimit},
		{errors.New("unsupported thing"), ErrorTypeUnsupportedFormat},
		{errors.New("invalid format"), ErrorTypeInvalidFormat},
		{errors.New("not a valid zip"), ErrorTypeInvalidFormat},
		{errors.New("header is corrupted"), ErrorTypeFormatCorrupted},
		{errors.New("malformed box"), ErrorTypeFormatCorrupted},
		{errors.New("failed to parse x"), ErrorTypeParsingFailed},
		{errors.New("parsing failed"), ErrorTypeParsingFailed},
		{errors.New("failed to extract x"), ErrorTypeExtractionFailed},
		{errors.New("extraction failed"), ErrorTypeExtractionFailed},
		{errors.New("nothing recognisable"), ErrorTypeUnknown},
	}
	for _, tc := range cases {
		if got := c.ClassifyError(tc.err); got != tc.want {
			t.Errorf("ClassifyError(%v) = %q, want %q", tc.err, got, tc.want)
		}
	}
}

func TestCovGracefulDegradationSuggestions(t *testing.T) {
	h := NewGracefulDegradationHandler()
	cases := []struct {
		err      error
		wantType ErrorType
		wantSug  string
	}{
		{errors.New("file too large"), ErrorTypeFileSize, "size limits"},
		{errors.New("unsupported format"), ErrorTypeUnsupportedFormat, "not supported"},
		{context.DeadlineExceeded, ErrorTypeTimeout, "too long"},
		{errors.New("out of memory"), ErrorTypeMemoryLimit, "too much memory"},
		{errors.New("failed to parse"), ErrorTypeParsingFailed, "could not be parsed"},
		{errors.New("failed to extract"), ErrorTypeExtractionFailed, "extraction encountered"},
		{errors.New("no such file"), ErrorTypeFileAccess, ""}, // classified, no suggestion
	}
	for _, tc := range cases {
		c := h.HandleError("/d/x.bin", "media", tc.err)
		var mpe *MediaProcessingError
		if !errors.As(c.Error, &mpe) || mpe.GetErrorType() != tc.wantType {
			t.Errorf("%v: error = %v", tc.err, c.Error)
			continue
		}
		sug, _ := mpe.GetContext()["suggestion"].(string)
		if tc.wantSug == "" {
			if sug != "" {
				t.Errorf("%v: unexpected suggestion %q", tc.err, sug)
			}
		} else if !strings.Contains(sug, tc.wantSug) {
			t.Errorf("%v: suggestion %q does not contain %q", tc.err, sug, tc.wantSug)
		}
		if c.Filename != "x.bin" || c.Format != "media_metadata" {
			t.Errorf("content = %+v", c)
		}
	}
	if h.HandleError("/x", "media", nil) != nil {
		t.Error("a nil error yields nil content")
	}
	if getFileName("a/b/c.txt") != "c.txt" || getFileName("plain") != "plain" {
		t.Error("getFileName")
	}
}

func TestCovErrorRecoveryManager(t *testing.T) {
	m := NewErrorRecoveryManager()
	if m.GetMaxRetries() != 3 {
		t.Errorf("default max retries = %d", m.GetMaxRetries())
	}
	for typ, want := range map[ErrorType]RecoveryStrategy{
		ErrorTypeFileAccess: RecoveryStrategyRetry, ErrorTypeTimeout: RecoveryStrategyRetry,
		ErrorTypeCancelled: RecoveryStrategySkip, ErrorTypeParsingFailed: RecoveryStrategyFallback,
		ErrorTypeUnknown: RecoveryStrategyNone,
	} {
		if got := m.GetRecoveryStrategy(typ); got != want {
			t.Errorf("GetRecoveryStrategy(%q) = %v, want %v", typ, got, want)
		}
	}
	m.SetMaxRetries(1)
	if m.GetMaxRetries() != 1 || !m.ShouldRetry(ErrorTypeTimeout, 0) || m.ShouldRetry(ErrorTypeTimeout, 1) {
		t.Error("SetMaxRetries must bound ShouldRetry")
	}
	if m.ShouldRetry(ErrorTypeParsingFailed, 0) {
		t.Error("a fallback strategy is not a retry")
	}
}

func TestCovErrorLoggerLevels(t *testing.T) {
	cases := []struct {
		typ   ErrorType
		level LogLevel
		name  string
	}{
		{ErrorTypeFileAccess, LogLevelInfo, "INFO"},
		{ErrorTypeUnsupportedFormat, LogLevelInfo, "INFO"},
		{ErrorTypeFileSize, LogLevelWarn, "WARN"},
		{ErrorTypeTimeout, LogLevelWarn, "WARN"},
		{ErrorTypeFileCorrupted, LogLevelError, "ERROR"},
		{ErrorTypeMemoryLimit, LogLevelError, "ERROR"},
		{ErrorTypeUnknown, LogLevelError, "ERROR"},
	}
	l := NewErrorLogger(LogLevelDebug)
	for _, tc := range cases {
		e := NewMediaProcessingError("f", "t", tc.typ, "m", nil)
		if got := l.getLogLevelForError(e); got != tc.level {
			t.Errorf("level for %q = %v, want %v", tc.typ, got, tc.level)
		}
		if got := l.getLevelString(tc.level); got != tc.name {
			t.Errorf("name for %v = %q, want %q", tc.level, got, tc.name)
		}
	}
	if l.getLevelString(LogLevelDebug) != "DEBUG" || l.getLevelString(LogLevel(99)) != "UNKNOWN" {
		t.Error("getLevelString")
	}

	// A logger above the error's level stays silent.
	quiet := NewErrorLogger(LogLevelError)
	out := captureLogOutput(t, func() {
		quiet.LogError(NewMediaProcessingError("f", "t", ErrorTypeFileAccess, "m", nil))
	})
	if out != "" {
		t.Errorf("an INFO error under an ERROR threshold must not log, got %q", out)
	}
}

func TestCovSharedFormatters(t *testing.T) {
	mf := NewMetadataFormatter()
	if mf.FormatMetadataField("K", "") != "" || mf.FormatMetadataField("K", "v") != "K: v\n" {
		t.Error("FormatMetadataField")
	}
	if mf.FormatNumericField("N", 0) != "" || mf.FormatNumericField("N", 7) != "N: 7\n" {
		t.Error("FormatNumericField")
	}
	if mf.FormatBooleanField("B", false) != "" || mf.FormatBooleanField("B", true) != "B: true\n" {
		t.Error("FormatBooleanField")
	}
	if mf.FormatDateField("D", time.Time{}) != "" {
		t.Error("a zero date is omitted")
	}
	d := time.Date(2020, 3, 4, 5, 6, 7, 0, time.UTC)
	if got := mf.FormatDateField("D", d); got != "D: 2020:03:04 05:06:07+00:00\n" {
		t.Errorf("FormatDateField = %q", got)
	}
	got := mf.FormatPropertiesMap(map[string]string{"b": "2", "a": "1", "skip": "x", "empty": ""}, []string{"skip"})
	if got != "a: 1\nb: 2\n" {
		t.Errorf("FormatPropertiesMap = %q, want sorted keys without the excluded and empty ones", got)
	}

	words, chars, lines := mf.CalculateTextMetrics("alpha beta\ngamma\n")
	if words != 3 || chars != 17 || lines != 3 {
		t.Errorf("CalculateTextMetrics = %d %d %d, want 3 17 3", words, chars, lines)
	}
}

func TestCovFileExtensionValidator(t *testing.T) {
	v := NewFileExtensionValidator()
	checks := []struct {
		name string
		path string
		fn   func(string) bool
		want bool
	}{
		{"image", "A.JPG", v.IsImageFile, true},
		{"image no", "a.pdf", v.IsImageFile, false},
		{"pdf", "a.PDF", v.IsPDFFile, true},
		{"pdf no", "a.doc", v.IsPDFFile, false},
		{"office", "a.docm", v.IsOfficeFile, true},
		{"office no", "a.txt", v.IsOfficeFile, false},
		{"audio", "a.M4A", v.IsAudioFile, true},
		{"video", "a.3gp", v.IsVideoFile, true},
		{"video no", "a.mp3", v.IsVideoFile, false},
		{"vector", "a.svg", v.IsVectorFile, true},
		{"rich text", "a.rtf", v.IsRichTextFile, true},
		{"rich text no", "a.txt", v.IsRichTextFile, false},
	}
	for _, c := range checks {
		if got := c.fn(c.path); got != c.want {
			t.Errorf("%s: %q = %v, want %v", c.name, c.path, got, c.want)
		}
	}

	sorted := func(s []string) string { sort.Strings(s); return strings.Join(s, ",") }
	if got := sorted(v.GetPDFExtensions()); got != ".pdf" {
		t.Errorf("pdf = %s", got)
	}
	if got := sorted(v.GetVectorExtensions()); got != ".svg" {
		t.Errorf("vector = %s", got)
	}
	if got := sorted(v.GetAudioExtensions()); got != ".flac,.m4a,.mp3,.wav" {
		t.Errorf("audio = %s", got)
	}
	if got := sorted(v.GetVideoExtensions()); got != ".3g2,.3gp,.m4v,.mov,.mp4" {
		t.Errorf("video = %s", got)
	}
	if got := sorted(v.GetImageExtensions()); got != ".avif,.bmp,.gif,.heic,.heif,.jpeg,.jpg,.png,.tif,.tiff,.webp" {
		t.Errorf("image = %s", got)
	}
	office := sorted(v.GetOfficeExtensions())
	for _, ext := range []string{".docx", ".xlsm", ".odt", ".ott", ".doc", ".ppt"} {
		if !strings.Contains(office+",", ext+",") {
			t.Errorf("office extensions %s lack %s", office, ext)
		}
	}
	if v.GetFileExtension("/a/B.TXT") != ".txt" || v.GetFileName("/a/b/c.txt") != "c.txt" {
		t.Error("GetFileExtension / GetFileName")
	}
}

func TestCovRouterHelperAndUtilities(t *testing.T) {
	h := NewRouterIntegrationHelper()
	if got := h.CreateEmbeddedMediaPath("/d/doc.docx", "word/media/a.png"); got != "doc.docx -> word/media/a.png" {
		t.Errorf("CreateEmbeddedMediaPath = %q", got)
	}
	if got := h.FormatEmbeddedMediaSection(1, "a.png", "body"); got != "\n--- Embedded Media 2 (a.png) ---\nbody" {
		t.Errorf("FormatEmbeddedMediaSection = %q", got)
	}
	u := NewSharedUtilities()
	if u.Formatter == nil || u.ExtensionValidator == nil || u.ContentBuilder == nil || u.RouterHelper == nil {
		t.Error("NewSharedUtilities must populate every helper")
	}
	if NewBaseMetadataPreprocessor("n", "t").GetUtilities() == nil {
		t.Error("GetUtilities")
	}
}

func TestCovPositionMappingsForRange(t *testing.T) {
	pc := &ProcessedContent{}
	if got := pc.GetPositionMappingsForRange(1, 0, 1, 10); len(got) != 0 {
		t.Errorf("no mappings yet, got %v", got)
	}
	at := func(line, start, end int) PositionMapping {
		return PositionMapping{ExtractedPosition: TextPosition{Line: line, StartChar: start, EndChar: end}, Method: "t"}
	}
	for _, m := range []PositionMapping{at(1, 0, 5), at(2, 10, 20), at(3, 0, 8), at(4, 30, 40), at(5, 0, 3)} {
		pc.AddPositionMapping(m)
	}
	lines := func(ms []PositionMapping) []int {
		var out []int
		for _, m := range ms {
			out = append(out, m.ExtractedPosition.Line)
		}
		return out
	}
	eq := func(a, b []int) bool {
		if len(a) != len(b) {
			return false
		}
		for i := range a {
			if a[i] != b[i] {
				return false
			}
		}
		return true
	}
	tests := []struct {
		name           string
		sl, sc, el, ec int
		want           []int
	}{
		{"single line overlap", 2, 15, 2, 18, []int{2}},
		{"single line, range starts after the mapping ends", 2, 25, 2, 30, nil},
		{"single line, range ends before the mapping starts", 2, 0, 2, 9, nil},
		{"single line, range starts exactly where the mapping ends", 2, 20, 2, 25, []int{2}},
		{"single line, range ends exactly where the mapping starts", 2, 0, 2, 10, []int{2}},
		{"single line, other line", 6, 0, 6, 10, nil},
		{"multi-line includes the middle line wholesale", 1, 3, 5, 1, []int{1, 2, 3, 4, 5}},
		{"start line needs EndChar >= startChar", 1, 6, 3, 100, []int{2, 3}},
		{"end line needs StartChar <= endChar", 2, 0, 4, 29, []int{2, 3}},
		{"lines outside the range", 2, 0, 3, 100, []int{2, 3}},
	}
	for _, tt := range tests {
		got := lines(pc.GetPositionMappingsForRange(tt.sl, tt.sc, tt.el, tt.ec))
		if !eq(got, tt.want) {
			t.Errorf("%s: lines = %v, want %v", tt.name, got, tt.want)
		}
	}

	pc.EnablePositionTracking()
	pc.EnablePositionTracking()
	pc.SetPositionConfidence(0.5)
	pc.AddPositionMetadata("k", "v")
	if !pc.PositionTrackingEnabled || pc.PositionConfidence != 0.5 || pc.PositionMetadata["k"] != "v" {
		t.Errorf("position state = %+v", pc)
	}
}

// stubRouter is a RouterInterface that is never asked to do anything in the tests above.
type stubRouter struct{ RouterInterface }
