// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package tagmeta

import (
	"bytes"
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/detector"
	"github.com/awslabs/ferret-scan/v2/internal/redactors"
)

func TestOverallConfidence(t *testing.T) {
	if got := OverallConfidence(nil); got != 1.0 {
		t.Errorf("no mappings = %v, want 1.0", got)
	}
	got := OverallConfidence([]redactors.RedactionMapping{{Confidence: 0.5}, {Confidence: 1.0}, {Confidence: 0.75}})
	if got != 0.75 {
		t.Errorf("OverallConfidence = %v, want 0.75", got)
	}
}

func TestResidualInReaderCountsEachValueOnceInEveryEncoding(t *testing.T) {
	const a, b = "residual-value-A", "residual-value-B"
	m := func(s string) detector.Match { return detector.Match{Text: s} }

	data := append([]byte("xx"+a+"yy"), UTF16LE(b)...) // A as UTF-8, B as UTF-16LE
	data = append(data, []byte(a)...)                  // A twice must still count once
	r := bytes.NewReader(data)

	if n, err := ResidualInReader(r, int64(len(data)), []detector.Match{m(a), m(b), m("absent-value")}); err != nil || n != 2 {
		t.Errorf("residual = %d, %v; want 2 (A once, B in UTF-16LE, the absent value not counted)", n, err)
	}
	be := append([]byte("pad"), UTF16BE(b)...)
	if n, err := ResidualInReader(bytes.NewReader(be), int64(len(be)), []detector.Match{m(b)}); err != nil || n != 1 {
		t.Errorf("UTF-16BE residual = %d, %v; want 1", n, err)
	}

	// Nothing to look for, nothing to read.
	for name, tc := range map[string]struct {
		size    int64
		matches []detector.Match
	}{
		"zero size":    {0, []detector.Match{m(a)}},
		"no matches":   {int64(len(data)), nil},
		"empty values": {int64(len(data)), []detector.Match{m("")}},
	} {
		if n, err := ResidualInReader(r, tc.size, tc.matches); err != nil || n != 0 {
			t.Errorf("%s: residual = %d, %v; want 0", name, n, err)
		}
	}
}

// A value that straddles the 1 MiB chunk boundary must still be found: the windows overlap by the
// longest needle minus one byte.
func TestResidualInReaderFindsAValueAcrossTheChunkBoundary(t *testing.T) {
	const chunk = 1 << 20
	const v = "straddling-value"
	for _, at := range []int{chunk - len(v)/2, chunk - 1, chunk - len(v) + 1, chunk + 5} {
		buf := bytes.Repeat([]byte{'.'}, 2*chunk+64)
		copy(buf[at:], v)
		n, err := ResidualInReader(bytes.NewReader(buf), int64(len(buf)), []detector.Match{{Text: v}})
		if err != nil || n != 1 {
			t.Errorf("value at offset %d: residual = %d, %v; want 1", at, n, err)
		}
	}
	clean := bytes.Repeat([]byte{'.'}, 2*chunk+64)
	if n, err := ResidualInReader(bytes.NewReader(clean), int64(len(clean)), []detector.Match{{Text: v}}); err != nil || n != 0 {
		t.Errorf("clean file: residual = %d, %v; want 0", n, err)
	}
}

type failingReaderAt struct{}

func (failingReaderAt) ReadAt([]byte, int64) (int, error) { return 0, errReadFailed }

var errReadFailed = &readErr{"disk on fire"}

type readErr struct{ s string }

func (e *readErr) Error() string { return e.s }

func TestResidualInReaderSurfacesAReadError(t *testing.T) {
	_, err := ResidualInReader(failingReaderAt{}, 100, []detector.Match{{Text: "value"}})
	if err == nil || !strings.Contains(err.Error(), "failed to re-read the redacted file") || !strings.Contains(err.Error(), "disk on fire") {
		t.Errorf("err = %v", err)
	}
}
