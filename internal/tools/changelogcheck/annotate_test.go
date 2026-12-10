// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"io"
	"os"
	"strings"
	"testing"
)

// annotate is what main calls to print every error, warning and notice. It writes
// to os.Stdout, so the test swaps os.Stdout for a pipe.
func captureAnnotate(t *testing.T, level, msg string) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	orig := os.Stdout
	os.Stdout = w
	done := make(chan string, 1)
	go func() {
		b, _ := io.ReadAll(r)
		done <- string(b)
	}()
	annotate(level, msg)
	os.Stdout = orig
	if err := w.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	out := <-done
	_ = r.Close()
	return out
}

func TestAnnotatePlainOutsideActions(t *testing.T) {
	t.Setenv("GITHUB_ACTIONS", "")
	if got, want := captureAnnotate(t, "warning", "fragment is empty"), "warning: fragment is empty\n"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestAnnotateWorkflowCommandInsideActions(t *testing.T) {
	t.Setenv("GITHUB_ACTIONS", "true")
	if got, want := captureAnnotate(t, "error", "missing fragment"), "::error title=CHANGELOG::missing fragment\n"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestAnnotateEscapesWhatNeedsEscaping(t *testing.T) {
	t.Setenv("GITHUB_ACTIONS", "true")
	got := captureAnnotate(t, "error", "50% of a\r\nb ##[add-mask]x")
	want := "::error title=CHANGELOG::50%25 of a%0D%0Ab #\u200b#[add-mask]x\n"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	if strings.Contains(got, "##[") {
		t.Fatalf("legacy command sequence survived: %q", got)
	}

	// The legacy-sequence break applies outside Actions too.
	t.Setenv("GITHUB_ACTIONS", "false")
	if got := captureAnnotate(t, "notice", "x##[y"); got != "notice: x#\u200b#[y\n" {
		t.Fatalf("outside Actions: got %q", got)
	}
}
