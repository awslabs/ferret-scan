// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package text

import (
	"testing"
	"time"
)

// TestFormatExpirationStatus pins the "Expiration:" wording of a suppressed match in the detailed
// text output (#1092: no test ran it). Days are whole days, rounded down, so each case sits half a
// day or more from a boundary.
func TestFormatExpirationStatus(t *testing.T) {
	f := NewFormatter()
	at := func(d time.Duration) *time.Time {
		v := time.Now().Add(d)
		return &v
	}
	const day = 24 * time.Hour
	for _, tc := range []struct {
		expiresAt *time.Time
		expired   bool
		want      string
	}{
		{nil, false, "never expires"},
		{nil, true, "never expires"},
		{at(-time.Hour), true, "expired today"},
		{at(-day - 12*time.Hour), true, "expired 1 day ago"},
		{at(-10*day - 12*time.Hour), true, "expired 10 days ago"},
		{at(time.Hour), false, "expires today"},
		{at(day + 12*time.Hour), false, "expires in 1 day"},
		{at(30*day + 12*time.Hour), false, "expires in 30 days"},
	} {
		if got := f.formatExpirationStatus(tc.expiresAt, tc.expired); got != tc.want {
			t.Errorf("formatExpirationStatus(%v, %v) = %q, want %q", tc.expiresAt, tc.expired, got, tc.want)
		}
	}
}
