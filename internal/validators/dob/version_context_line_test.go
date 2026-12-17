// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package dob

import (
	"fmt"
	"sort"
	"strings"
	"testing"
)

// versionLineContent holds lines whose dotted two-digit-year dates are accepted or refused according to
// the version words on their own line (#1242). The verdict is read once per line and reused for every
// dotted candidate on it; these lines pin that the verdict stays that of its own line, in either
// position of the version word, and that dates with another separator are not refused with it.
const versionLineContent = `12.19.85 03/14/85 3.14.87 12-19-85
release 12.19.85 and 03/14/85 and 3.14.87
12.19.85 03/14/85 build
DOB 12.19.85 12.19.86 npm
DOB 12.19.85 12.19.86 on the day
upgrade dob service to version 2.14.87 build
12/19/85 pip 1.2.3
13.13.85 and 12.19.85 v2.4 later
DOB 12.19.85 3.14.87 5-1-90 12/19/85
`

// versionLineWant is what main (200b4841) reports for versionLineContent: line, start and end column,
// text, confidence. Lines 2, 3 (dotted only), 4, 6 and 8 hold a version word, so their dotted dates
// are refused; their other-separator dates, and every date on a line without one, are reported.
var versionLineWant = []string{
	"1:1-9:12.19.85:5",
	"1:10-18:03/14/85:5",
	"1:19-26:3.14.87:5",
	"1:27-35:12-19-85:5",
	"2:22-30:03/14/85:5",
	"5:5-13:12.19.85:90",
	"5:14-22:12.19.86:90",
	"7:1-9:12/19/85:5",
	"9:5-13:12.19.85:90",
	"9:14-21:3.14.87:90",
	"9:22-28:5-1-90:90",
	"9:29-37:12/19/85:90",
}

func TestDottedDatesFollowTheVersionWordsOfTheirOwnLine(t *testing.T) {
	got, err := NewValidator().ValidateContent(versionLineContent, "version.txt")
	if err != nil {
		t.Fatalf("ValidateContent: %v", err)
	}
	var have []string
	for _, m := range got {
		have = append(have, fmt.Sprintf("%d:%d-%d:%s:%d", m.LineNumber, m.StartColumn, m.EndColumn, m.Text, int(m.Confidence)))
	}
	sort.Strings(have)
	want := append([]string(nil), versionLineWant...)
	sort.Strings(want)
	if strings.Join(have, "\n") != strings.Join(want, "\n") {
		t.Errorf("findings differ from main's:\n got: %s\nwant: %s", strings.Join(have, " "), strings.Join(want, " "))
	}
}
