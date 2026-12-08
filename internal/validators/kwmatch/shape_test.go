// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package kwmatch

import (
	"strings"
	"testing"
)

// spanOf returns the byte span of the first occurrence of sub in line.
func spanOf(t *testing.T, line, sub string) (int, int) {
	t.Helper()
	i := strings.Index(line, sub)
	if i < 0 {
		t.Fatalf("%q not in %q", sub, line)
	}
	return i, i + len(sub)
}

func TestInsideDottedQuad(t *testing.T) {
	tests := []struct {
		name, line, sub string
		want            bool
	}{
		{"date prefix of an address", "host 12.19.85.4 up", "12.19.85", true},
		{"date suffix of an address", "host 1.12.19.85 up", "12.19.85", true},
		{"trailing year-like octet", "host 10.20.30.1994 up", "10.20.30", true},
		{"documentation address", "gw 203.0.113.12 down", "0.113.12", true},
		{"out of range octet is still a quad", "v 256.1.2.3 end", "1.2.3", true},
		{"five groups", "v 1.2.3.4.5 end", "2.3.4", true},
		{"whole quad", "ip 8.8.8.8", "8.8.8.8", true},
		{"bare date on its own line", "12.19.85", "12.19.85", false},
		{"bare date in a sentence", "Born 12.19.85.", "12.19.85", false},
		{"three groups", "v 1.2.3 end", "1.2.3", false},
		{"four digit year, three groups", "on 12.19.1985 ok", "12.19.1985", false},
		{"fifth digit in the last group", "x 10.20.30.19945 y", "10.20.30", false},
		{"two groups of the quad only", "x 10.20.30.4 y", "10.20", true},
		{"doubled dot breaks the chain", "x 1.2..4 y", "1.2", false},
		{"space separates dates", "12.19.85 4.5.6", "12.19.85", false},
		{"long digit run", "x " + strings.Repeat("1", 40) + ".2.3.4 y", "2.3.4", false},
		{"span with a letter", "ab.1.2.3", "ab", false},
		{"empty span", "1.2.3.4", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var s, e int
			if tt.sub == "" {
				s, e = 2, 2
			} else {
				s, e = spanOf(t, tt.line, tt.sub)
			}
			if got := InsideDottedQuad(tt.line, s, e); got != tt.want {
				t.Fatalf("InsideDottedQuad(%q, %q) = %v, want %v", tt.line, tt.sub, got, tt.want)
			}
		})
	}
	if InsideDottedQuad("1.2.3.4", -1, 3) || InsideDottedQuad("1.2.3.4", 0, 99) {
		t.Fatal("out-of-range offsets must report false")
	}
}

func TestInsideARNToken(t *testing.T) {
	const role = "arn:aws:iam::123456789012:role/x"
	tests := []struct {
		name, line, sub string
		want            bool
	}{
		{"account field", role, "123456789012", true},
		{"account field mid line", "role " + role + " ok", "123456789012", true},
		{"resource id", "arn:aws:ec2:us-east-1:123456789012:instance/1HGCM82633A004352", "1HGCM82633A004352", true},
		{"s3 object arn has five colons", "arn:aws:s3:::my-bucket/data/1234567890123456", "1234567890123456", true},
		{"quoted", `"Resource": "` + role + `"`, "123456789012", true},
		{"after equals", "Resource=" + role, "123456789012", true},
		{"after colon", "x:" + role, "123456789012", true},
		{"partition aws-cn", "arn:aws-cn:iam::123456789012:role/x", "123456789012", true},
		{"fewer than five colons", "arn:aws:iam::123456789012", "123456789012", false},
		{"bare account number", "Account number: 123456789012", "123456789012", false},
		{"digits next to the arn", role + " 123456789012", "123456789012", false},
		{"digits directly before arn", "123456789012" + role, "123456789012", false},
		{"digits after delimiter", role + ",123456789012", "123456789012", false},
		{"learn: is not arn:", "learn:aws:iam::123456789012:role/x", "123456789012", false},
		{"arn word without colon", "arn aws:iam::123456789012:role/x", "123456789012", false},
		{"two arns, digits between", role + " 999999999999 " + role, "999999999999", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, e := spanOf(t, tt.line, tt.sub)
			if tt.name == "digits next to the arn" || tt.name == "digits after delimiter" {
				s = strings.LastIndex(tt.line, tt.sub) // the copy after the ARN, not the account field inside it
				e = s + len(tt.sub)
			}
			if got := InsideARNToken(tt.line, s, e); got != tt.want {
				t.Fatalf("InsideARNToken(%q, %q) = %v, want %v", tt.line, tt.sub, got, tt.want)
			}
		})
	}
	if InsideARNToken(role, -1, 3) || InsideARNToken(role, 0, 999) || InsideARNToken(role, 5, 5) {
		t.Fatal("out-of-range or empty spans must report false")
	}
}

// A token longer than an ARN can be reports false and costs a bounded scan: on a very long
// delimiter-free line the per-call cost does not grow with the line.
func TestInsideARNTokenBoundedOnLongLine(t *testing.T) {
	line := "arn:aws:iam::123456789012:role/" + strings.Repeat("a", 5000)
	if InsideARNToken(line, 13, 25) {
		t.Fatal("a token past the 2048-byte ARN cap is not an ARN")
	}
	long := strings.Repeat("9", 100000)
	if InsideARNToken(long, 50000, 50012) {
		t.Fatal("a digit run holds no ARN")
	}
}

// Both predicates allocate nothing, on a long line as on a short one, so a match-dense line costs
// nothing per candidate beyond the bounded scan.
func TestShapePredicatesDoNotAllocate(t *testing.T) {
	line := strings.Repeat("7.", 50000) + " arn:aws:iam::123456789012:role/x " + strings.Repeat("7.", 50000)
	s := strings.Index(line, "123456789012")
	if n := testing.AllocsPerRun(100, func() {
		InsideARNToken(line, s, s+12)
		InsideARNToken(line, 5000, 5001)
		InsideDottedQuad(line, 5000, 5005)
		InsideDottedQuad(line, 0, 8)
	}); n != 0 {
		t.Fatalf("%v allocations per run, want 0", n)
	}
}
