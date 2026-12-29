// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package kwmatch

import (
	"math/rand"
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

// #1229: a hyphenated piece of an e-mail address is part of the address. The edges are the ones the
// definition names: what may stand around an address, how many '@' it has, where its domain ends, and
// what lies next to it rather than inside it.
func TestInsideEmailAddress(t *testing.T) {
	const addr = "site-ops24@plant-east2.example.com"
	const two = addr + ", team-2024@data-ctr01.example.org"
	// The shape measured on the private corpus (2026-12-12): all 150 pieces were the tag after the '+' of a
	// plus address, one per address, eight letters then "+", three letters, two digits, "-" and letters.
	const plusTag = "teamlead+abc12-accounts@example.com"
	const tagFirst = "abc12-accounts+teamlead@example.com"
	const plusJoined = "GHJK-5678+MNPQ-9012+ops-desk1@example.com"
	const pctJoined = "GHJK-5678%20MNPQ-9012%20ops-desk1@example.com"
	tests := []struct {
		name, line, sub string
		want            bool
	}{
		{"local part", "Emergency contact: " + addr, "site-ops24", true},
		{"domain label", "Emergency contact: " + addr, "plant-east2", true},
		{"whole address", "Emergency contact: " + addr, addr, true},
		{"span over the at sign", "Emergency contact: " + addr, "ops24@plant", true},
		{"upper case", "MFA help: HELP-DESK@ACME-CORP.EXAMPLE.COM", "ACME-CORP", true},
		{"angle brackets", "Backup: <" + addr + ">", "site-ops24", true},
		{"angle brackets, domain", "Backup: <" + addr + ">", "plant-east2", true},
		{"double quotes", `owner="` + addr + `"`, "plant-east2", true},
		{"mailto link", "[mail](mailto:" + addr + ")", "site-ops24", true},
		{"mailto is not in the local part", "mailto:" + addr, "mailto:site-ops24", false},
		{"start of the line", addr + " is the emergency contact", "site-ops24", true},
		{"end of the line", "Emergency contact: " + addr, "example.com", true},
		{"sentence period", "Write to " + addr + ".", "plant-east2", true},
		{"sentence period is not in it", "Write to " + addr + ".", addr + ".", false},
		{"trailing hyphens", "Write to " + addr + "--or call", "plant-east2", true},
		{"two addresses, second local part", two, "team-2024", true},
		{"two addresses, second domain", two, "data-ctr01", true},
		{"between two addresses", two, ", team", false},
		{"subdomains", "MFA: ops-2024@mail-gw01.eu-west.example.co.uk", "eu-west", true},
		{"host with no dot", "MFA admin site-ops24@plant-east2", "site-ops24", false},
		{"host with no dot, domain", "MFA admin site-ops24@plant-east2", "plant-east2", false},
		{"numeric host", "MFA admin site-ops24@10.0.0.1", "site-ops24", false},
		{"one-letter last label", "MFA admin site-ops24@plant-east2.x", "plant-east2", false},
		{"digit in the last label", "MFA admin site-ops24@plant-east2.c0m", "site-ops24", false},
		{"digit after the last label's letters", "MFA admin site-ops24@plant-east2.com1", "site-ops24", false},
		{"a space is not an at sign", "Emergency: site-ops24 plant-east2.example.com", "site-ops24", false},
		{"a dotted name after a space is not a domain", "MFA x GHJK-5678.example.com", "GHJK-5678", false},
		// The '@' of a local part is looked for at most 64 bytes after the span, so the address the span
		// is in is found, not the far '@' of a run too long to be a local part. The '_' after the domain
		// is a local-part byte and not a domain byte, so the run of local-part bytes goes on past the domain.
		{"an at sign more than 64 bytes on is not looked for",
			"MFA x@site-ops24.example.com_" + strings.Repeat("a", 70) + "@b.example.org", "site-ops24", true},
		{"two at signs, first local part", "site-ops24@plant-east2@data-ctr01.example.com", "site-ops24", false},
		{"two at signs, middle", "site-ops24@plant-east2@data-ctr01.example.com", "plant-east2", false},
		{"two at signs, last domain", "site-ops24@plant-east2@data-ctr01.example.com", "data-ctr01", false},
		{"an at sign after the domain", addr + "@data-ctr01.example.org", "site-ops24", false},
		{"doubled at sign, local part", "site-ops24@@plant-east2.example.com", "site-ops24", false},
		{"doubled at sign, domain", "site-ops24@@plant-east2.example.com", "plant-east2", false},
		{"empty local part", "MFA @plant-east2.example.com", "plant-east2", false},
		{"local part of dots only", "MFA ..@WXYZ-2345.invalid", "WXYZ-2345", false},
		{"local part of a plus only", "MFA x +@WXYZ-2345.invalid", "WXYZ-2345", false},
		{"local part of an underscore and a dot", "MFA _.@WXYZ-2345.invalid", "WXYZ-2345", true},
		{"domain starts with a hyphen", "MFA site-ops24@-plant-east2.example.com", "site-ops24", false},
		{"empty label", "MFA site-ops24@plant-east2..example.com", "site-ops24", false},
		{"underscore after the only last label", "MFA site-ops24@plant-east2.com_x", "site-ops24", false},
		// As the email pattern reads it: the domain ends at "example", the longest start that ends well.
		{"underscore after the last label, earlier label ends it", "MFA site-ops24@plant-east2.example.com_x",
			"site-ops24", true},
		{"underscore after the last label, that label is out", "MFA site-ops24@plant-east2.example.com_x",
			"example.com", false},
		{"code after the address", addr + " GHJK-5678", "GHJK-5678", false},
		{"code after a comma", addr + ",GHJK-5678", "GHJK-5678", false},
		{"code partly inside the domain", addr + ".GHJK-5678", "GHJK-5678", false},
		{"local part next to a glued code", addr + ".GHJK-5678", "site-ops24", true},
		{"span that starts before the address", "MFA x " + addr, "x site", false},
		{"guillemets", "Notfall: \u00ab" + addr + "\u00bb", "site-ops24", true},
		{"guillemets, domain", "Notfall: \u00ab" + addr + "\u00bb", "plant-east2", true},
		{"ellipsis after it", "Kontakt:" + addr + "\u2026", "plant-east2", true},
		{"no-break space before it", "Kontakt:\u00a0" + addr, "site-ops24", true},
		{"non-ASCII letter ends the local part", "j\u00fcrgen-ops1@plant-east2.example.com", "rgen-ops1", true},
		{"non-ASCII letter in the domain", "MFA site-ops24@m\u00fcnchen-ops.example.com", "site-ops24", false},
		{"plus tag of the measured shape", "MFA recovery codes for " + plusTag, "abc12-accounts", true},
		// A '+' or a '%' ends the local part (see the doc comment of InsideEmailAddress): what stands before
		// one is not inside the address read here, and the bytes after the last one are its local part.
		{"a mailbox name before a plus is not inside", "MFA recovery codes for " + tagFirst, "abc12-accounts", false},
		{"a code joined to an address by a plus is not inside", "q=backup+codes+" + plusJoined, "GHJK-5678", false},
		{"a code joined to an address by %20 is not inside", "backup=" + pctJoined, "GHJK-5678", false},
		{"the fragment after the last %20 is the local part", "backup=" + pctJoined, "20ops-desk1", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, e := spanOf(t, tt.line, tt.sub)
			if tt.name == "two addresses, second local part" || tt.name == "two addresses, second domain" {
				s = strings.LastIndex(tt.line, tt.sub)
				e = s + len(tt.sub)
			}
			if got := InsideEmailAddress(tt.line, s, e); got != tt.want {
				t.Fatalf("InsideEmailAddress(%q, %q) = %v, want %v", tt.line, tt.sub, got, tt.want)
			}
		})
	}
	if InsideEmailAddress(addr, -1, 3) || InsideEmailAddress(addr, 0, 999) || InsideEmailAddress(addr, 5, 5) {
		t.Fatal("out-of-range or empty spans must report false")
	}
}

// A local part is at most 64 bytes and a domain at most 255 (RFC 5321), and one byte more is not an
// address. These are also the scan's reach: it looks no farther for the '@' or for the end of the run.
func TestInsideEmailAddressLengthBounds(t *testing.T) {
	local := func(n int) string { return strings.Repeat("a", n-4) + "-x24" }
	domain := func(n int) string { return strings.Repeat("b", n-4) + ".com" }
	tests := []struct {
		name, line, sub string
		want            bool
	}{
		{"local part of 64, first bytes", "MFA " + local(64) + "@plant-east2.example.com", "aaaa", true},
		{"local part of 64, last bytes", "MFA " + local(64) + "@plant-east2.example.com", "-x24", true},
		{"local part of 65, first bytes", "MFA " + local(65) + "@plant-east2.example.com", "aaaa", false},
		{"local part of 65, last bytes", "MFA " + local(65) + "@plant-east2.example.com", "-x24", false},
		{"domain of 255, first bytes", "MFA site-ops24@" + domain(255) + " ok", "bbbb", true},
		{"domain of 255, last bytes", "MFA site-ops24@" + domain(255) + " ok", ".com", true},
		{"domain of 256, first bytes", "MFA site-ops24@" + domain(256) + " ok", "bbbb", false},
		{"domain of 256, last bytes", "MFA site-ops24@" + domain(256) + " ok", ".com", false},
		{"domain of 256, local part", "MFA site-ops24@" + domain(256) + " ok", "site-ops24", false},
		{"address of 320 bytes, whole", local(64) + "@" + domain(255), local(64) + "@" + domain(255), true},
		{"span of 321 bytes", local(64) + "@" + domain(255) + "!", local(64) + "@" + domain(255) + "!", false},
		// A run of 79 bytes before the '@' with a '+' near its end: the '+' ends the local part, so the 14
		// bytes after it are the local part of an address, and the bytes before it are not in that address.
		{"run of 79 with a plus, the tag after the plus", "MFA " + local(64) + "+abc12-accounts@example.com",
			"abc12-accounts", true},
		{"run of 79 with a plus, a piece before the plus", "MFA " + local(64) + "+abc12-accounts@example.com",
			"-x24", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, e := spanOf(t, tt.line, tt.sub)
			if got := InsideEmailAddress(tt.line, s, e); got != tt.want {
				t.Fatalf("InsideEmailAddress(%s) = %v, want %v", tt.name, got, tt.want)
			}
		})
	}
}

// On a long line of '@' and on a long line of address bytes with no '@' the predicate allocates
// nothing, and its answer never depends on a byte more than 320 bytes from the span: the work per call
// does not grow with the line, so a line with a block every few bytes costs a bounded scan per block.
func TestInsideEmailAddressOnLongLines(t *testing.T) {
	const n = 1 << 20
	ats := strings.Repeat("@", n)
	noAt := strings.Repeat("ab12.cd-ef.", n/11)
	if allocs := testing.AllocsPerRun(100, func() {
		for _, line := range []string{ats, noAt} {
			InsideEmailAddress(line, 0, 4)
			InsideEmailAddress(line, len(line)/2, len(line)/2+9)
			InsideEmailAddress(line, len(line)-9, len(line))
		}
	}); allocs != 0 {
		t.Fatalf("%v allocations per run, want 0", allocs)
	}
	for _, line := range []string{ats, noAt} {
		for _, s := range []int{0, 1000, len(line) / 2, len(line) - 9} {
			if InsideEmailAddress(line, s, s+9) {
				t.Fatalf("a span at %d of a %d-byte line with no address reported true", s, len(line))
			}
		}
	}
}

// The answer for a span is the answer for the same span in the 320 bytes either side of it, on lines
// built to hold long runs of address bytes, several '@' and every delimiter the definition names.
func TestInsideEmailAddressReadsOnlyNearTheSpan(t *testing.T) {
	rng := rand.New(rand.NewSource(1229))
	pieces := []string{"ab", "cd-ef", "x9", ".", "-", "@", "..", " ", ",", "<", ">", "_", ":", "com", "org",
		"\u00e9", "site-ops24@plant-east2.example.com", "a@b.co", "k9@m-n.org.", strings.Repeat("k", 70),
		strings.Repeat("m.", 140), strings.Repeat("q", 250) + ".com"}
	trues := 0
	for i := 0; i < 400; i++ {
		var b strings.Builder
		for b.Len() < 2000 {
			b.WriteString(pieces[rng.Intn(len(pieces))])
		}
		line := b.String()
		for j := 0; j < 50; j++ {
			s := rng.Intn(len(line))
			if at := strings.IndexByte(line[s:], '@'); at >= 0 && rng.Intn(2) == 0 {
				s += at - rng.Intn(12) // half the spans start just before an '@'
				if s < 0 {
					s = 0
				}
			}
			e := s + 1 + rng.Intn(40)
			if e > len(line) {
				e = len(line)
			}
			lo, hi := s-320, e+320
			if lo < 0 {
				lo = 0
			}
			if hi > len(line) {
				hi = len(line)
			}
			got := InsideEmailAddress(line, s, e)
			if near := InsideEmailAddress(line[lo:hi], s-lo, e-lo); got != near {
				t.Fatalf("span [%d,%d) of a %d-byte line: %v on the line, %v on the 320 bytes either side",
					s, e, len(line), got, near)
			}
			if got {
				trues++
			}
		}
	}
	t.Logf("%d of %d spans were inside an address", trues, 400*50)
	if trues == 0 {
		t.Fatal("no span was inside an address: the lines do not exercise the predicate")
	}
}

// #1246: a match that begins inside another host name is not a profile address. The edges are the ones the
// definition names: the byte before, the byte the match begins with, and the line's ends.
func TestStartsInsideHostLabel(t *testing.T) {
	tests := []struct {
		name, line, sub string
		want            bool
	}{
		{"tail of nginx.com", "Docs: https://nginx.com/resources", "x.com/resources", true},
		{"tail of mytwitter.com", "https://mytwitter.com/jane", "twitter.com/jane", true},
		{"after a hyphen", "ID-linkedin.com/in/jane-roe", "linkedin.com/in/jane-roe", true},
		{"after a digit", "9linkedin.com/in/jane-roe", "linkedin.com/in/jane-roe", true},
		{"after an upper case letter", "NOTlinkedin.com/in/jane-roe", "linkedin.com/in/jane-roe", true},
		{"a digit starts the match", "ab9.com/x", "9.com/x", true},
		{"after a dot is a sub-domain", "https://uk.linkedin.com/in/jane-roe", "linkedin.com/in/jane-roe", false},
		{"after a dot, www", "see www.linkedin.com/in/jane-roe", "linkedin.com/in/jane-roe", false},
		{"after a space", "see linkedin.com/in/jane-roe", "linkedin.com/in/jane-roe", false},
		{"after a bracket", "(linkedin.com/in/jane-roe)", "linkedin.com/in/jane-roe", false},
		{"after an equals sign", "url=linkedin.com/in/jane-roe", "linkedin.com/in/jane-roe", false},
		{"after a colon", "see:linkedin.com/in/jane-roe", "linkedin.com/in/jane-roe", false},
		{"after a slash", "https://linkedin.com/in/jane-roe", "linkedin.com/in/jane-roe", false},
		{"after an at sign", "x@linkedin.com/in/jane-roe", "linkedin.com/in/jane-roe", false},
		{"after an underscore", "my_linkedin.com/in/jane-roe", "linkedin.com/in/jane-roe", false},
		{"after a quote", `"linkedin.com/in/jane-roe"`, "linkedin.com/in/jane-roe", false},
		{"after a multi-byte character", "私のlinkedin.com/in/jane-roe", "linkedin.com/in/jane-roe", false},
		{"start of the line", "linkedin.com/in/jane-roe", "linkedin.com/in/jane-roe", false},
		{"escape: line break", `"a\nlinkedin.com/in/jane-roe"`, "linkedin.com/in/jane-roe", false},
		{"escape: tab", `"a\tlinkedin.com/in/jane-roe"`, "linkedin.com/in/jane-roe", false},
		{"escape: carriage return", `a\rlinkedin.com/in/jane-roe`, "linkedin.com/in/jane-roe", false},
		{"escape: three backslashes", `a\\\nlinkedin.com/in/jane-roe`, "linkedin.com/in/jane-roe", false},
		{"an escaped backslash then a host", `C:\\nlinkedin.com/in/jane-roe`, "linkedin.com/in/jane-roe", true},
		{"a backslash then a letter that is no escape", `a\xlinkedin.com/in/jane-roe`, "linkedin.com/in/jane-roe", true},
		{"a letter of an escape without a backslash", "anlinkedin.com/in/jane-roe", "linkedin.com/in/jane-roe", true},
		{"a backslash before a digit", `a\9linkedin.com/in/jane-roe`, "linkedin.com/in/jane-roe", true},
		{"a handle after a hyphen", "ab-@jane_roe", "@jane_roe", false},
		{"a handle after a letter", "ab@jane_roe", "@jane_roe", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s, _ := spanOf(t, tc.line, tc.sub)
			if got := StartsInsideHostLabel(tc.line, s); got != tc.want {
				t.Errorf("StartsInsideHostLabel(%q, %d) = %v, want %v", tc.line, s, got, tc.want)
			}
		})
	}
	for _, off := range []int{-1, 0, 5, 6, 100} {
		if StartsInsideHostLabel("abc-d", off) && (off <= 0 || off >= 5) {
			t.Errorf("offset %d outside the line or at its start reported true", off)
		}
	}
}

// A very long run of backslashes before an escape letter is not counted, so the cost per call stays
// bounded; the match is kept.
func TestStartsInsideHostLabelBackslashRunIsBounded(t *testing.T) {
	line := strings.Repeat(`\`, maxBackslashRun+10) + "nlinkedin.com/in/x"
	s := strings.Index(line, "linkedin")
	if StartsInsideHostLabel(line, s) {
		t.Error("a run longer than the bound was counted")
	}
	short := strings.Repeat(`\`, 4) + "nlinkedin.com/in/x"
	if !StartsInsideHostLabel(short, strings.Index(short, "linkedin")) {
		t.Error(`four backslashes are two escaped backslashes: "nlinkedin.com" is a host`)
	}
	if n := testing.AllocsPerRun(100, func() { StartsInsideHostLabel(line, s) }); n != 0 {
		t.Fatalf("%v allocations per run, want 0", n)
	}
}
