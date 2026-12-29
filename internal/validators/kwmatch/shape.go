// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package kwmatch

import "strings"

// InsideDottedQuad reports whether the byte span [start, end) of line lies inside a dotted-quad
// number such as "12.19.85.4" or "10.20.30.1994": four dot-separated digit groups.
//
// Measured on the private corpus at main @ 109bf13f (SARIF spans, #1093): 2,640 DATE_OF_BIRTH findings
// sat strictly inside an IP_ADDRESS finding on the same line. "12.19.85" is a legal day.month.year
// shape, and it is also the first three octets of "12.19.85.4". The date is not a second reading of
// those bytes, it is an IP address (or a version string) with a date-shaped prefix, so the caller drops
// the candidate. It never demotes it: the bytes are an octet, not a lower-confidence birth date.
//
// SHAPE-BASED, NOT VALUE-BASED, and that is the point. The answer does not depend on the ipaddress
// validator being enabled, on it accepting the address (it skips private and documentation ranges and
// requires a word boundary after the last octet, so it reports nothing for "10.20.30.1994"), or on any
// octet being at most 255. Four digit groups is what a reader sees, and "256.1.2.3" is no more a date
// than "255.1.2.3". Octet range is therefore not checked; the first three groups hold 1 to 3 digits and
// the fourth 1 to 4, so a trailing year-like group ("10.20.30.1994") still counts.
//
// A bare "12.19.85", "1.2.3" or "12.19.1985" is three groups, not four, and reports false: a date on
// its own line, in a sentence ("Born 12.19.85.") or next to a sentence-final period is untouched. A
// dotted run longer than four groups ("1.2.3.4.5") reports true when any four consecutive groups cover
// the span, because a version string is no more a date either.
//
// The span must lie wholly inside one window of four groups (a span over 16 bytes cannot). A span that merely touches a quad (a digit
// run directly before it, a date that starts in one quad and ends in the next) reports false.
//
// start and end are byte offsets into line. The scan looks at most maxQuadReach bytes either side of
// the span, so the cost per call is constant in the line length.
func InsideDottedQuad(line string, start, end int) bool {
	if start < 0 || end > len(line) || start >= end || end-start > maxQuadReach {
		return false
	}
	// The span itself must be digits and dots, otherwise it cannot sit inside a quad.
	for i := start; i < end; i++ {
		if c := line[i]; c != '.' && (c < '0' || c > '9') {
			return false
		}
	}
	lo, hi := start, end
	for lo > 0 && start-lo < maxQuadReach && isDigitOrDot(line[lo-1]) {
		lo--
	}
	for hi < len(line) && hi-end < maxQuadReach && isDigitOrDot(line[hi]) {
		hi++
	}
	// A run cut short by the reach limit is a long digit string, not a quad.
	if (lo > 0 && isDigitOrDot(line[lo-1])) || (hi < len(line) && isDigitOrDot(line[hi])) {
		return false
	}
	run := line[lo:hi]

	// Groups of the run with their byte offsets (relative to lo). A group that is empty (a leading,
	// trailing or doubled dot) breaks the chain.
	type group struct{ s, e int }
	var buf [maxQuadReach*3/2 + 2]group // run <= 48 bytes -> at most 25 groups; stays on the stack
	groups := buf[:0]
	s := 0
	for i := 0; i <= len(run); i++ {
		if i == len(run) || run[i] == '.' {
			groups = append(groups, group{s, i})
			s = i + 1
		}
	}
	for i := 0; i+3 < len(groups); i++ {
		w := groups[i : i+4]
		ok := true
		for j, g := range w {
			n := g.e - g.s
			if n < 1 || n > 3 && !(j == 3 && n == 4) {
				ok = false
				break
			}
		}
		if ok && lo+w[0].s <= start && end <= lo+w[3].e {
			return true
		}
	}
	return false
}

// maxQuadReach bounds how far InsideDottedQuad looks either side of a span. A quad is at most 16 bytes
// ("255.255.255.1994" has 16), so 16 bytes either side finds every window that can cover the span.
const maxQuadReach = 16

func isDigitOrDot(c byte) bool { return c == '.' || (c >= '0' && c <= '9') }

// InsideARNToken reports whether the byte span [start, end) of line lies inside an Amazon Resource Name:
// a token that starts with "arn:" and holds at least five colons ("arn:partition:service:region:account:
// resource").
//
// Measured on the private corpus at main @ 109bf13f (SARIF spans, #1093): 222 US_BANK_ACCOUNT, 28
// DATE_OF_BIRTH, 25 VIN, 13 NPI, 6 SSN and 2 RECOVERY_CODES findings sat strictly inside an AWS_ARN
// finding. The 12-digit account field is a number a bank-account pattern accepts, and an instance or
// role ID is a string the VIN, NPI and recovery-code patterns accept. Every one of them is a field of
// the ARN, so the caller drops the candidate; it never demotes it.
//
// SHAPE-BASED: it does not ask the cloudresources validator whether it reports the ARN (it is disabled
// by --checks, and it gives a bare ARN low confidence), only whether the bytes are written as one.
//
// The token starts at the nearest "arn:" at or before start that follows a delimiter, the line start or
// a non-alphanumeric byte (so `Resource=arn:aws:...`, `"arn:aws:..."` and `:arn:aws:...` count, and
// "learn:aws:iam::123456789012:role/x" does not). It runs to the next delimiter, which is white space,
// a quote, a backtick, `<`, `>`, `,`, `;`, `(`, `)` or `|`; none of them occurs in an ARN. "arn:" with
// fewer than five colons ("arn:aws:iam::") is not an ARN. The span must lie wholly inside the token: a
// digit run next to an ARN, or one that begins before "arn:", reports false.
//
// shortcut: the token is searched within maxARNLength bytes of the span (AWS caps an ARN at 2048
// bytes), so the cost per call is bounded; a longer token reports false. Raise the cap only if AWS does.
//
// start and end are byte offsets into line.
func InsideARNToken(line string, start, end int) bool {
	if start < 0 || end > len(line) || start >= end {
		return false
	}
	// Nearest "arn:" before start inside the length window, found first because it is one vectorised
	// search and most spans have none; only then is the stretch between it and start checked for a
	// delimiter. One delimiter there ends the token, and so it ends every earlier "arn:" too.
	from := start - maxARNLength
	if from < 0 {
		from = 0
	}
	arn := -1
	for w := line[from:start]; ; {
		i := strings.LastIndex(w, "arn:")
		if i < 0 {
			return false
		}
		at := from + i
		if at == 0 || !isAlnum(line[at-1]) {
			arn = at
			break
		}
		w = w[:i]
	}
	if strings.IndexFunc(line[arn:start], isARNDelimiter) >= 0 {
		return false
	}
	// The token runs to the next delimiter, within the length cap.
	limit := arn + maxARNLength
	if limit > len(line) {
		limit = len(line)
	}
	if end > limit {
		return false
	}
	tokEnd := limit
	if d := strings.IndexFunc(line[end:limit], isARNDelimiter); d >= 0 {
		tokEnd = end + d
	}
	if tokEnd == limit && limit < len(line) && !isARNDelimiter(rune(line[limit])) {
		return false // longer than an ARN can be
	}
	if end > tokEnd {
		return false
	}
	// A delimiter between arn and start would have cut the window above; the span itself must not hold one.
	if strings.IndexFunc(line[start:end], isARNDelimiter) >= 0 {
		return false
	}
	return strings.Count(line[arn:tokEnd], ":") >= 5
}

// maxARNLength is the longest ARN AWS accepts, in bytes.
const maxARNLength = 2048

func isARNDelimiter(r rune) bool {
	switch r {
	case ' ', '\t', '\r', '\n', '"', '\'', '`', '<', '>', ',', ';', '(', ')', '|':
		return true
	}
	return false
}

func isAlnum(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// InsideEmailAddress reports whether the byte span [start, end) of line lies inside an e-mail address
// written on the line: a local part, one '@' and a dotted domain.
//
// Measured on the private corpus at main @ 58aebb1a (SARIF spans, #1229): 150 RECOVERY_CODES findings
// (113 LOW, 34 MEDIUM, 3 HIGH) sat strictly inside an e-mail finding on the same line. A local part such
// as "site-ops24" and a domain label such as "plant-east2" both have the shape of a code block, so a
// line that names backup, recovery, emergency, 2fa or mfa reported two pieces of one address as codes.
// The pieces are part of the address, so the caller drops the candidate; it never demotes it.
//
// Measured again on 2026-12-12 on the same corpus, main @ f8edf75b against this predicate with and
// without '+' and '%' as local-part bytes: both remove the same 150 findings and change no other, and
// every one is the tag after the '+' of a plus address, one per address (the "abc12-reports" of
// "name+abc12-reports@..."), not a bare local part or a domain label. A '+' ends the local part here, so
// the tag is the local part of the shorter address "abc12-reports@...", which is still an address, and it
// is dropped. '+' and '%' are not local-part bytes because text that writes spaces as '+' or "%20" runs
// codes into an address ("q=backup+codes+GHJK-5678+ops-desk1@..."): read with them, the whole run would
// be one address and its codes would be dropped, so a scan whose checks leave out EMAIL would neither
// report nor redact them. What is still dropped by shape is a code written as a local part, also right
// after a '+' or a '%' (the shape of the plus tag), or joined to one by '.', '_' or '-'.
//
// SHAPE-BASED: it does not ask the email validator, which --checks can disable, only whether the bytes
// are written as an address. It reads them as that validator's pattern does, with one exception: the
// local part stops at a '+' or a '%', so the address read here can be shorter than the one the EMAIL
// check reports, never longer or elsewhere. It also declines a domain that the validator drops outright:
//
//   - The local part is the run of letters, digits and . _ - directly before the '@', 1 to 64 bytes, and
//     it holds a letter, a digit or '_' (the pattern's word boundary needs one). Any other byte ends it:
//     a '+' or a '%', white space, a quote, a bracket, '<', ',', ':' (so the "mailto:" of a link is not
//     part of it) or a non-ASCII byte. A longer run is not an address.
//   - The domain is read from the run of letters, digits, '-' and '.' directly after the '@', which is at
//     most 255 bytes long (a longer run is not an address). It is the longest start of that run that
//     begins with a letter or a digit, holds no empty label, and ends in a dot and a label of two letters
//     or more followed by a byte that is not a letter, a digit or '_'. So the period that ends a sentence,
//     a trailing hyphen or a "--" after the address is not part of it, and "user@host" and
//     "user@10.0.0.1" are not addresses.
//   - One '@': a '@' directly before the local part or directly after the run means the bytes are not an
//     address ("a@b@c").
//
// The span must lie wholly inside the address: a value written next to one ("...example.com GHJK-5678")
// or one that runs past its end reports false. A span may hold the '@' itself, so a whole address
// reports true.
//
// start and end are byte offsets into line. The cost per call does not grow with the line: to find the
// '@' the scan reads at most 64 bytes after the span and 255 before it, then at most 65 bytes before the
// '@' and 256 after it, so no byte more than 320 bytes from the span is read (a span longer than 320
// bytes reports false at once). It allocates nothing.
func InsideEmailAddress(line string, start, end int) bool {
	if start < 0 || end > len(line) || start >= end || end-start > maxEmailLocal+1+maxEmailDomain {
		return false
	}
	at := emailAtFor(line, start, end)
	if at < 0 {
		return false
	}
	// The local part: 1 to 64 bytes holding a letter, a digit or '_', with no second '@' before it.
	ls, word := at, false
	for ls > 0 && isEmailLocalChar(line[ls-1]) {
		if at-ls == maxEmailLocal {
			return false
		}
		ls--
		word = word || isAlnum(line[ls]) || line[ls] == '_'
	}
	if !word || ls > 0 && line[ls-1] == '@' {
		return false
	}
	// The run after the '@': at most 255 bytes, with no second '@' after it.
	run := at + 1
	for run < len(line) && isEmailDomainChar(line[run]) {
		if run-(at+1) == maxEmailDomain {
			return false
		}
		run++
	}
	if run < len(line) && line[run] == '@' {
		return false
	}
	de := emailDomainEnd(line, at+1, run)
	return de >= 0 && ls <= start && end <= de
}

// maxEmailLocal and maxEmailDomain are the longest local part and domain an address can have, in bytes;
// RFC 5321 sets both limits.
const (
	maxEmailLocal  = 64
	maxEmailDomain = 255
)

// emailAtFor returns the offset of the '@' that an address holding the span would have, or -1: the '@'
// in the span, the one a span of local-part bytes runs up to, or the one a span of domain bytes follows.
// The search stops where a local part (64 bytes) or a domain (255 bytes) would be too long.
func emailAtFor(line string, start, end int) int {
	if i := strings.IndexByte(line[start:end], '@'); i >= 0 {
		return start + i
	}
	r := end
	for r < len(line) && r-start < maxEmailLocal && isEmailLocalChar(line[r]) {
		r++
	}
	if r < len(line) && line[r] == '@' {
		return r
	}
	l := start
	for l > 0 && end-l < maxEmailDomain && isEmailDomainChar(line[l-1]) {
		l--
	}
	if l > 0 && line[l-1] == '@' {
		return l - 1
	}
	return -1
}

// emailDomainEnd returns where the domain read from the run line[ds:run] ends, or -1 when the run holds
// none: the end of its longest start that begins with a letter or a digit, holds no empty label, and ends
// in a dot and a label of two letters or more followed by a byte that is not a letter, a digit or '_' (the
// word boundary the email validator's pattern puts after the domain).
func emailDomainEnd(line string, ds, run int) int {
	if ds == run || !isAlnum(line[ds]) {
		return -1
	}
	end, dot, letters := -1, -1, 0 // letters: the letters since the last dot, or -1 once another byte came
	for i := ds; ; i++ {
		if dot > ds && letters >= 2 {
			if i < run && (line[i] == '.' || line[i] == '-') || i == run && (run == len(line) || line[run] != '_') {
				end = i
			}
		}
		if i == run {
			return end
		}
		switch c := line[i]; {
		case c == '.':
			if line[i-1] == '.' {
				return end // an empty label: no domain reaches past it
			}
			dot, letters = i, 0
		case letters >= 0 && (c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'):
			letters++
		default:
			letters = -1
		}
	}
}

func isEmailLocalChar(c byte) bool {
	return isAlnum(c) || c == '.' || c == '_' || c == '-'
}

func isEmailDomainChar(c byte) bool { return isAlnum(c) || c == '.' || c == '-' }

// StartsInsideHostLabel reports whether a match that begins at byte offset start of line starts in the
// middle of a longer host label: its first byte is an ASCII letter or digit and the byte before it is an
// ASCII letter, a digit or a hyphen.
//
// A pattern for a platform's address without a protocol ("x\.com/...", "linkedin\.com/in/...") has to
// begin at the platform's name, and RE2 has no look-behind to refuse a byte before it, so it also matches
// the tail of another host: "x.com/resources" inside "nginx.com/resources", "linkedin.com/in/..." inside
// "notlinkedin.com/in/...". The caller drops such a match (#1246); it never demotes it, because the bytes
// are the end of an unrelated host name and not a weaker reading of the platform's address.
//
// A '.' before the match is not a reason to drop it: "uk.linkedin.com/in/..." is a sub-domain of the
// platform and "www.x.com/..." the platform itself. Every other byte is not one either: a space, a quote,
// a bracket, '=', ':', '/', '@', '_' and a byte of a multi-byte character (text in a language written
// without spaces runs straight into an address, and a letter of a non-ASCII host label is not read here).
//
// One letter before the match is not a host label either: the letter of an escape sequence. A string in
// source code or JSON writes a tab as \t and a line break as \n, so "\nlinkedin.com/in/jane-roe" holds
// an address after a line break and not a host named "nlinkedin.com". The letters are n, t, r, f, v, b and
// a, and the backslash before one has to be an odd one of its run ("\\nginx.com" is a backslash and the
// host nginx.com). A run of more than maxBackslashRun backslashes is not counted and the match is kept:
// keeping a finding is the safe side of a doubt.
//
// A match whose first byte is not a letter or a digit (the '@' of a handle) never starts inside a host
// label, whatever stands before it. A match that begins with a URL scheme is not read as a host label by
// the caller either: "\thttps://..." and "xhttps://..." begin a link, whatever letter stands before them.
//
// SHAPE-BASED: it reads the bytes around the start and nothing else, so the cost per call is bounded
// (at most maxBackslashRun+2 bytes) and it allocates nothing. An offset outside the line, or at its
// start, reports false.
func StartsInsideHostLabel(line string, start int) bool {
	if start <= 0 || start >= len(line) || !isAlnum(line[start]) {
		return false
	}
	before := line[start-1]
	if before == '-' || before >= '0' && before <= '9' || before >= 'A' && before <= 'Z' {
		return true
	}
	if !(before >= 'a' && before <= 'z') {
		return false
	}
	switch before {
	case 'n', 't', 'r', 'f', 'v', 'b', 'a':
		// The letter of an escape sequence when an odd number of backslashes stands before it.
		run := 0
		for i := start - 2; i >= 0 && line[i] == '\\'; i-- {
			if run++; run > maxBackslashRun {
				return false
			}
		}
		if run%2 == 1 {
			return false
		}
	}
	return true
}

// maxBackslashRun bounds how many backslashes StartsInsideHostLabel counts before an escape letter.
const maxBackslashRun = 64
