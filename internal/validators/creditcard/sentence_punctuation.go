// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package creditcard

// A card number next to sentence punctuation (#1113 part E1). The PAN pattern (NewValidator) puts a
// boundary on each side of the number. Before it, '#' is one, for CC#<PAN> and #<PAN>. After it, '&'
// is one, for a query string (?card=<PAN>&lang=en) and an HTML or XML entity, and so is a '.', '!' or
// '?' that ends a sentence (panSentenceEnd). '-', '.', '/' and '_' before the number and '/' after it
// stay refused: that is how a number sits in code and paths (a negative or decimal literal, a path
// segment, a rational literal), and the issue measured what each of them would add on source code and
// documentation (its table, rows 5 to 11).

// panSentenceEnd is the third way the PAN pattern lets a number end, after its boundary class and the
// end of the line: a '.', '!' or '?' that ends a sentence. A mark ends a sentence when the line ends
// after it (trailing whitespace allowed, so the '\r' of a CRLF line counts) or when whitespace and then
// a letter or a quotation mark follow it. A card number typed into prose ends its sentence as often as
// not: "My card is <PAN>." and "Is the card <PAN>?" reported nothing, while the same line with
// ", thanks" after the number reported the card.
//
// What may follow the mark is what keeps numbers in code and data out: a decimal ("<PAN>.5"), a file
// name ("<PAN>.pdf") and a query string ("<PAN>?x=1") put no whitespace after it, and a float literal
// divided by an expression ("<PAN>. / (1 << 30)") puts a '/' after the whitespace. A letter is any
// Unicode letter; a quotation mark is an ASCII double or single quote, U+2018 to U+201F, or one of
// « » ‹ ›. ValidateContentCtx refuses one shape this admits, the tail of a Track 2 (isTrack2Tail).
const panSentenceEnd = `[.!?](?:\s*$|\s+[\p{L}"'\x{2018}-\x{201F}\x{AB}\x{BB}\x{2039}\x{203A}])`

// isTrack2Tail reports whether line[start:end], a candidate of the PAN pattern, sits between
// "<PAN>=" and '?', where <PAN> is a run of 13 to 19 digits (panRunBefore). That is the tail of a
// Track 2 frame: the field separator, the expiry, the service code and the discretionary digits, then
// the end sentinel. panSentenceEnd admits that '?' when the line ends after it or a word follows, and
// the tail is not a PAN; the frame pass (appendFrameMatches) reports the frame and its PAN. A number
// after "card=" is not a tail, so "Was it card=<PAN>? yes" still reports the card.
func isTrack2Tail(line string, start, end int) bool {
	if end >= len(line) || line[end] != '?' || start == 0 || line[start-1] != '=' {
		return false
	}
	_, pan := panRunBefore(line, start-1)
	return pan
}
