// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package secrets

import (
	"math/rand"
	"strings"
	"testing"
)

// A key written in hex or in base32 is a generated word (part of #1303).
//
// isGeneratedWord is what keeps a credential from being read as a reference, a name or a piece of code:
// a command substitution that holds a generated word carries the value, and a candidate that holds one
// is judged by the three rules that are generated-looking by nature and by no other. Its first test
// counts the places where the class of character changes. Hex has two classes and upper-case base32
// mostly one, so that test read a random hex key of 32 characters as generated three times in four and
// a random base32 seed of 16 characters one time in three, and the others were dropped as names. The
// second test (holdsEncodedRun) reads them by their alphabet and their length.
//
// Every value below is made up, was drawn at random, is one the first test does not read, and is joined
// from parts so that no line of this file holds a value the scanner reports.

var (
	hex20Enc    = join1303("b9803407", "0dabd800", "837d")
	hex32Enc    = join1303("70065cf3", "88cff148", "24276359", "07571785")
	hex40Enc    = join1303("ed608afb", "149b691c", "fcd6d74c", "517548b4", "dbad4115")
	hex64Enc    = join1303("b49d602a", "485138db", "c712ae94", "fa3b44c3", "d880eb90", "5850fb61", "18ca3252", "36e82452")
	upHex32Enc  = join1303("75FF8FCE", "187ECAD4", "91ADA0E3", "9AD46020")
	b32x16Enc   = join1303("NFPGXEWC", "NN6X3TB4")
	b32x32Enc   = join1303("HBQR2UNF", "WWUG6BIA", "X6YZW5SY", "J2TRK5XB")
	hexAlphabet = join1303("01234567", "89abcdef")
	b32Alphabet = join1303("ABCDEFGHIJKLM", "NOPQRSTUVWXYZ", "234567")
	// The identifier of a cloud resource as its documentation writes it: 17 hex digits after a prefix.
	resourceID = join1303("i-0abcdef", "1234567890")
	// Sixteen hex digits that change class at ten places: the first test reads them.
	hex16Mixed = join1303("9f3c2a7b", "e41d5c08")
)

func TestHoldsEncodedRun(t *testing.T) {
	for _, c := range []struct {
		name, word string
		want       bool
	}{
		{"20 hex digits", hex20Enc, true},
		{"19 hex digits", hex20Enc[:19], false},
		{"32 hex digits", hex32Enc, true},
		{"40 hex digits", hex40Enc, true},
		{"64 hex digits", hex64Enc, true},
		{"32 hex digits in upper case", upHex32Enc, true},
		{"20 hex digits in upper case", strings.ToUpper(hex20Enc), true},
		{"hex in two cases, ten of each", strings.ToUpper(hex20Enc[:10]) + hex20Enc[10:], false},
		{"hex after a prefix", "sha256:" + hex64Enc, true},
		{"hex after a dash", "key-" + hex32Enc, true},
		{"hex inside a path", "/srv/" + hex32Enc + "/data", true},
		{"two halves with a dash between", hex20Enc[:10] + "-" + hex20Enc[10:], false},
		{"16 base32 characters", b32x16Enc, true},
		{"15 base32 characters", b32x16Enc[:15], false},
		{"32 base32 characters", b32x32Enc, true},
		{"base32 after a dash", "--seed-" + b32x16Enc, true},
		{"base32 in lower case", strings.ToLower(b32x16Enc), false},
		{"base32 with a padding sign after it", b32x16Enc + "====", true},
		{"upper-case letters and no digit", "AFTMDSDDMIDEXZEMQWUV", false},
		{"digits of base32 and no letter", "23456723456723456723", false},
		{"digits and no letter", "12345678901234567890", false},
		{"hex letters and no digit", "abcdefabcdefabcdefabcdef", false},
		{"the hex alphabet", hexAlphabet, false},
		{"the hex alphabet twice", hexAlphabet + hexAlphabet, false},
		{"the hex alphabet in upper case, twice", strings.ToUpper(hexAlphabet + hexAlphabet), false},
		{"the hex alphabet three times: it goes down at two places, the fewest that are read", hexAlphabet + hexAlphabet + hexAlphabet, true},
		{"the base32 alphabet", b32Alphabet, false},
		{"one character repeated, then another", strings.Repeat("0", 19) + "a", false},
		{"two characters in turn", strings.Repeat("a0", 10), true},
		{"the identifier of a cloud resource", resourceID, false},
		{"an upper-case name with a digit and no separator (the stated cost)", "SHA256WITHRSAENCRYPTION", true},
		{"an upper-case name with separators", "PBE_WITH_HMAC_SHA256_AND_AES", false},
		{"an upper-case name whose digits are not base32's", "X509CERTIFICATECHAIN", false},
		{"empty", "", false},
	} {
		if got := holdsEncodedRun(c.word); got != c.want {
			t.Errorf("%s: %q: holds an encoded run %v, want %v", c.name, c.word, got, c.want)
		}
	}
}

// The values the second test exists for are ones the first does not read, and both tests are behind
// isGeneratedWord. A row that the first test read would prove nothing about the second.
func TestEncodedKeysAreGeneratedWords(t *testing.T) {
	for _, w := range []string{hex20Enc, hex32Enc, hex40Enc, hex64Enc, upHex32Enc, b32x16Enc, b32x32Enc} {
		if changesClassOften(w) {
			t.Errorf("%q changes class often: the row does not need holdsEncodedRun", w)
		}
		if !isGeneratedWord(w) {
			t.Errorf("%q: not generated, want generated", w)
		}
	}
	for _, w := range []string{
		hexAlphabet, hexAlphabet + hexAlphabet, b32Alphabet, resourceID, strings.ToLower(b32x16Enc),
		hex20Enc[:19], b32x16Enc[:15], "12345678901234567890", "abcdefabcdefabcdefabcdef",
	} {
		if isGeneratedWord(w) {
			t.Errorf("%q: generated, want not", w)
		}
	}
	// What the first test reads, it still reads: a short run of hex is its business alone.
	if !changesClassOften(hex16Mixed) || holdsEncodedRun(hex16Mixed) || !isGeneratedWord(hex16Mixed) {
		t.Errorf("%q: want generated by its changes of class and not by a run", hex16Mixed)
	}
}

// Every random key is read, whatever the order of its characters: 2,000 values of each kind from a
// fixed seed. The only ones left out are those with no digit or no letter, which no shape tells from
// a number or a word, and their share is what the alphabet gives (asserted, so that a clause that
// read fewer would fail here).
func TestEveryRandomEncodedKeyIsGenerated(t *testing.T) {
	const hexLower, hexUpper, base32 = "0123456789abcdef", "0123456789ABCDEF", "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	rng := rand.New(rand.NewSource(1303)) // #nosec G404 -- test values, not secrets
	for _, k := range []struct {
		name, alphabet string
		length         int
		// firstAlone is the least number of the 2,000 values that the first test alone must miss:
		// the row proves nothing if the first test reads them all.
		firstAlone int
		// unreadMax is the most values that may stay unread, each for want of a digit or a letter:
		// (26/32)^16 = 3.6% of base32 seeds of 16 characters, under 1% of the longer ones, and under
		// one hex key in 10,000.
		unreadMax int
	}{
		{"hex 20", hexLower, 20, 400, 2},
		{"hex 32", hexLower, 32, 400, 1},
		{"hex 40", hexLower, 40, 300, 1},
		{"hex 64", hexLower, 64, 250, 1},
		{"upper-case hex 32", hexUpper, 32, 400, 1},
		{"base32 16", base32, 16, 1100, 110},
		{"base32 26", base32, 26, 1300, 25},
		{"base32 32", base32, 32, 1500, 12},
	} {
		missedByFirst, unread := 0, 0
		for i := 0; i < 2000; i++ {
			b := make([]byte, k.length)
			letter, digit := false, false
			for j := range b {
				b[j] = k.alphabet[rng.Intn(len(k.alphabet))]
				if b[j] >= '0' && b[j] <= '9' {
					digit = true
				} else {
					letter = true
				}
			}
			w := string(b)
			if !changesClassOften(w) {
				missedByFirst++
			}
			if isGeneratedWord(w) {
				continue
			}
			if letter && digit {
				t.Errorf("%s: %q holds a letter and a digit and is not generated", k.name, w)
			}
			unread++
		}
		t.Logf("%-17s the first test alone misses %4d of 2000; left unread, with no digit or no letter: %d", k.name, missedByFirst, unread)
		if missedByFirst < k.firstAlone {
			t.Errorf("%s: the first test missed %d of 2000, want at least %d: the row no longer shows what the second test is for", k.name, missedByFirst, k.firstAlone)
		}
		if unread > k.unreadMax {
			t.Errorf("%s: %d of 2000 not read as generated, want at most %d", k.name, unread, k.unreadMax)
		}
	}
}

// The places where a generated word decides the reading, each with a key the first test does not
// read: a substitution that carries the value, a template action that carries a literal, a query
// fragment and a rooted path. Each line was reported before #1303 and is reported again. The lines
// that carry no value stay as #1303 left them, the alphabet and the resource identifier among them.
func TestEncodedKeyKeepsItsReading(t *testing.T) {
	key := join1303("pass", "word")
	for _, c := range []shapeCase1303{
		{name: "hex after an option, whole substitution", line: key + `="$(unwrap --key ` + hex32Enc + `)"`, text: "$(unwrap --key " + hex32Enc + ")", want: ""},
		{name: "hex after an option's equals sign", line: key + `="$(decrypt --value=` + hex40Enc + `)"`, text: "$(decrypt --value=" + hex40Enc + ")", want: ""},
		{name: "base32 seed handed to a command", line: key + `="$(oathtool --totp -b ` + b32x16Enc + `)"`, text: "$(oathtool --totp -b " + b32x16Enc + ")", want: ""},
		{name: "hex in a pipeline", line: key + `='$(unwrap ` + hex64Enc + ` | tr -d x)'`, text: "$(unwrap " + hex64Enc + " | tr -d x)", want: ""},
		{name: "hex in a backtick command", line: key + "=\"`unwrap " + upHex32Enc + "`\"", text: "`unwrap " + upHex32Enc + "`", want: ""},
		{name: "hex in a compose-escaped substitution", line: key + `: "$$(unwrap ` + hex20Enc + `)"`, text: "$$(unwrap " + hex20Enc + ")", want: ""},
		{name: "base32 in a here-string, cut at its quote", line: key + `="$(base32 -d <<< '` + b32x32Enc + `')"`, text: "$(base32 -d <<< ", want: ""},
		{name: "hex literal in a dict of an action", line: key + `: {{ include "tpl" (dict "` + key + `" "` + hex32Enc + `") }}`, text: hex32Enc, want: ""},
		{name: "base32 literal in a dict of an action", line: key + `: {{ include "tpl" (dict "` + key + `" "` + b32x16Enc + `") }}`, text: b32x16Enc, want: ""},
		{name: "hex in a query fragment", line: key + `="&next=` + hex32Enc + `"`, text: "&next=" + hex32Enc, want: ""},
		{name: "hex as a segment of a rooted path", line: key + `=/` + hex32Enc + `/data`, text: "/" + hex32Enc + "/data", want: ""},

		{name: "the hex alphabet in a command", line: key + `="$(tr -dc ` + hexAlphabet + ` < /dev/urandom | head -c 32)"`, text: "$(tr -dc " + hexAlphabet + " < /dev/urandom | head -c 32)", want: "single-reference"},
		{name: "the base32 alphabet in a command", line: key + `="$(tr -dc ` + b32Alphabet + ` < /dev/urandom | head -c 16)"`, text: "$(tr -dc " + b32Alphabet + " < /dev/urandom | head -c 16)", want: "single-reference"},
		{name: "the identifier of a cloud resource in a command", line: key + `="$(aws ec2 get-password-data --instance-id ` + resourceID + `)"`, text: "$(aws ec2 get-password-data --instance-id " + resourceID + ")", want: "single-reference"},
		{name: "base32 in lower case in a command", line: key + `="$(op item get ` + strings.ToLower(b32x32Enc) + ` --fields ` + key + `)"`, text: "$(op item get " + strings.ToLower(b32x32Enc) + " --fields " + key + ")", want: "single-reference"},
		{name: "ciphertext in hex", line: key + `: '{cipher}` + hex64Enc + `'`, text: "{cipher}" + hex64Enc, want: "ciphertext"},
		{name: "fingerprint", line: "key='" + fp1303 + "'", text: fp1303, want: "key-fingerprint"},
	} {
		if got := ruleOf1303(c.line, c.text, c.govKey, true); got != c.want {
			t.Errorf("%s: %q on %q: rule %q, want %q", c.name, c.text, c.line, got, c.want)
		}
	}
}

// End to end: a deploy script whose first three values are keys in hex and base32 handed to a command,
// and whose last three hold no value. The three are reported, as they were before #1303.
func TestEncodedKeyInACommandEndToEnd(t *testing.T) {
	key := strings.ToUpper(join1303("pass", "word"))
	tok := strings.ToUpper(tok1303)
	content := "#!/bin/sh\nset -e\ncd /srv/app\n" +
		"export API_" + tok + "=\"$(unwrap --key " + hex32Enc + ")\"\n" +
		"export DB_" + key + "=\"$(decrypt --value=" + hex40Enc + ")\"\n" +
		"export MFA_" + tok + "=\"$(oathtool --totp -b " + b32x16Enc + ")\"\n" +
		"ADMIN_" + key + "=\"$(tr -dc " + hexAlphabet + " < /dev/urandom | head -c 32)\"\n" +
		"HOST_" + key + "=\"$(aws ec2 get-password-data --instance-id " + resourceID + ")\"\n" +
		"VAULT_" + key + "=\"$(op item get " + strings.ToLower(b32x32Enc) + " --fields x)\"\n" +
		"./run\n"
	want := []string{
		"$(unwrap --key " + hex32Enc + ")",
		"$(decrypt --value=" + hex40Enc + ")",
		"$(oathtool --totp -b " + b32x16Enc + ")",
	}
	if got := reported1303(t, content, "deploy.sh"); strings.Join(got, "\x00") != strings.Join(want, "\x00") {
		t.Errorf("reported %q, want %q", got, want)
	}
}
