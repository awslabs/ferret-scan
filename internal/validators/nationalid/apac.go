// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package nationalid

import (
	"regexp"
	"strings"
)

// The Asia-Pacific rows of #1118: personal identity, social-security and tax numbers whose check
// algorithm or structure is public. Same shape as europe.go (one table entry per scheme), and the same
// tier: a value is reported only beside its own label. Three fields of scheme are used only here:
//
//   - soft: the scheme's check digit is a legacy rule (the Korean RRN dropped it in October 2020), so a
//     value that fails it is still plausible. It is reported at confidenceNoCheck, never at LOW.
//   - lowCap: the number is on a public register (an ABN, an ACN, a company's GSTIN), so it is held at
//     confidenceRegister even when its check digit passes.
//   - noCheck (as in Europe): no check digit; the label and the structure are all the evidence (MEDIUM).

// Type names of the Asia-Pacific rows: the Match.Type, the hash's type component and the SARIF ruleId.
const (
	TypeAUTFN        = "AU_TFN"         // Australia, Tax File Number
	TypeAUABN        = "AU_ABN"         // Australia, Australian Business Number
	TypeAUACN        = "AU_ACN"         // Australia, Australian Company Number
	TypeNZIRD        = "NZ_IRD"         // New Zealand, IRD number
	TypeINAadhaar    = "IN_AADHAAR"     // India, Aadhaar
	TypeINPAN        = "IN_PAN"         // India, Permanent Account Number (no check digit)
	TypeINGSTIN      = "IN_GSTIN"       // India, GST identification number
	TypeINEPIC       = "IN_EPIC"        // India, voter ID (EPIC; no check digit)
	TypeSGNRIC       = "SG_NRIC_FIN"    // Singapore, NRIC and FIN
	TypeTWNationalID = "TW_NATIONAL_ID" // Taiwan, national identification card number
	TypeHKHKID       = "HK_HKID"        // Hong Kong, identity card number
	TypeJPMyNumber   = "JP_MY_NUMBER"   // Japan, My Number (individual number)
	TypeKRRRN        = "KR_RRN"         // South Korea, resident registration number
	TypeCNResidentID = "CN_RESIDENT_ID" // China, resident identity card number (18 characters)
	TypeTHNationalID = "TH_NATIONAL_ID" // Thailand, 13-digit national ID
	TypeMYMyKad      = "MY_MYKAD"       // Malaysia, MyKad (no check digit)
	TypePKCNIC       = "PK_CNIC"        // Pakistan, CNIC (no check digit)
	TypeIDNIK        = "ID_NIK"         // Indonesia, Nomor Induk Kependudukan (no check digit)
)

// confidenceRegister is the confidence of a labelled number that is on a public register: the value
// is a business's, not a person's secret, so it is held at the top of LOW.
const confidenceRegister = 30.0

// apac is the table. Order is the order of Types after the European rows.
var apac = []scheme{
	{typ: TypeAUTFN, country: "AU", assess: assessTFN,
		re: regexp.MustCompile(`\d{3} \d{3} \d{3}|\d{3}-\d{3}-\d{3}|\d{9}`)},
	{typ: TypeAUABN, country: "AU", assess: assessABN, lowCap: func(string) bool { return true },
		re: regexp.MustCompile(`\d{2} \d{3} \d{3} \d{3}|\d{11}`)}, // a leading 0 is never issued
	{typ: TypeAUACN, country: "AU", assess: assessACN, lowCap: func(string) bool { return true },
		re: regexp.MustCompile(`\d{3} \d{3} \d{3}|\d{9}`)},
	{typ: TypeNZIRD, country: "NZ", assess: assessIRD,
		re: regexp.MustCompile(`\d{2,3}-\d{3}-\d{3}|\d{8,9}`)}, // range 10,000,000 to 150,000,000
	{typ: TypeINAadhaar, country: "IN", assess: assessAadhaar,
		re: regexp.MustCompile(`[2-9]\d{3} \d{4} \d{4}|[2-9]\d{3}-\d{4}-\d{4}|[2-9]\d{11}`)}, // a leading 0 or 1 is never issued
	{typ: TypeINPAN, country: "IN", assess: assessPAN, noCheck: true,
		re: regexp.MustCompile(`[A-Za-z]{3}[PCHFATBLJGpchfatbljg][A-Za-z]\d{4}[A-Za-z]`)},
	{typ: TypeINGSTIN, country: "IN", assess: assessGSTIN,
		lowCap: func(c string) bool { return len(c) == 15 && c[5] != 'P' },
		re:     regexp.MustCompile(`\d{2}[A-Za-z]{5}\d{4}[A-Za-z][1-9A-Za-z][Zz][0-9A-Za-z]`)},
	{typ: TypeINEPIC, country: "IN", assess: assessEPIC, noCheck: true,
		re: regexp.MustCompile(`[A-Za-z]{3}\d{7}`)},
	{typ: TypeSGNRIC, country: "SG", assess: assessNRIC,
		re: regexp.MustCompile(`[STFGstfg]\d{7}[A-Za-z]`)},
	{typ: TypeTWNationalID, country: "TW", assess: assessTW,
		re: regexp.MustCompile(`[A-Za-z][1289]\d{8}`)},
	{typ: TypeHKHKID, country: "HK", assess: assessHKID,
		re: regexp.MustCompile(`[A-Za-z]{1,2}\d{6}(?:\([0-9Aa]\)|[0-9Aa])`)},
	{typ: TypeJPMyNumber, country: "JP", assess: assessMyNumber,
		re: regexp.MustCompile(`\d{4} \d{4} \d{4}|\d{4}-\d{4}-\d{4}|\d{12}`)},
	{typ: TypeKRRRN, country: "KR", assess: assessRRN, soft: true,
		re: regexp.MustCompile(`\d{6}-[1-8]\d{6}|\d{6}[1-8]\d{6}`), breakShape: zeroMonth(2)},
	{typ: TypeCNResidentID, country: "CN", assess: assessCNID,
		re: regexp.MustCompile(`\d{17}[\dXx]`)},
	{typ: TypeTHNationalID, country: "TH", assess: assessThaiID,
		re: regexp.MustCompile(`\d-\d{4}-\d{5}-\d{2}-\d|\d{13}`)},
	{typ: TypeMYMyKad, country: "MY", assess: assessMyKad, noCheck: true,
		re: regexp.MustCompile(`\d{6}-\d{2}-\d{4}|\d{12}`), breakShape: zeroMonth(2)},
	{typ: TypePKCNIC, country: "PK", assess: assessCNIC, noCheck: true,
		re: regexp.MustCompile(`\d{5}-\d{7}-\d|\d{13}`)},
	{typ: TypeIDNIK, country: "ID", assess: assessNIK, noCheck: true,
		re: regexp.MustCompile(`\d{16}`)},
}

// apacLabels are the Asia-Pacific rows' labels, folded; labels.go's init merges them into labelsByType.
var apacLabels = map[string][]label{
	TypeAUTFN: {{text: "tfn", abbr: true}, {text: "tax file number"}},
	TypeAUABN: {{text: "abn", abbr: true}, {text: "australian business number"}},
	TypeAUACN: {{text: "acn", abbr: true}, {text: "australian company number"}},
	TypeNZIRD: {{text: "ird", abbr: true}, {text: "inland revenue number"}},
	TypeINAadhaar: {
		{text: "aadhaar"}, {text: "aadhar"}, {text: "आधार"},
	},
	TypeINPAN: {{text: "pan", abbr: true}, {text: "permanent account number"}},
	TypeINGSTIN: {
		{text: "gstin", abbr: true}, {text: "gst identification number"}, {text: "gst number"},
	},
	TypeINEPIC: {
		{text: "epic", abbr: true, strict: true}, {text: "voter id"}, {text: "voter id card"},
	},
	TypeSGNRIC: {
		{text: "nric", abbr: true}, {text: "fin", abbr: true, strict: true},
		{text: "national registration identity card"},
	},
	TypeTWNationalID: {
		{text: "身分證字號"}, {text: "身分證統一編號"}, {text: "taiwan id"}, {text: "roc id"}, {text: "national id"},
	},
	TypeHKHKID: {
		{text: "hkid", abbr: true}, {text: "hk id"}, {text: "hong kong identity card"}, {text: "香港身份證"},
	},
	TypeJPMyNumber: {
		{text: "my number"}, {text: "個人番号"}, {text: "マイナンバー"},
	},
	TypeKRRRN: {
		{text: "rrn", abbr: true}, {text: "resident registration number"}, {text: "주민등록번호"}, {text: "주민번호"},
	},
	TypeCNResidentID: {
		{text: "身份证号码"}, {text: "身份证号"}, {text: "公民身份号码"}, {text: "resident id"},
		{text: "resident identity card"},
	},
	TypeTHNationalID: {
		{text: "thai id"}, {text: "thai national id"}, {text: "เลขบัตรประชาชน"},
	},
	TypeMYMyKad: {{text: "mykad"}, {text: "kad pengenalan"}},
	TypePKCNIC:  {{text: "cnic", abbr: true}},
	TypeIDNIK: {
		{text: "nik", abbr: true}, {text: "ktp", abbr: true}, {text: "nomor induk kependudukan"},
	},
}

// verhoeffD, verhoeffP and verhoeffInv are the Verhoeff tables: the dihedral group D5 product, the
// position permutation and the inverse.
var (
	verhoeffD = [10][10]byte{
		{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}, {1, 2, 3, 4, 0, 6, 7, 8, 9, 5}, {2, 3, 4, 0, 1, 7, 8, 9, 5, 6},
		{3, 4, 0, 1, 2, 8, 9, 5, 6, 7}, {4, 0, 1, 2, 3, 9, 5, 6, 7, 8}, {5, 9, 8, 7, 6, 0, 4, 3, 2, 1},
		{6, 5, 9, 8, 7, 1, 0, 4, 3, 2}, {7, 6, 5, 9, 8, 2, 1, 0, 4, 3}, {8, 7, 6, 5, 9, 3, 2, 1, 0, 4},
		{9, 8, 7, 6, 5, 4, 3, 2, 1, 0},
	}
	verhoeffP = [8][10]byte{
		{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}, {1, 5, 7, 6, 2, 8, 3, 0, 9, 4}, {5, 8, 0, 3, 7, 9, 6, 1, 4, 2},
		{8, 9, 1, 6, 0, 4, 3, 5, 2, 7}, {9, 4, 5, 3, 1, 2, 6, 8, 7, 0}, {4, 2, 8, 6, 5, 7, 3, 9, 0, 1},
		{2, 7, 9, 3, 8, 0, 6, 4, 1, 5}, {7, 0, 4, 6, 9, 1, 3, 2, 5, 8},
	}
)

// verhoeffValid reports whether the digit string, check digit included, passes the Verhoeff check.
func verhoeffValid(c string) bool {
	var s byte
	for i := 0; i < len(c); i++ {
		s = verhoeffD[s][verhoeffP[i%8][c[len(c)-1-i]-'0']]
	}
	return s == 0
}

// assessAadhaar: 12 digits, the first 2-9, Verhoeff over all twelve.
func assessAadhaar(c string) (shapeOK, checkOK bool) {
	if len(c) != 12 || !allDigits(c) || c[0] < '2' || repdigit(c) {
		return false, false
	}
	return true, verhoeffValid(c)
}

// assessTFN: 9 digits (the eight-digit form of old numbers is not read), weights 1 4 3 7 5 8 6 9 10, mod 11.
func assessTFN(c string) (shapeOK, checkOK bool) {
	if len(c) != 9 || !allDigits(c) || repdigit(c) {
		return false, false
	}
	return true, weighted(c, []int{1, 4, 3, 7, 5, 8, 6, 9, 10})%11 == 0
}

// assessABN: 11 digits, the first not 0; one less on the first digit, weights 10 1 3 5 ... 19, mod 89.
func assessABN(c string) (shapeOK, checkOK bool) {
	if len(c) != 11 || !allDigits(c) || c[0] == '0' {
		return false, false
	}
	n := weighted(c, []int{10, 1, 3, 5, 7, 9, 11, 13, 15, 17, 19}) - 10 // the first digit counts one less
	return true, n%89 == 0
}

// assessACN: 9 digits, the ninth is (10 - weights 8..1 over the first eight, mod 10) mod 10.
func assessACN(c string) (shapeOK, checkOK bool) {
	if len(c) != 9 || !allDigits(c) {
		return false, false
	}
	sum := weighted(c, []int{8, 7, 6, 5, 4, 3, 2, 1})
	return true, int(c[8]-'0') == (10-sum%10)%10
}

// assessIRD: 8 or 9 digits (an 8-digit number is zero-padded) from 10,000,000 to 150,000,000, and the
// two-weight mod-11 check: the second weight set is tried only when the first leaves remainder 10.
func assessIRD(c string) (shapeOK, checkOK bool) {
	if (len(c) != 8 && len(c) != 9) || !allDigits(c) {
		return false, false
	}
	if n := atoi(c); n < 10000000 || n > 150000000 {
		return false, false
	}
	c = strings.Repeat("0", 9-len(c)) + c
	for _, w := range [2][]int{{3, 2, 7, 6, 5, 4, 3, 2}, {7, 4, 3, 2, 5, 2, 7, 6}} {
		r := weighted(c, w) % 11
		k := 0
		if r != 0 {
			k = 11 - r
		}
		if k != 10 {
			return true, k == int(c[8]-'0')
		}
	}
	return true, false
}

// assessPAN: ten characters, three letters, the holder class (P person, C company, H HUF, F firm,
// A association, T trust, B body, L local authority, J juridical person, G government), a letter,
// four digits and a letter. India publishes no check digit.
func assessPAN(c string) (shapeOK, checkOK bool) {
	if len(c) != 10 || strings.IndexByte("PCHFATBLJG", c[3]) < 0 {
		return false, false
	}
	for _, i := range []int{0, 1, 2, 4, 9} {
		if !isUpper(c[i]) {
			return false, false
		}
	}
	return allDigits(c[5:9]), true
}

// gstinChars is the GSTIN check alphabet: the digits, then the letters.
const gstinChars = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"

// assessGSTIN: a state code (01-38 or 97), the holder's PAN, an entity number 1-9 or a letter, Z, and
// a mod-36 check character over the first fourteen.
func assessGSTIN(c string) (shapeOK, checkOK bool) {
	if len(c) != 15 || c[13] != 'Z' || !allDigits(c[:2]) {
		return false, false
	}
	if st := atoi2(c, 0); (st < 1 || st > 38) && st != 97 {
		return false, false
	}
	if ok, _ := assessPAN(c[2:12]); !ok || c[12] == '0' || strings.IndexByte(gstinChars, c[14]) < 0 {
		return false, false
	}
	sum := 0
	for i := 0; i < 14; i++ {
		v := strings.IndexByte(gstinChars, c[i])
		if v < 0 {
			return false, false
		}
		if i%2 == 1 {
			v *= 2
		}
		sum += v/36 + v%36
	}
	return true, gstinChars[(36-sum%36)%36] == c[14]
}

// assessEPIC: three letters and seven digits (a voter ID has no check digit).
func assessEPIC(c string) (shapeOK, checkOK bool) {
	if len(c) != 10 || !isUpper(c[0]) || !isUpper(c[1]) || !isUpper(c[2]) || !allDigits(c[3:]) {
		return false, false
	}
	return true, true
}

// assessNRIC: S, T, F or G, seven digits and a check letter: weights 2 7 6 5 4 3 2, plus 4 for T and G,
// mod 11, read in the table for S/T or F/G.
func assessNRIC(c string) (shapeOK, checkOK bool) {
	if len(c) != 9 || strings.IndexByte("STFG", c[0]) < 0 || !allDigits(c[1:8]) || !isUpper(c[8]) {
		return false, false
	}
	n := weighted(c[1:], []int{2, 7, 6, 5, 4, 3, 2})
	if c[0] == 'T' || c[0] == 'G' {
		n += 4
	}
	table := "JZIHGFEDCBA"
	if c[0] == 'F' || c[0] == 'G' {
		table = "XWUTRQPNMLK"
	}
	return true, table[n%11] == c[8]
}

// twLetters gives a Taiwanese ID letter its value 10..35, in the registry's order (not alphabetical).
const twLetters = "ABCDEFGHJKLMNPQRSTUVXYWZIO"

// assessTW: a letter (the issuing office), 1, 2, 8 or 9, and eight digits; the tens digit of the letter
// value, its units times 9, and the digits times 8 7 6 5 4 3 2 1 and 1 sum to a multiple of 10.
func assessTW(c string) (shapeOK, checkOK bool) {
	if len(c) != 10 || !isUpper(c[0]) || strings.IndexByte("1289", c[1]) < 0 || !allDigits(c[1:]) {
		return false, false
	}
	v := strings.IndexByte(twLetters, c[0]) + 10
	sum := v/10 + (v%10)*9 + weighted(c[1:], []int{8, 7, 6, 5, 4, 3, 2, 1}) + int(c[9]-'0')
	return true, sum%10 == 0
}

// assessHKID: one or two letters, six digits and a check character (0-9 or A): a lone letter counts
// after a space valued 36; weights 9 8 7 6 5 4 3 2, mod 11, the remainder 11 - r (10 is A).
func assessHKID(c string) (shapeOK, checkOK bool) {
	if len(c) != 8 && len(c) != 9 {
		return false, false
	}
	l := len(c) - 7 // the number of letters
	if !isUpper(c[0]) || (l == 2 && !isUpper(c[1])) || !allDigits(c[l:l+6]) || !(isDigit(c[l+6]) || c[l+6] == 'A') {
		return false, false
	}
	first, second := 36, int(c[0]-'A')+10
	if l == 2 {
		first, second = int(c[0]-'A')+10, int(c[1]-'A')+10
	}
	sum := first*9 + second*8 + weighted(c[l:], []int{7, 6, 5, 4, 3, 2})
	want := byte('A')
	if r := (11 - sum%11) % 11; r != 10 {
		want = byte('0' + r) // #nosec G115 -- a decimal digit
	}
	return true, c[l+6] == want
}

// assessMyNumber: 12 digits; the last is 0 when the weighted sum of the first eleven (weights 6 5 4 3 2
// 7 6 5 4 3 2 from the left) leaves remainder 0 or 1, else 11 minus the remainder.
func assessMyNumber(c string) (shapeOK, checkOK bool) {
	if len(c) != 12 || !allDigits(c) || repdigit(c) {
		return false, false
	}
	r := weighted(c, []int{6, 5, 4, 3, 2, 7, 6, 5, 4, 3, 2}) % 11
	want := 0
	if r > 1 {
		want = 11 - r
	}
	return true, int(c[11]-'0') == want
}

// assessRRN: yymmdd, a sex-and-century digit 1-8 and six digits. The date must exist. The check digit
// of the old rule (weights 2 3 4 5 6 7 8 9 2 3 4 5, 11 - r mod 10) was dropped for numbers issued after
// October 2020, so a mismatch is reported at MEDIUM (soft), never as a mistyped number.
func assessRRN(c string) (shapeOK, checkOK bool) {
	if len(c) != 13 || !allDigits(c) || c[6] < '1' || c[6] > '8' || !validYMD(atoi2(c, 0), atoi2(c, 2), atoi2(c, 4)) {
		return false, false
	}
	sum := weighted(c, []int{2, 3, 4, 5, 6, 7, 8, 9, 2, 3, 4, 5})
	return true, int(c[12]-'0') == (11-sum%11)%10
}

// cnProvinces are the two-digit province codes of a resident ID's division code.
var cnProvinces = map[int]bool{
	11: true, 12: true, 13: true, 14: true, 15: true, 21: true, 22: true, 23: true, 31: true, 32: true, 33: true,
	34: true, 35: true, 36: true, 37: true, 41: true, 42: true, 43: true, 44: true, 45: true, 46: true, 50: true,
	51: true, 52: true, 53: true, 54: true, 61: true, 62: true, 63: true, 64: true, 65: true, 71: true, 81: true,
	82: true, 91: true,
}

// assessCNID: a division code (province in cnProvinces), YYYYMMDD from 1900, three digits and a
// MOD 11-2 check character (0-9 or X).
func assessCNID(c string) (shapeOK, checkOK bool) {
	if len(c) != 18 || !allDigits(c[:17]) || !(isDigit(c[17]) || c[17] == 'X') || !cnProvinces[atoi2(c, 0)] {
		return false, false
	}
	y, m, d := int(atoi(c[6:10])), atoi2(c, 10), atoi2(c, 12)
	if y < 1900 || y > 2100 || !validYMD(y, m, d) || (m == 2 && d == 29 && (y%100 == 0 && y%400 != 0)) {
		return false, false
	}
	sum := weighted(c, []int{7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2})
	return true, "10X98765432"[sum%11] == c[17]
}

// assessThaiID: 13 digits, the first 1-8, the last 11 - (weights 13..2 mod 11), mod 10.
func assessThaiID(c string) (shapeOK, checkOK bool) {
	if len(c) != 13 || !allDigits(c) || c[0] < '1' || c[0] > '8' {
		return false, false
	}
	sum := weighted(c, []int{13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2})
	return true, int(c[12]-'0') == (11-sum%11)%10
}

// assessMyKad: yymmdd, a two-digit place-of-birth code (01-16 and 21-59 for Malaysian states and
// territories, 82 for unknown) and four digits. No check digit: the date and the code are the structure.
func assessMyKad(c string) (shapeOK, checkOK bool) {
	if len(c) != 12 || !allDigits(c) || !validYMD(atoi2(c, 0), atoi2(c, 2), atoi2(c, 4)) {
		return false, false
	}
	if p := atoi2(c, 6); p == 0 || (p > 16 && p < 21) || (p > 59 && p != 82) {
		return false, false
	}
	return true, true
}

// assessCNIC: 13 digits, the first (a province or territory) 1-7. No check digit.
func assessCNIC(c string) (shapeOK, checkOK bool) {
	if len(c) != 13 || !allDigits(c) || c[0] < '1' || c[0] > '7' {
		return false, false
	}
	return true, true
}

// assessNIK: a province code (11-21, 31-37, 51-53, 61-65, 71-76, 81-82, 91-96), a regency and district,
// then DDMMYY with 40 added to a woman's day, and four digits. No check digit.
func assessNIK(c string) (shapeOK, checkOK bool) {
	if len(c) != 16 || !allDigits(c) {
		return false, false
	}
	p := atoi2(c, 0)
	if !((p >= 11 && p <= 21) || (p >= 31 && p <= 37) || (p >= 51 && p <= 53) || (p >= 61 && p <= 65) ||
		(p >= 71 && p <= 76) || (p >= 81 && p <= 82) || (p >= 91 && p <= 96)) {
		return false, false
	}
	dd := atoi2(c, 6)
	if dd > 40 {
		dd -= 40
	}
	if !validYMD(atoi2(c, 10), atoi2(c, 8), dd) {
		return false, false
	}
	return true, true
}
