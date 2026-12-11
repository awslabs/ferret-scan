// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package nationalid

import "github.com/awslabs/ferret-scan/v2/internal/help"

// GetCheckInfo returns standardized information about the NATIONAL_ID check.
func (v *Validator) GetCheckInfo() help.CheckInfo {
	var positive []string
	for _, t := range Types {
		for _, l := range labelsByType[t] {
			positive = append(positive, l.text)
		}
	}
	return help.CheckInfo{
		Name:             "NATIONAL_ID",
		ShortDescription: "Detects labelled national ID, social-security and tax numbers (Americas, Europe and Asia-Pacific: BR CPF, CA SIN, ES DNI, IT Codice Fiscale, PL PESEL, FR NIR, IN Aadhaar, AU TFN, JP My Number, KR RRN, CN resident ID and more)",
		DetailedDescription: `The NATIONAL_ID check detects national identification numbers that the SSN
check does not cover: Brazil's CPF (BR_CPF), Chile's RUT/RUN (CL_RUT), Argentina's
CUIL and personal CUIT (AR_CUIL), Canada's Social Insurance Number (CA_SIN) and
Mexico's CURP (MX_CURP) and RFC (MX_RFC), and, since #1115, the European personal
identity, social-security and tax numbers of Spain, Italy, Finland, Switzerland,
Poland, Germany, France, Sweden, the Netherlands, Croatia, Denmark, the United
Kingdom, Belgium, Norway, Türkiye, Bulgaria, Romania and Estonia, and, since
#1118, the Asia-Pacific numbers of Australia, New Zealand, India, Singapore,
Taiwan, Hong Kong, Japan, South Korea, China, Thailand, Malaysia, Pakistan and
Indonesia (README.md has the tables). An ABN, an ACN and a company's GSTIN are on
public registers and stay LOW (30); a Korean RRN is HIGH with its legacy check and
MEDIUM (70) without it. A value is reported only when its own
label sits before it on the same line ("CPF nº", "RUT:", "Employee SIN:",
"CURP:", "Our Social Insurance Number is" or the long form, with at most two
filler words such as "is", "number" or "nº" between), or is spelled as the
key before it (tax_file_number, taxFileNumber, steuerIdNr, peselNumber), or
heads its column in a CSV, TSV or Markdown table (Chile's RUN is read only
beside the value, since run is an everyday word in keys and column names),
and only when its structural rules pass. A check digit passes about one random value in ten, so a
valid value with no label is not reported. A labelled value whose check digit
fails is reported at LOW (40) with checksum_valid=false, since a mistyped number
is still someone's number; the SAT's two generic RFCs (XAXX010101000,
XEXX010101000) are held at LOW (15). An acronym that is also a word (sin,
NAS) counts only when it is written in capitals or followed by a colon or an
ordinal sign. Chile's RUN counts in capitals; run in lower or mixed case counts
only before a colon, '=', '#' or an ordinal sign and a RUT written with its
dots (XX.XXX.XXX-D), and never at the end of a longer name such as last_run or
LAST_RUN, so a run number after run: or last_run: is not reported.`,

		Patterns: []string{
			"BR_CPF: XXX.XXX.XXX-XX, XXXXXXXXX-XX or 11 digits; two mod-11 check digits",
			"CL_RUT: XX.XXX.XXX-D, XXXXXXXX-D or XXXXXXXXD; mod-11 verifier 0-9 or K",
			"AR_CUIL: 20/23/24/27-XXXXXXXX-X or 11 digits; mod-11 check digit",
			"CA_SIN: XXX-XXX-XXX, XXX XXX XXX or 9 digits; Luhn; leading 0 and 8 (business) excluded",
			"MX_CURP: 18 characters; birth date, sex, state code, consonants and check digit verified",
			"MX_RFC: 12 (company) or 13 (person) characters; date and the SAT's verifier over its 37-symbol table",
			"ES_DNI: 8 digits and a letter, mod 23",
			"ES_NIE: X, Y or Z, 7 digits and a letter, mod 23",
			"IT_CODICE_FISCALE: 16 characters; birth date, omocodia letters, odd/even check letter",
			"FI_HETU: ddmmyy, century sign, 3 digits and a mod-31 check character",
			"CH_AHV: 756 and 10 digits, dots or spaces optional; EAN-13 check digit",
			"PL_PESEL: 11 digits; birth date with the century in the month, four repeating weights",
			"DE_STEUER_ID: 11 digits, one digit repeated in the first ten, ISO 7064 MOD 11,10",
			"FR_NIR: sex digit, birth year and month, department (2A/2B), 6 digits and a two-digit key, 97 - n mod 97",
			"SE_PERSONNUMMER: yymmdd-nnnc or yyyymmdd-nnnc (+60 on the day for a samordningsnummer); Luhn",
			"NL_BSN: 9 digits; the 11-proef",
			"HR_OIB: 11 digits; ISO 7064 MOD 11,10",
			"DK_CPR: ddmmyy-nnnn; birth date only (no check digit since 2007): capped at MEDIUM (70)",
			"GB_NINO: two letters, six digits and A-D; HMRC prefix rules only (no check digit): capped at MEDIUM (70)",
			"BE_NRN: yy.mm.dd-nnn.cc; 97 - n mod 97, with 2 prefixed for a birth in 2000 or later",
			"NO_FNR: ddmmyy and 5 digits (+40 on the day for a D-number); two mod-11 control digits",
			"TR_KIMLIK: 11 digits, no leading 0; two check digits",
			"BG_EGN: 10 digits; birth date with the century in the month, nine weighted digits mod 11",
			"RO_CNP: 13 digits; sex digit, birth date, county, check digit over 279146358279",
			"EE_ISIKUKOOD: 11 digits; sex digit, birth date, two-pass mod-11 check digit",
			"AU_TFN: 9 digits; weights 1 4 3 7 5 8 6 9 10, mod 11",
			"AU_ABN: 11 digits; mod 89 after one is taken from the first digit; public register: LOW (30)",
			"AU_ACN: 9 digits; weights 8 to 1, mod 10; public register: LOW (30)",
			"NZ_IRD: XX-XXX-XXX or 8-9 digits from 10,000,000 to 150,000,000; two-weight mod 11",
			"IN_AADHAAR: 12 digits, the first 2-9; Verhoeff",
			"IN_PAN: three letters, holder class, a letter, 4 digits, a letter; no check digit: capped at MEDIUM (70)",
			"IN_GSTIN: state code, the holder's PAN, entity digit, Z and a mod-36 character; a non-individual PAN class is LOW (30)",
			"IN_EPIC: three letters and 7 digits; no check digit: capped at MEDIUM (70)",
			"SG_NRIC_FIN: S, T, F or G, 7 digits and a check letter",
			"TW_NATIONAL_ID: a letter, 1, 2, 8 or 9 and 8 digits; weighted mod 10",
			"HK_HKID: one or two letters, 6 digits and a check character in parentheses; mod 11",
			"JP_MY_NUMBER: 12 digits; the last is a mod-11 check digit",
			"KR_RRN: yymmdd-gnnnnnn; the date must exist; the pre-October-2020 check digit raises it to HIGH, without it MEDIUM (70)",
			"CN_RESIDENT_ID: 18 characters; province code, birth date, MOD 11-2 check character",
			"TH_NATIONAL_ID: 13 digits, the first 1-8; mod 11",
			"MY_MYKAD: yymmdd-pb-nnnn; date and place code only (no check digit): capped at MEDIUM (70)",
			"PK_CNIC: XXXXX-XXXXXXX-X; first digit 1-7 (no check digit): capped at MEDIUM (70)",
			"ID_NIK: 16 digits; province code and a birth date (day +40 for women); no check digit: capped at MEDIUM (70)",
		},

		SupportedFormats: []string{
			"Same-line label before the value, with ':', '#', '=', 'nº', 'n°' or spaces between",
			"Long-form and acronym labels in the number's own language (Portuguese, Spanish, French, Italian, German, Dutch, Nordic, Polish, Croatian, Turkish, Bulgarian, Romanian, Estonian, and in Hindi, Japanese, Korean, Chinese, Thai, Malay and Indonesian), with or without accents",
		},

		ConfidenceFactors: []help.ConfidenceFactor{
			{Name: "Check digit", Description: "The value passes its type's check digit: without it a labelled value is reported at LOW (40) with checksum_valid=false", Weight: 0},
			{Name: "Structure", Description: "The value passes its type's structural rules (required)", Weight: 0},
			{Name: "Label", Description: "Its own label before it (required): 95 for a long form or a label with ':'/'nº', 90 for a bare capitalised acronym", Weight: 95},
		},

		PositiveKeywords: positive,

		Examples: []string{
			"ferret-scan --file onboarding.csv --checks NATIONAL_ID",
			"ferret-scan --file hr-export.txt --checks NATIONAL_ID,SSN --enable-redaction",
		},
	}
}
