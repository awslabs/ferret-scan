// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package nationalid

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

// Labels: every row of this validator is tier B (#884 Part B, B2). A value is reported only when a
// label for ITS type sits immediately before it on the same line, separated by filler alone, or
// heads its column (header.go). A shape with a valid check digit and no label is not reported: the
// checks pass roughly 1 random value in 10 (the RUT, CUIL and SIN) to 1 in 100 (the CPF), which is no
// evidence on its own. A label spelled as a key (taxFileNumber, codice_fiscale) is read by
// keylabels.go.
//
// shortcut: a label standing on the line above the value is not read. Every decision of this
// validator reads the value's own line and its column header, nothing else; a label line above
// would be the first read of a neighbouring line, so it waits for its own change (#1115, #1118).

// label is one spelling that names an identifier.
type label struct {
	// text is the label folded (lower-case, accents removed; see fold).
	text string
	// abbr marks an acronym (CPF, SIN, RUN, ...). An acronym is a common word or acronym in another
	// sense often enough ("sin" is Spanish for "without", "run" is an English verb, "NAS" is network
	// storage) that it counts only when written in capitals, or when a colon, '=', '#' or an ordinal
	// sign (nº, n°) separates it from the value.
	abbr bool
	// strict marks an acronym that counts ONLY with such a separator: "NAS" is written in capitals
	// in English too ("backup to the NAS" before a 3-3-3 number).
	strict bool
	// word marks an acronym that is an everyday word in keys, column names and logs: "run" (lastRun,
	// dryRun, testRun, a "run" or "test run" column, a last_run or dry_run key). It is read only
	// beside the value as prose prints it (labelBefore), and there only as a word of its own: after
	// '_' it ends a longer name, as after a letter (last_run, LAST_RUN). Written in capitals it
	// counts as any acronym does; in lower or mixed case only before a colon, '=', '#' or an ordinal
	// sign and a value printed in the scheme's own punctuation (shaped), because a run number is a
	// bare digit run and a RUT is written with its dots (#1219). A key spelling (keylabels.go) or a
	// column header (header.go) ending in it names nothing, because there the label is all the
	// evidence.
	word bool
	// shaped is the printed form a word label's value must have when the label is not in capitals.
	shaped *regexp.Regexp
}

// dottedRUT is the RUT printed with its dots (XX.XXX.XXX-D), the form a lower-case "run" label
// counts before. The dashed form alone is not enough: a run named by its date and a sequence number
// (YYYYMMDD-N) has that shape.
var dottedRUT = regexp.MustCompile(`^\d{1,2}\.\d{3}\.\d{3}-[0-9Kk]$`)

// labelsByType holds each type's labels, long forms with their accented spellings folded.
var labelsByType = map[string][]label{
	TypeBRCPF: {
		{text: "cpf", abbr: true},
		{text: "cadastro de pessoas fisicas"},
		{text: "cadastro de pessoa fisica"},
	},
	TypeCLRUT: {
		{text: "rut", abbr: true},
		{text: "run", abbr: true, word: true, shaped: dottedRUT},
		{text: "rol unico tributario"},
		{text: "rol unico nacional"},
	},
	TypeARCUIL: {
		{text: "cuil", abbr: true},
		{text: "cuit", abbr: true},
		{text: "codigo unico de identificacion laboral"},
		{text: "clave unica de identificacion tributaria"},
	},
	TypeCASIN: {
		{text: "sin", abbr: true},
		{text: "nas", abbr: true, strict: true},
		{text: "social insurance number"},
		{text: "social insurance no"},
		{text: "numero d'assurance sociale"},
		{text: "no d'assurance sociale"},
	},
	TypeMXCURP: {
		{text: "curp", abbr: true},
		{text: "clave unica de registro de poblacion"},
	},
	TypeMXRFC: {
		{text: "rfc", abbr: true},
		{text: "registro federal de contribuyentes"},
	},
}

// The European rows' labels, in the local language and its ASCII fold (#1115). An acronym is abbr
// (capitals, or a colon, '=', '#' or an ordinal sign after it); a long form is not. "Nr" and "Nummer"
// are filler words (below), so "AHV-Nr.:", "CPR-nummer" and "Steuer-IdNr." read through them.
func init() {
	for t, ls := range map[string][]label{
		TypeESDNI: {
			{text: "dni", abbr: true},
			{text: "nif", abbr: true},
			{text: "documento nacional de identidad"},
			{text: "numero de identificacion fiscal"},
		},
		TypeESNIE: {
			{text: "nie", abbr: true},
			{text: "nif", abbr: true},
			{text: "numero de identidad de extranjero"},
			{text: "identidad de extranjero"},
		},
		TypeITCF: {
			{text: "cf", abbr: true},
			{text: "c.f", abbr: true},
			{text: "codice fiscale"},
		},
		TypeFIHETU: {
			{text: "hetu", abbr: true},
			{text: "henkilotunnus"},
			{text: "sosiaaliturvatunnus"},
			{text: "personbeteckning"},
		},
		TypeCHAHV: {
			{text: "ahv", abbr: true},
			{text: "avs", abbr: true},
			{text: "ahv-nummer"},
			{text: "numero avs"},
		},
		TypePLPESEL: {
			{text: "pesel", abbr: true},
		},
		TypeDESteuerID: {
			{text: "idnr"},
			{text: "steuer-id"},
			{text: "steuer-idnr"},
			{text: "steuerliche identifikationsnummer"},
			{text: "steueridentifikationsnummer"},
			{text: "identifikationsnummer"},
		},
		TypeFRNIR: {
			{text: "nir", abbr: true},
			{text: "numero de securite sociale"},
			{text: "securite sociale"},
			{text: "n° insee"},
			{text: "numero insee"},
		},
		TypeSEPNR: {
			{text: "pnr", abbr: true},
			{text: "personnummer"},
			{text: "samordningsnummer"},
			{text: "personal identity number"},
		},
		TypeNLBSN: {
			{text: "bsn", abbr: true},
			{text: "burgerservicenummer"},
			{text: "sofinummer"},
			{text: "sofi-nummer"},
		},
		TypeHROIB: {
			{text: "oib", abbr: true},
			{text: "osobni identifikacijski broj"},
		},
		TypeDKCPR: {
			{text: "cpr", abbr: true},
			{text: "civilregistreringsnummer"},
		},
		TypeGBNINO: {
			{text: "nino", abbr: true},
			{text: "ni number"},
			{text: "national insurance number"},
			{text: "national insurance no"},
		},
		TypeBENRN: {
			{text: "rrn", abbr: true},
			{text: "nrn", abbr: true},
			{text: "rijksregisternummer"},
			{text: "numero de registre national"},
			{text: "numero national"},
		},
		TypeNOFNR: {
			{text: "fnr", abbr: true},
			{text: "fodselsnummer"},
			{text: "fodselsnr"},
			{text: "d-nummer"},
		},
		TypeTRKimlik: {
			{text: "tckn", abbr: true},
			{text: "kimlik"},
			{text: "kimlik numarasi"},
			{text: "tc kimlik"},
			{text: "t.c. kimlik"},
		},
		TypeBGEGN: {
			{text: "egn", abbr: true},
			{text: "егн", abbr: true},
			{text: "единен граждански номер"},
		},
		TypeROCNP: {
			{text: "cnp", abbr: true},
			{text: "cod numeric personal"},
		},
		TypeEEIsikukood: {
			{text: "isikukood"},
		},
	} {
		labelsByType[t] = ls
	}
	for t, ls := range apacLabels {
		labelsByType[t] = ls
	}
	for _, t := range Types {
		for _, l := range labelsByType[t] {
			anyLabelText = append(anyLabelText, l.text)
		}
	}
	buildKeyLabels()
}

// anyLabelText is every label's folded text, for the per-line prefilter.
// It is filled by init, after the European rows' labels are in labelsByType.
var anyLabelText []string

// folder lower-cases what strings.ToLower leaves accented and maps the typographic apostrophe.
var folder = strings.NewReplacer(
	"á", "a", "à", "a", "â", "a", "ã", "a", "ä", "a",
	"é", "e", "ê", "e", "è", "e", "ë", "e",
	"í", "i", "î", "i", "ï", "i",
	"ó", "o", "ô", "o", "õ", "o", "ö", "o",
	"ú", "u", "ü", "u", "û", "u",
	"ç", "c", "ñ", "n",
	"å", "a", "æ", "ae", "ø", "o", "ß", "ss", "š", "s", "č", "c", "ž", "z", "ł", "l", "ę", "e", "ą", "a",
	"ć", "c", "ń", "n", "ś", "s", "ź", "z", "ż", "z", "ı", "i", "ğ", "g", "ş", "s", "ő", "o", "ű", "u",
	"ă", "a", "ș", "s", "ț", "t", "đ", "d",
	"\u2019", "'", "\u02bc", "'",
)

// fold returns s lower-cased with the accents Portuguese, Spanish and French labels carry removed.
// It is applied to a short label window only; no offset into it is mapped back to the line.
func fold(s string) string {
	return folder.Replace(strings.ToLower(s))
}

// lineMayHaveLabel is the per-line prefilter: whether any label's text occurs anywhere in the folded
// line. It is a superset of what labelBefore accepts, so a false here skips every regex for the line.
func lineMayHaveLabel(folded string) bool {
	for _, t := range anyLabelText {
		if strings.Contains(folded, t) {
			return true
		}
	}
	return false
}

// typeMayHaveLabel is lineMayHaveLabel for one type: a superset of what labelBefore accepts for it.
func typeMayHaveLabel(folded, dataType string) bool {
	for _, l := range labelsByType[dataType] {
		if strings.Contains(folded, l.text) {
			return true
		}
	}
	return false
}

// fillerWords may stand between a label and its value (#1021): the abbreviations of "number" (nº, n°,
// no., nro., núm., número, number) and the copula of "Our Social Insurance Number is ..." (is, es). At
// most maxFillerWords of them, so "SIN number is: 123" reads and a sentence does not. Folded; the
// Portuguese "é" is matched on its accented spelling (isFillerWord), because folded it is "e", "and".
// "Número do CPF: …" needs none, since its label is last.
var fillerWords = []string{"nº", "n°", "no", "nro", "num", "numero", "n", "number", "is", "es", "nr", "nummer"}

// maxFillerWords is how many filler words may stand between the label and the value.
const maxFillerWords = 2

func isFillerWord(raw string) bool {
	if strings.ToLower(raw) == "é" {
		return true
	}
	word := fold(raw)
	for _, f := range fillerWords {
		if word == f {
			return true
		}
	}
	return false
}

// maxLabelWindow bounds how far before the value the label may start, in bytes.
const maxLabelWindow = 96

func isFillerByte(c byte) bool {
	switch c {
	case ' ', '\t', ':', '#', '=', '-', '.', ',', ';', '|', '(', ')', '[', ']', '"', '\'', '*', '_', '/':
		return true
	}
	return false
}

// strongSeparator reports whether the gap between label and value says "this is the value of that
// label" in itself: a colon, '=', '#', or an ordinal sign.
func strongSeparator(gap string) bool {
	return strings.ContainsAny(gap, ":=#：＝") || strings.Contains(gap, "º") || strings.Contains(gap, "°")
}

// trimFiller moves end left past filler bytes and the fullwidth punctuation CJK text puts between a
// label and its value (the colon U+FF1A, the ideographic space U+3000, U+3001, U+FF0C, U+FF08/09, U+FF1D).
func trimFiller(prefix string, end int) int {
	for end > 0 {
		if isFillerByte(prefix[end-1]) {
			end--
			continue
		}
		r, n := utf8.DecodeLastRuneInString(prefix[:end])
		switch r {
		case '\uff1a', '\u3000', '\u3001', '\uff0c', '\uff08', '\uff09', '\uff1d':
			end -= n
			continue
		}
		return end
	}
	return end
}

func isWordByte(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c >= 0x80
}

// labelWindowStart returns where the label window of the value at line[start:] begins: maxLabelWindow
// bytes before it, moved forward to a rune start so a multi-byte character is never split.
func labelWindowStart(line string, start int) int {
	from := start - maxLabelWindow
	if from < 0 {
		from = 0
	}
	for from > 0 && from < start && line[from]&0xC0 == 0x80 {
		from++
	}
	return from
}

// labelBefore reports which of the type's labels sits immediately before the value
// line[start:valueEnd], with only filler between, and returns it with that filler. ok is false when
// none does.
func labelBefore(line string, start, valueEnd int, dataType string) (l label, gap string, ok bool) {
	prefix := line[labelWindowStart(line, start):start]
	value := line[start:valueEnd]

	// Try the label as written, then with one filler word stripped, then two: "Social Insurance
	// Number: 123" ends in a filler word of its own, so the label is tried before each strip.
	end := len(prefix)
	for words := 0; ; words++ {
		end = trimFiller(prefix, end)
		if l, ok := labelEndingAt(prefix[:end], prefix[end:], value, dataType); ok {
			return l, prefix[end:], true
		}
		w := end
		for w > 0 && isWordByte(prefix[w-1]) {
			w--
		}
		if words == maxFillerWords || w == end || !isFillerWord(prefix[w:end]) {
			break
		}
		end = w
	}
	return label{}, "", false
}

// labelEndingAt reports which of the type's labels ends head, the text before the value up to its
// last non-filler byte; gap is the filler between them and value the value after it.
func labelEndingAt(head, gap, value, dataType string) (label, bool) {
	headFolded := fold(head)
	for _, l := range labelsByType[dataType] {
		if !strings.HasSuffix(headFolded, l.text) {
			continue
		}
		before := len(headFolded) - len(l.text)
		if before > 0 && isWordByte(headFolded[before-1]) && l.text[0] < 0x80 {
			continue // the label is the tail of a longer word ("pasin")
		}
		if before > 0 && l.word && headFolded[before-1] == '_' {
			continue // an everyday word ending a snake_case name (last_run, LAST_RUN) names nothing
		}
		if l.abbr {
			strong := strongSeparator(gap)
			if l.strict && !strong {
				continue
			}
			// The acronym as written is the last len(text) bytes of head when those bytes are ASCII.
			written := head[len(head)-len(l.text):]
			if strings.ToLower(written) != l.text {
				continue // an accented spelling folded onto the acronym ("sín")
			}
			capitals := written == strings.ToUpper(written)
			if !strong && !capitals {
				continue
			}
			if l.word && !capitals && (l.shaped == nil || !l.shaped.MatchString(value)) {
				continue // a run number is a bare digit run; a RUT is written with its dots
			}
		}
		return l, true
	}
	return label{}, false
}
