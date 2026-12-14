# nationalid

The `NATIONAL_ID` check (#884 Part B, #1115): national identification, social-security and tax numbers no other check covers: six Americas rows, nineteen European ones and eighteen Asia-Pacific ones.

| Type | Number | Printed forms | Check |
|---|---|---|---|
| `BR_CPF` | Brazil, Cadastro de Pessoas Físicas | `XXX.XXX.XXX-XX`, `XXXXXXXXX-XX`, 11 digits | two mod-11 digits; repdigits rejected |
| `CL_RUT` | Chile, Rol Único Tributario / Nacional | `XX.XXX.XXX-D`, `XXXXXXXX-D`, `XXXXXXXXD`, 8 or 9 symbols bare | mod-11 verifier, 0-9 or K |
| `AR_CUIL` | Argentina, CUIL and personal CUIT | `20/23/24/27-XXXXXXXX-X`, 11 digits | mod-11; remainder 10 never issued |
| `CA_SIN` | Canada, Social Insurance Number | `XXX-XXX-XXX`, `XXX XXX XXX`, 9 digits | Luhn; leading 0 and 8 rejected |
| `MX_CURP` | Mexico, Clave Única de Registro de Población | 18 characters | date, sex, state, consonants, check digit |
| `MX_RFC` | Mexico, Registro Federal de Contribuyentes (a company's 12 characters, a person's 13) | 12 or 13 characters, ASCII | date that exists; the SAT's verifier over a 37-symbol table (`rfcCheck`) |

## European rows (#1115)

Code: `europe.go` (one entry per scheme: printed shapes, rule, how to break the shape for a synthetic
copy), the labels in `labels.go`. The structure column is the shape rule (length, alphabet, a birth
date that exists, an issued prefix); the check column is the check digit alone. A value of a scheme
with a check digit follows the table below; DK and GB have none and stay MEDIUM.

| Type | Number | Printed forms | Structure | Check |
|---|---|---|---|---|
| `ES_DNI` | Spain, DNI / NIF | `XXXXXXXX-L`, `XX.XXX.XXX-L` | letter among the 23 | letter = table[n mod 23] |
| `ES_NIE` | Spain, NIE | `X-XXXXXXX-L` | X, Y or Z lead | as the DNI, X/Y/Z read as 0/1/2 |
| `IT_CODICE_FISCALE` | Italy | 16 characters | birth date (month letter, day +40), omocodia letters | odd/even table mod 26 |
| `FI_HETU` | Finland, henkilötunnus | `ddmmyy-XXXC` | birth date, century sign | mod 31 character |
| `CH_AHV` | Switzerland, AHV/AVS | `756.XXXX.XXXX.XX` | 756 lead | EAN-13 |
| `PL_PESEL` | Poland | 11 digits | birth date, century in the month | weights 1-3-7-9 |
| `DE_STEUER_ID` | Germany, Steuer-IdNr | `XX XXX XXX XXX`, 11 digits | no leading 0, one repeated digit | ISO 7064 MOD 11,10 |
| `FR_NIR` | France, numéro de sécurité sociale | `X XX XX XX XXX XXX XX`, `2A`/`2B` | sex, month, department | 97 - n mod 97 |
| `SE_PERSONNUMMER` | Sweden, personnummer / samordningsnummer | `yymmdd-XXXX`, 12 digits | birth date (day +60) | Luhn |
| `NL_BSN` | Netherlands, BSN | `XXXX.XX.XXX`, 9 digits | none | 11-proef |
| `HR_OIB` | Croatia | 11 digits | none | ISO 7064 MOD 11,10 |
| `DK_CPR` | Denmark, CPR | `ddmmyy-XXXX` | birth date | none since 2007: MEDIUM 70 |
| `GB_NINO` | United Kingdom, National Insurance | `AB 12 34 56 C` | HMRC prefix rules, suffix A-D | none: MEDIUM 70 |
| `BE_NRN` | Belgium, Rijksregisternummer | `yy.mm.dd-XXX.XX` | date (0 = unknown, month +20/+40) | 97 - n mod 97, 2 prefixed after 1999 |
| `NO_FNR` | Norway, fødselsnummer / D-nummer | `ddmmyy XXXXX` | birth date (day +40) | two mod-11 digits |
| `TR_KIMLIK` | Türkiye, T.C. Kimlik No | 11 digits | no leading 0 | two check digits |
| `BG_EGN` | Bulgaria, ЕГН | 10 digits | birth date, century in the month | weights mod 11 |
| `RO_CNP` | Romania | 13 digits | sex digit, birth date, county | constant 279146358279 mod 11 |
| `EE_ISIKUKOOD` | Estonia | 11 digits | sex digit, birth date | two-pass mod 11 |

Labels are the scheme's own, in its language, folded (accents and Nordic, Polish, Turkish, Romanian
letters removed) so `Fødselsnummer`, `Henkilötunnus` and `Kimlik Numarası` match; the Bulgarian ones are
also read in Cyrillic. `Nr` and `Nummer` are filler words, so `AHV-Nr.:`, `CPR-nr.:` and `Steuer-IdNr.:`
read. A value glued to a float exponent (`12345678E+12`) is not a DNI.

A labelled value of a checked scheme scores as the Americas rows do (95 or 90, LOW 40 with
`checksum_valid=false` when the check digit fails). A scheme with no check digit scores 70 with
`confidence_ceiling=70`, so a document-context boost never lifts it to HIGH.

Not covered yet (#1115): the schemes whose algorithm or label list is not in this table (Lithuania,
Latvia, Luxembourg, Greece, Iceland, Czechia and Slovakia, Austria, Hungary, Ireland, Malta, Ukraine,
the former Yugoslav JMBG, the UK UTR, the Spanish NUSS), a value with no label, a generic label
(`National ID number:`) naming the family at MEDIUM, the SSN-versus-foreign-label rule, and the
ID-card MRZ (TD1/TD2, which belongs to the passport package).

## Asia-Pacific rows (#1118)

Code: `apac.go` (the same table shape as `europe.go`, with two more fields, `soft` and `lowCap`, beside `noCheck`), the labels in `apacLabels`. Every row is label-gated like the others.

| Type | Number | Printed forms | Check | Scores |
|---|---|---|---|---|
| `AU_TFN` | Australia, Tax File Number | `XXX XXX XXX`, 9 digits | weights 1 4 3 7 5 8 6 9 10, mod 11 | HIGH |
| `AU_ABN` | Australia, ABN | `XX XXX XXX XXX`, 11 digits | mod 89 | LOW 30 (public register) |
| `AU_ACN` | Australia, ACN | `XXX XXX XXX` | weights 8..1, mod 10 | LOW 30 (public register) |
| `NZ_IRD` | New Zealand, IRD | `XX-XXX-XXX`, 8-9 digits, 10M to 150M | two-weight mod 11 | HIGH |
| `IN_AADHAAR` | India, Aadhaar | `XXXX XXXX XXXX`, first digit 2-9 | Verhoeff | HIGH |
| `IN_PAN` | India, PAN | `AAAPA0000A` | holder class only | MEDIUM 70 |
| `IN_GSTIN` | India, GSTIN | 15 characters | state code, PAN, mod 36 | HIGH for a person's PAN class `P`, else LOW 30 |
| `IN_EPIC` | India, voter ID | `AAA0000000` | none | MEDIUM 70 (label `EPIC` needs a colon) |
| `SG_NRIC_FIN` | Singapore, NRIC / FIN | `S0000000J` | check letter (`M` FINs are not published) | HIGH |
| `TW_NATIONAL_ID` | Taiwan | `A100000001` | letter value and weights, mod 10 | HIGH |
| `HK_HKID` | Hong Kong | `A000000(3)` | mod 11 | HIGH |
| `JP_MY_NUMBER` | Japan, My Number | `XXXX XXXX XXXX` | check digit | HIGH |
| `KR_RRN` | South Korea | `yymmdd-gnnnnnn` | date; legacy check (before October 2020) | HIGH with the check, MEDIUM 70 without |
| `CN_RESIDENT_ID` | China | 18 characters | province, date, MOD 11-2 | HIGH |
| `TH_NATIONAL_ID` | Thailand | `X-XXXX-XXXXX-XX-X` or 13 digits | mod 11 | HIGH |
| `MY_MYKAD` | Malaysia | `yymmdd-pb-nnnn` | date and place code | MEDIUM 70 |
| `PK_CNIC` | Pakistan | `XXXXX-XXXXXXX-X` | none | MEDIUM 70 |
| `ID_NIK` | Indonesia | 16 digits | province and date (day +40 for women) | MEDIUM 70 |

Native-script labels (`身份证号`, `身分證字號`, `マイナンバー`, `주민등록번호`, `आधार`, `เลขบัตรประชาชน`) are matched as substrings, so `员工身份证号：` reads, and a fullwidth colon, an ideographic space or an ideographic comma between label and value is filler. A synthetic replacement fails the shape (a leading 0, a month 00) or, for `AU_TFN`, `AU_ACN` and `JP_MY_NUMBER`, starts with 000, which a LOW report skips (`isSyntheticShape`).

Not covered (#1118): `AU_MEDICARE` (`MEDICAL_ID`, another validator), the Singapore `M` FIN, the Aadhaar VID, the 15-digit Chinese ID, the Japanese Corporate Number, unlabelled values, masked forms, a label that stands on the line above, and the generic-label tier (`national_id:` over a value of a scheme that does not own that label, a `tax_id` column).

## Labels in column headers and keys (#1115, #1118)

Every row's label is also read in the two places a table or a structured file puts it.

- **The column header** (`header.go`). In a CSV, TSV or Markdown table (`tabular.Analyze`: the first
  line is a header row with a consistent delimiter), a header cell is read as the key of every value in
  its column: a value in a `pesel`, `NRIC No.`, `steuerIdNr` or `employeeTaxFileNumber` column scores
  what it scores after `pesel:`, `NRIC No.:` and so on, a failing check digit included (LOW 40,
  `checksum_valid=false`). The label must end the cell, after at most two filler words, so `pesel_hash`
  and `japan` name nothing. A strict acronym (`NAS`, `FIN`, `EPIC`) needs a separator written in the
  text, so a `nas` or `fin` column names nothing. A generic header (`tax_id`, `national_id` over a value
  of a scheme that does not own that label) names nothing either. The table is analysed only when its
  header row holds a label of some row.
- **A label spelled as a key** (`keylabels.go`), when the label as prose prints it is not there: the
  words joined by `_`, `-` or nothing in any case (`tax_file_number`, `taxFileNumber`, `codice_fiscale`,
  `national_id` for Taiwan, `steuerIdNr`), a label ending a camelCase key as it already counted at the end
  of a snake_case one (`employeePesel`, `customerNRIC`), and a filler word joined in camelCase
  (`peselNumber`, `nricNo`). The acronym rule still holds: `"employeePesel": ...` has its colon,
  `employeePesel` followed by a space and the value does not count, `employeePESEL` followed by the
  value does (90, as a bare capitalised acronym scores).

A value the inline label already reads keeps that label and its score: these paths run only when it
finds nothing.

Chile's `RUN` is the exception: `run` is an everyday word in keys and column names, so neither path
reads it (`lastRun`, `dryRun`, `testRun`, a `run` or `test run` column name nothing; `label.word` in
`labels.go`). The other two acronyms that are also words keep both paths, by measurement: in Go
1.27.5's `src`, CPython 3.12's standard library, ferret's module dependencies and the public corpus's
text files (16,944 files, 228.6 MB), a `Run` hump ends 1,072 identifiers, 72 of them before `:`, `=`
or `#`; a `Sin` hump ends 23 (math names such as `TestSin` and `archSin`; the two before `=` are
boolean constants), and a `Rut` hump none. None of the three stood before a value of its type's
shape, and main, this check before the exception and after it all report nothing on those files.

Beside the value, `run` is read only as a word of its own (#1219): a snake_case name that ends in it
(`last_run`, `dry_run`, `LAST_RUN`, `BUILD_RUN`) names nothing, like a camelCase one. In
capitals it counts as any acronym does (`RUN XX.XXX.XXX-D`, or `RUN:`, `RUN=` and a bare number). In
lower or mixed case it counts only before a colon, `=`, `#` or an ordinal sign and a RUT written with
its dots (`run: XX.XXX.XXX-D`): a run number is a bare digit run, and a run named by its date and a
sequence number has the RUT's dashed shape (`run: YYYYMMDD-N`). On 200 random nine-digit numbers per
line form, `last_run:`, `dry_run=`, a JSON `last_run` and `run:` each gave 22 HIGH and 178 LOW
before and give nothing now, as do 200 date-stamped `run:` ids (12 HIGH and 188 LOW before); `RUN:`
gives 22 and 178 as before. `sin` keeps its lower case beside the value: the key path reads `sin:`
as a key spelling anyway, so dropping it would undo the measurement above, and in Go 1.27.5's `src`
(11,259 text files) and the public corpus's 185 text files no `sin` key stands before a value of 8
to 11 digits.

## Americas rows

Every Americas row is tier B: a value is reported only when its own label (`CPF`, `RUT`, `RUN`, `CUIL`,
`CUIT`, `SIN`, `NAS`, `CURP`, `RFC`, or the long form, accents optional) sits before it on the same
line. Between the label and the value may stand separators and up to two filler words: `nº`, `n°`,
`no.`, `nro`, `núm.`, `número`, `number`, `is`, `es`, `é` (#1021: `Our Social Insurance Number is
123 456 782`). An acronym that is also a word (`sin`, `run`, `NAS`, `RFC`) counts only in capitals or
before a colon or ordinal sign; `NAS` only before one; `run` in lower case only before one and a RUT
written with its dots, and never at the end of a snake_case name (#1219, above).

| The value | Confidence | Metadata |
|---|---|---|
| label, shape and check digit pass | 95 for a long form or a label with `:`/`nº`, 90 for a bare capitalised acronym | `check_digit_valid=true` |
| label and shape pass, the check digit fails | 40 (LOW) | `checksum_valid=false`, `confidence_ceiling=40` |
| the SAT's generic RFC (`XAXX010101000`, `XEXX010101000`) under an RFC label | 15 (LOW) | `checksum_valid`, `confidence_ceiling=15` |

The shape is the structural rule that no check digit is part of: the length and alphabet, an existing
date (CURP, RFC), an issued prefix (CUIL, SIN), a leading digit that is not 0 (RUT, SIN). A value
that fails it is not reported. The synthetic redaction replacement is written to fail the shape (a CURP
or RFC month of 00, a leading 0 in a RUT or SIN), or, for a CPF, to start with 000, which a LOW report
skips (`isSyntheticShape`), so a redacted copy never re-detects.

Not covered (see #884): entity numbers (CNPJ, CUIT 30/33/34, EIN), numbers with no check digit (DNI,
cédula, RG), a label that stands on the line above, an RFC whose letters include Ñ,
and a value with no label. The no-label shapes were measured on 225 MB of Portuguese and Spanish
Wikipedia text and are not promoted: see the pull request that added this paragraph.
