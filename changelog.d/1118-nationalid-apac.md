### 🚀 Features

- **national ID (Asia-Pacific):** the `NATIONAL_ID` check reads 18 Asia-Pacific personal identity, social-security
  and tax numbers beside their own label, in the scheme's own script where it has one: `AU_TFN`, `AU_ABN`,
  `AU_ACN`, `NZ_IRD`, `IN_AADHAAR`, `IN_PAN`, `IN_GSTIN`, `IN_EPIC`, `SG_NRIC_FIN`, `TW_NATIONAL_ID`, `HK_HKID`,
  `JP_MY_NUMBER`, `KR_RRN`, `CN_RESIDENT_ID`, `TH_NATIONAL_ID`, `MY_MYKAD`, `PK_CNIC` and `ID_NIK`. A value with a
  valid check digit is HIGH; a labelled value whose check digit fails is LOW (`checksum_valid=false`); `IN_PAN`,
  `IN_EPIC`, `MY_MYKAD`, `PK_CNIC` and `ID_NIK` have no check digit and stay MEDIUM (70); `AU_ABN`, `AU_ACN` and a
  company's `IN_GSTIN` are on public registers and stay LOW (30); `KR_RRN` is HIGH with its pre-2020 check digit and
  MEDIUM without it. Every strategy redacts them, and a synthetic replacement fails the scheme's shape so a redacted
  copy never re-detects ([#1118](https://github.com/awslabs/ferret-scan/issues/1118)). A label followed by a
  fullwidth colon or an ideographic space now reads. ⚠ Labelled Asia-Pacific IDs that were unreported (or read as
  PHONE, SSN or CREDIT_CARD) now also produce a `NATIONAL_ID` finding, so a hook that gates on HIGH can newly fail;
  `--checks` without `NATIONAL_ID`, or a suppression rule, opts out. The existing findings of other checks do not
  change. Not in this release: `AU_MEDICARE` (`MEDICAL_ID`), unlabelled values, a label heading a column.
