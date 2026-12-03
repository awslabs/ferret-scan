### 🚀 Features

- **national ID (Europe):** the `NATIONAL_ID` check reads 19 European personal identity, social-security and
  tax numbers beside their own label: `ES_DNI`, `ES_NIE`, `IT_CODICE_FISCALE`, `FI_HETU`, `CH_AHV`,
  `PL_PESEL`, `DE_STEUER_ID`, `FR_NIR`, `SE_PERSONNUMMER`, `NL_BSN`, `HR_OIB`, `DK_CPR`, `GB_NINO`,
  `BE_NRN`, `NO_FNR`, `TR_KIMLIK`, `BG_EGN`, `RO_CNP` and `EE_ISIKUKOOD`. A value with a valid check digit is
  HIGH; a labelled value whose check digit fails is LOW (`checksum_valid=false`); `DK_CPR` and `GB_NINO` have
  no check digit and stay MEDIUM (70). Every strategy redacts them, and a synthetic replacement fails the
  scheme's shape so a redacted copy never re-detects
  ([#1115](https://github.com/awslabs/ferret-scan/issues/1115)). ⚠ Labelled European IDs that were
  unreported (or read as PHONE, SSN or CREDIT_CARD) now also produce a `NATIONAL_ID` finding, so a hook
  that gates on HIGH can newly fail; `--checks` without `NATIONAL_ID`, or a suppression rule, opts out. The
  existing findings of other checks do not change.
