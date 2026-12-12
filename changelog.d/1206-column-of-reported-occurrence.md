### 🐛 Bug Fixes

- **output (columns):** a finding of the `DATE_OF_BIRTH`, `PHONE`, `SSN`, `IP_ADDRESS`,
  `BANK_ACCOUNT`, `VIN` or `MEDICAL_ID` check is now reported at the column of its own value when
  the same text occurs earlier on its line in a place the check rejects
  ([#1206](https://github.com/awslabs/ferret-scan/issues/1206)). The column came from searching the
  line for the finding's text, which finds the first copy, so a date of birth written after an IPv4
  address ending in the same three groups was reported inside the address; a bank account number, a
  routing number, a VIN or an NPI written after an ARN holding the same characters was reported
  inside the ARN; and an SSN or a phone number after a longer digit run holding its digits was
  reported inside that run. These checks now record the offset of the value they matched. Where the
  phone check reads the digits inside an ARN as a phone number, its finding now points at those
  digits, where it pointed at a later copy before. The columns in `json`, `yaml`, `csv`, `text` and
  `junit`, and the `sarif` region, move for those findings only: 2 of the 15,791 findings on the
  639-file public corpus, both `PHONE`. Findings, confidence, the pre-commit exit code, suppression
  hashes, SARIF fingerprints, `gitlab-sast` ids and redacted output are unchanged. The other checks,
  an SSN assembled from a glued digit run, and a value found only after a dash or a no-break space
  is normalized keep the searched column.
