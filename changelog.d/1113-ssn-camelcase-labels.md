### 🐛 Bug Fixes

- **ssn (camelCase labels):** an SSN label written as a camelCase, PascalCase or concatenated key now
  counts as its spaced spelling does: `socialSecurityNumber: 234-56-7801` reports 100 instead of 60,
  and `{"socialSecurityNumber": "234567801"}`, `employeeId 234567801`, `taxId 234567801` and
  `TAXID=234567801` report 100 instead of 50 (part F of
  [#1113](https://github.com/awslabs/ferret-scan/issues/1113)). The keywords that raise a finding are
  matched with the label matcher other validators already use for this (`kwmatch.ContainsLabel`), and
  such a key also counts the shorter keywords its spaced spelling contains. Keywords that lower a
  finding are unchanged, so `partNumber` lowers nothing, as before, and the key must be the whole
  label: `fakeSocialSecurityNumber`, `testSSN` and `employeeSsn` score as before. A value in a URL
  path under such a key is now reported, as it already was under the spaced label. Only `Confidence`
  changes: suppression rules written by `--generate-suppressions` keep matching, a legacy v1 rule
  (whose hash includes the confidence) stops matching and its finding is shown again, and a finding
  can move to HIGH under `--confidence` and `--fail-on`.
