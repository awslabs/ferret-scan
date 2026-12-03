### 🐛 Bug Fixes

- A date inside a dotted-quad number and a number inside an ARN are no longer reported a second time
  as another type (#1093). Three groups of `12.19.85.4` or `10.20.30.1994` were reported as
  `DATE_OF_BIRTH`; the account id, resource id or bucket part of `arn:aws:iam::123456789012:role/x`
  was reported as `US_BANK_ACCOUNT`, `DATE_OF_BIRTH`, `VIN`, `NPI`, `SSN` or `RECOVERY_CODES`. The
  address or the ARN is still reported once, and a bare date or a bare account number on its own is
  unchanged. The check is shape-based, so it holds with the `ipaddress` and `cloudresources` checks
  disabled. On the private test corpus (82,135 findings, scanned with `main` at 109bf13f) these were
  2,936 findings that sat inside another finding on the same line: 2,640 `DATE_OF_BIRTH` in an
  address, 222 `US_BANK_ACCOUNT`, 28 `DATE_OF_BIRTH`, 25 `VIN`, 13 `NPI`, 6 `SSN` and 2
  `RECOVERY_CODES` in an ARN.
