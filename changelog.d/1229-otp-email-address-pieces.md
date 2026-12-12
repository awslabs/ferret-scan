### 🐛 Bug Fixes

- **otp (recovery codes):** a hyphenated piece of an e-mail address is no longer reported as
  `RECOVERY_CODES` ([#1229](https://github.com/awslabs/ferret-scan/issues/1229)). On a line that names
  backup, recovery, emergency, 2fa or mfa, the local part and a domain label of one address each
  matched the recovery-code pattern when they held a digit or were upper case, and both were reported
  next to the address. The address is still reported once, by the `EMAIL` check, at its own
  confidence, and a code written next to an address is unchanged. The check reads the bytes of the
  line (a local part, one `@` and a dotted domain), so `--checks OTP` alone gives the same answer. On
  the issue's five-line reproduction this removes the 6 pieces (all LOW) and keeps the 6 e-mail
  findings. On the private test corpus (77,471 findings, scanned with `main` at f8edf75b) it removes
  150 findings, 113 LOW, 34 MEDIUM and 3 HIGH, and changes no other: all 150 are the tag of a plus
  address, such as `abc12-reports` in `name+abc12-reports@…`. The Go source tree (11,339 files)
  reports the same 727 findings before and after.
  ⚠ The pre-commit hook stops blocking a line whose address pieces were its only HIGH findings. When
  the local part and the first domain label are each three groups of four letters, on a line that
  names MFA, two-factor and a recovery code, both pieces scored 100 HIGH while the address scored 53
  LOW, and the hook exited 1; it now reports the address alone and exits 0. With `format_preserving`
  redaction the domain label such a piece covered is no longer masked, as no other address's label is,
  and under `--checks OTP` alone the address is left as it was, since an address is the `EMAIL` check's.
  A code written inside the bytes the `EMAIL` check reads as one address, joined to it by `+`,
  `%20`, `.` or `-` (as where a query string writes spaces as `+`), is reported as part of that
  address and no longer as a recovery code, so a run with `--checks OTP` alone neither reports nor
  redacts it.
