### 🐛 Bug Fixes

- **otp:** a recovery code made only of hex characters or only of digits is now reported when an
  explicit `recovery code(s)` or `backup code(s)` label comes before it on its line. Until now every
  such block was skipped whatever the line said, so `Recovery codes: 7d3a0-f2c91 e84b6-1a5fd` and
  `Backup codes: 3819-2047 5562-9031` gave no finding and `--enable-redaction` wrote no copy, which left
  the codes in clear text. Each code is now a `RECOVERY_CODES` finding at 60 MEDIUM and is masked.
  A block whose groups are all a patterned run (`1234-5678`, `8765-4321`, `abcde-12345`), a block with
  no label before it, and UUIDs stay silent as before. ([#1245](https://github.com/awslabs/ferret-scan/issues/1245))
  ⚠ A run with the OTP check can now report, and a redaction can now mask, numbers that follow such a
  label and are not codes (`Recovery codes: none yet, see ticket 20240115-0042` gives a LOW finding at
  50). The published hook does not run the OTP check, so it is not affected.
