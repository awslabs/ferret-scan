### ⚡ Performance

- **otp, bankaccount, address (lowercase once):** OTP, BANK_ACCOUNT and PHYSICAL_ADDRESS lowercase a
  line once for all of their keyword tests instead of once per keyword. Measured CPU of a scan with
  only that check, on 1 MiB of mixed-case text with no candidate: 0.71 s to 0.36 s, 0.60 s to 0.36 s
  and 0.77 s to 0.58 s; with every check, 7.08 s to 6.25 s on that text and 9.26 s to 8.23 s on 1 MiB
  of this repository's documentation. A mixed-case line now costs 2, 4 and 1 allocations more than
  the same line in lowercase, down from 99, 86 and 61. No finding, confidence or suppression hash
  changes (part of [#1114](https://github.com/awslabs/ferret-scan/issues/1114)).
