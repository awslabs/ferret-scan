### 🐛 Bug Fixes

- **secrets (a key in hex or in base32 is a generated value):** a key written in hex or in upper-case
  base32 keeps the reading it had in v2.9.1 in the places where the new check for values that are not
  a credential asks whether a value looks generated: handed to a command inside a substitution
  (`TOKEN="$(unwrap --key 70065cf3...)"`, `"$(oathtool --totp -b NFPGXEWC...)"`), written as a
  literal inside a template action, in a query fragment, and as a segment of a rooted path
  ([#1303](https://github.com/awslabs/ferret-scan/issues/1303)). The check answered that question by
  counting the places where a letter meets a digit or a capital, and a key in hex or in base32 has
  few of them: it read one random 32-character hex key in four and two random 16-character base32
  seeds in three as names, and those would no longer have been reported. A run of 20 hex digits in
  one case, or of 16 base32 characters in upper case, with a letter and a digit in it and not
  written in alphabet order, now looks generated whatever the order of its characters. With 200
  random keys of each kind in each of ten such places, every hex key of 20 to 64 characters is
  reported, as in v2.9.1, and 190 to 200 of the base32 seeds of 16 to 32 characters (the others
  hold no digit). On 9,680 real files (the 7,188 configuration files, scripts and Dockerfiles of
  the entry for #1303 and two document corpora) this changes no finding.
  ⚠ In those places v2.9.1 reported every value, and these are no longer reported: a hex key
  shorter than 20 digits whose letters and digits meet at few places (about one in four of 16
  digits), a base32 seed with no digit (one in 28 of 16 characters), a seed or key in lower-case
  letters and digits that is not hex (two base32 seeds in three, one 20-character key in two), and a
  plain word handed to a command other than `echo` or `printf`. A key written out where a value
  goes (`API_KEY=70065cf3...`) is reported as before.
