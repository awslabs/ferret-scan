### 📚 Documentation

- **social media (help):** the allowlist example under `ferret-scan --help SOCIAL_MEDIA` is now one
  named handle, `(?i)(?:twitter|x)\.com/companybrand\b`, instead of `(?i)test.*social`. An
  allowlist pattern is matched against the whole line, so the old example also dropped unrelated
  profiles without a word: of 8 synthetic profile lines it dropped 4, two handles that contain both
  words and two that only sit between them on the line, and `--enable-redaction` left all 4 in
  cleartext. The new example drops only `twitter.com/companybrand` and `x.com/companybrand`
  ([#1117](https://github.com/awslabs/ferret-scan/issues/1117)).
