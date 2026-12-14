### 🐛 Bug Fixes

- **social media (help):** the configuration block that `ferret-scan --help SOCIAL_MEDIA` prints now
  loads and detects. Copied into a file, the old block failed to load (`yaml: line 5: found unknown
  escape character`: 19 of its values held a single backslash), and with that repaired its nine
  `<platform>_patterns` keys were each ignored as an unknown config key, so it found nothing. The new
  block lists each platform under `platform_patterns`, the key the validator reads: `--check-config`
  says `config check: OK`, and on 88 lines holding 30 synthetic profile URLs of the nine platforms it
  lists, each URL is reported once, as its platform. It leaves out what reports one URL twice: a
  second pattern for the URL without its protocol
  ([#1227](https://github.com/awslabs/ferret-scan/issues/1227)), a second Facebook pattern for
  `profile.php?id=` URLs, and the bare `@handle` pattern, which also claimed the `@name` of every
  YouTube and TikTok profile URL. Its Instagram and TikTok patterns no longer require a trailing
  slash, and it no longer sets keyword lists, which replace the built-in ones. The help no longer says
  that the validator has sensible defaults and works without configuration: it ships no patterns and
  reports nothing without them. Under `--debug`, the example that printed `linkedin_patterns:` and its
  siblings under `platform_patterns` (it loads, but no platform keyword then applies) is replaced by a
  pointer to `--help SOCIAL_MEDIA` and `--check-config`. No finding, confidence or suppression hash
  changes ([#1226](https://github.com/awslabs/ferret-scan/issues/1226)).
