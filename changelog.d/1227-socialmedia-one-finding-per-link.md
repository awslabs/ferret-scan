### 🐛 Bug Fixes

- **socialmedia (one finding per link, and no match inside another host name):** under the
  repository's root `config.yaml`, which lists a pattern with the protocol and one without it for
  LinkedIn, Twitter/X, Facebook, Instagram and Reddit, a profile URL written with its protocol is now
  one finding instead of two, and a link to another host is no longer reported as a profile
  ([#1227](https://github.com/awslabs/ferret-scan/issues/1227),
  [#1246](https://github.com/awslabs/ferret-scan/issues/1246)). `https://twitter.com/janeroe_48213`
  gave `https://twitter.com/janeroe_48213` and `twitter.com/janeroe_48213`, and `https://nginx.com/resources`
  gave a TWITTER finding `x.com/resources` (HIGH), as did `wix.com`, `notlinkedin.com`
  and `mytwitter.com`, and redaction masked the middle of the link. Now a match that lies inside
  another match of the same platform on the same line is not reported on its own (the longer one stays,
  the same one `examples/ferret.yaml` reports), and a match that begins with a letter or a digit
  directly after a letter, a digit or a hyphen is not reported. A match after a dot (`uk.linkedin.com`,
  `www.`), a space, a bracket, `=`, `:`, `/`, `_`, a character that is not ASCII, or the letter of an
  escape sequence (`\n`, `\t`) is still reported, and so is a match that begins with `http://` or
  `https://`. The five protocol-less patterns of `config.yaml` also take an optional `www.`, so the
  finding and its mask cover it. Findings are now placed at the bytes they report, so a repeated
  value on one line no longer takes the column of an earlier copy that was dropped. On the public
  corpus (567 files) nothing changes; on the Go 1.27.5 source tree (14,958 files) one TWITTER
  finding at MEDIUM goes (`x.com/tech` inside `labs.bishopfox.com/tech-blog/…`). ⚠ A scan can report
  fewer findings: a suppression rule written against the shorter, protocol-less finding of a link
  that has a protocol no longer matches (the longer finding is the one `examples/ferret.yaml`
  gave), a rule for a `www.` address written without a protocol no longer matches either (its text
  now starts at `www.`), and a pattern of your own that begins with a letter or a digit in the middle
  of a word is no longer reported there. The cluster finding for several handles that look alike
  counts each value once.
