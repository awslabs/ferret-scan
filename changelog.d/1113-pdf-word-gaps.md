### 🐛 Bug Fixes

- **pdf (text):** a PDF that sets the gaps between its words as moves of the pen, as TeX and many
  other typesetters do, now extracts those gaps as spaces and its line moves as newlines, so the
  values on its pages are found ([#1113](https://github.com/awslabs/ferret-scan/issues/1113)). The
  text used to come out as one run of words with no space between them: the issue's page of five
  values set that way reported nothing, and exited 0 with `--enable-redaction` and
  `--fail-on-incomplete`, where the same page with spaces reports 6 findings. It now reports the
  same 6 and exits 3. A gap of 0.15 em or more inside a `TJ` array becomes one space, and a move to
  a new line (`Td`, `TD`, `T*`, `'`, `"`, or a `Tm` off the current line) one newline. A separator
  is added only where the page's own text has no white space, and the text keeps the order the page
  draws it in. Of the 61 public corpus PDFs, 17 extract differently: three TeX documents, two of
  which came out with under 1% white space and now have 15% and 17%, and 12 Acrobat Distiller or
  Adobe PDF Library files whose table cells and line ends ran together, among others. LibreOffice,
  OpenOffice, Microsoft Office, Chrome, Quartz and TCPDF files extract byte for byte as before, and
  across 560 PDFs (that corpus, pdfcpu's test files and six others) 50 extract differently. The 61
  report 685 findings instead of 610: 122 are new (55 HIGH, 27 of them trademark lines now matched
  without the word glued in front) and 47 are gone, each a false match of glued text, such as an SSN
  read across two years of a table, or the glued form of a value now reported on its own. Not in
  this release: a word placed on the same line by its own position move still runs into the next one
  (it needs the font's letter widths), and a page extracted without word separation is not yet
  disclosed.
  ⚠ A PDF whose text changes can report findings it did not report before, and a finding never
  reported before can trip a gate on findings. On the 61 public PDFs the published pre-commit hook
  and a hook that runs the `SSN` check stop blocking one file (that false SSN), a hook that runs the
  `PERSON_NAME` check newly blocks two and one that runs the `EMAIL` check one. A suppression rule
  written for a finding in such a PDF stops matching, because a rule's hash covers the finding's
  line number, its line and the text around it, and the finding is reported again. The run names
  those rules in its note that enabled rules `matched no finding`, and counts them in
  `stats.suppression_rules_unmatched`; `--generate-suppressions` re-anchors the ones whose finding
  only moved (42 of the 51 rules of one affected public PDF).
