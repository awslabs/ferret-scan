### 🐛 Bug Fixes

- **pdf (text):** a PDF that sets the gaps between its words as moves of the pen, as TeX and many
  other typesetters do, now extracts those gaps as spaces and its line moves as newlines, so the
  values on its pages are found ([#1113](https://github.com/awslabs/ferret-scan/issues/1113)). The
  text used to come out as one run of words with no space between them: the issue's page of five
  values set that way reported nothing, and exited 0 with `--enable-redaction` and
  `--fail-on-incomplete`, where the same page with spaces reports 6 findings. It now reports the
  same 6 and exits 3. A gap of 0.15 em or more inside a `TJ` array becomes one space. A run of text
  drawn higher or lower than the run before it by less than half the font size (a superscript, a
  footnote mark raised with a move or with `Ts`, a value drawn as a run of its own a little apart
  from its label) stays on the line, after one space; half the font size or more, another writing
  direction, and `T*`, `'` and `"` start a new line, after one newline. Runs at most 0.05 apart stay
  on one baseline with nothing between them; the 0.05 is in the page's text space units, not in em
  (0.05 em when the font size is set in the text matrix, 0.05 pt when it is set with the font). A
  separator is added only where the page's own text has no white space, and the text keeps the order
  the page draws it in. Of the 61 public corpus PDFs, 17 extract differently: three TeX documents,
  two of which came out with under 1% white space and now have 15% and 17%, and 12 Acrobat Distiller
  or Adobe PDF Library files whose table cells and line ends ran together, among others.
  LibreOffice, OpenOffice, Microsoft Office, Chrome, Quartz and TCPDF files extract byte for byte as
  before, and across 560 PDFs (that corpus, pdfcpu's test files and six others) 50 extract
  differently. The 61 report 691 findings instead of 610. Counted by file, type and matched text,
  129 are new (55 HIGH, 27 of them trademark lines now matched without the word glued in front) and
  48 are gone: false matches of glued text, such as an SSN read across two years of a table, glued
  forms of a value now reported on its own, and two false matches that are no longer reported. Not
  in this release: a word placed on exactly the same baseline by its own position move still runs
  into the next one (it needs the font's letter widths), and a page extracted without word
  separation is not yet disclosed.
  ⚠ A PDF whose text changes can report findings it did not report before, and a finding never
  reported before can trip a gate on findings. Run directly on the 61 public PDFs with the published
  hook's arguments (`--pre-commit-mode --profile precommit --respect-gitignore`) or with
  `--pre-commit-mode --checks SSN`, ferret-scan stops blocking one file (that false SSN); with
  `--pre-commit-mode --checks PERSON_NAME` it newly blocks two, and with
  `--pre-commit-mode --checks EMAIL` one. The hook as published does not pass `.pdf` files to the
  scanner, because its `files` pattern lists only source and text extensions
  ([#1256](https://github.com/awslabs/ferret-scan/issues/1256)), so a repository sees these changes
  only where its own pre-commit configuration passes PDFs to ferret-scan. A value that sat in a long
  glued line can now be on a line of its own, and a check that scores a finding by the words on its
  line then sees fewer of them: on the 61, one PERSON_NAME moves from HIGH to MEDIUM and two from
  MEDIUM to LOW. By design, a value drawn half the font size or more above or below its label is on
  the next line too, and a check that reads the label on the value's own line then scores it lower.
  On a page whose value is drawn 0.51 em above its label, or raised 0.6 em with `Ts`, the SSN used
  to be reported at confidence 100 and is now reported at 60, and ferret-scan run with the published
  hook's arguments exits 0 on it instead of 1. A suppression rule written for a finding in such a
  PDF stops matching, because a rule's hash covers the finding's line number, its line and the text
  around it, and the finding is reported again. The run names those rules in its note that enabled
  rules `matched no finding`, and counts them in `stats.suppression_rules_unmatched`;
  `--generate-suppressions` re-anchors the ones whose finding only moved (42 of the 51 rules of one
  affected public PDF).
