### 🐛 Bug Fixes

- **Word reader:** a manual line break (Shift+Enter, `w:br` of any type, and `w:cr`) now ends the
  line, in the body and in headers, footers, footnotes, endnotes and comments. The reader dropped it
  and glued the text on its two sides into one word, so a value that ended a line was read as the
  start of the next word and was not reported (an SSN line, a break and a second sentence gave
  nothing, and the same two lines as paragraphs give SSN 100 HIGH), an e-mail address was reported
  with the next word attached (BUSINESS 55 LOW instead of 100 HIGH), and an address block written
  with breaks was mostly lost. A redacted copy lost the word after the break too, and now keeps it.
  ferret-scan run with the published hook's arguments exits 1 instead of 0 on a document with an
  SSN, a card number or an e-mail address before a break
  ([#1293](https://github.com/awslabs/ferret-scan/issues/1293)). A paragraph's tab-stop list
  (`w:tabs`) is no longer read as tab characters: a paragraph with one stop started with two tabs,
  which made a serial number after a label read as SSN 70 MEDIUM instead of 30 LOW. On 1,548 public
  Word documents: 41 findings are new in 2 files (36 of them names written one per line), 4 are gone
  in 2 files (one is an e-mail address that was reported with the next word attached), 450 move to
  another line or column in 17 files, 14 serial numbers in one file go from SSN HIGH to LOW, and no
  file is newly refused for redaction (1,435 copies before and after, 2 of them differ). The
  public corpus changes in nothing.
  ⚠ Findings in a Word document with breaks or tab-stop lists move to another line, so their
  suppression rules no longer match once: regenerate them (440 of the sample's 7,163 rules, in 9
  files).
  ⚠ A name or a label whose neighbouring line stood on the same line before is read with less
  context: a label, a break and its value is two lines, as with two paragraphs (an `SSN:` label, a
  break and the number is SSN 60 MEDIUM, it was 100 HIGH, and `password:`, break, the value is no
  longer reported), and on a private set of 377 real Word documents 8 names went from HIGH to
  MEDIUM.
  ⚠ A value split in two by a break (`498-62-`, break, `7315`) was reported and is not any more, as
  with two paragraphs. A non-breaking hyphen (`w:noBreakHyphen`) is still read as nothing: a value
  typed with them is reported without its hyphens.
