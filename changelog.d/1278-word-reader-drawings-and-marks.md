### 🐛 Bug Fixes

- **Word reader:** a Word document is now read the way Word shows it. (1) The position and size
  numbers of a floating picture or text box (`wp:posOffset`, `wp14:pctWidth`, `wp14:pctHeight`, the
  alignment words, the link details of an embedded object) are no longer read as text. They stood
  in front of the first word of the paragraph the drawing was anchored in, so an SSN, a card number
  or an address that started or ended the paragraph was not reported (the hook's arguments exited 0
  where the same paragraph with the picture inline exits 1), and the numbers themselves were reported
  as cards or phone numbers, which made the redaction of the document refuse. Only the text
  elements are read (`w:t`, `w:delText`, the field instructions, and the text of equations and
  shapes), and a space stands where a drawing, a picture or an embedded object stood
  ([#1278](https://github.com/awslabs/ferret-scan/issues/1278)). (2) A spelling or grammar mark
  (`w:proofErr`), a raised or lowered run (`w:position`), an editable range, a content control's
  placeholder and a positional tab no longer end the line: only `w:p` is a paragraph, and `w:ptab`
  is a tab. A surname that Word flagged as misspelled is read with its first name again, and an SSN
  whose label was flagged is HIGH instead of MEDIUM
  ([#1279](https://github.com/awslabs/ferret-scan/issues/1279)). On 1,548 public Word documents: 41
  findings are lost in 26 files (33 of them numbers of drawings, 8 names and one date), 19 are added
  in 5 files, 5 move to a higher band, and 22 of the 34 files whose redaction was refused with "still
  present in the document's own parts" now get a copy; the 1,408 copies that were written before are
  the same bytes, and 5 differ because their findings changed. The public corpus changes in one
  finding, which is on another line.
  ⚠ Findings in Word documents with paragraph properties or drawings move to another line (622
  findings in 82 files of the sample), so their suppression rules no longer match once: regenerate
  them (677 of the sample's 7,185 rules, in 101 files). ⚠ A document whose body holds only drawings
  is now listed as "no body text" (74 more files of the sample), which `--fail-on-incomplete` turns
  into exit 3. ⚠ A value that Word split across a drawing, a tab or a spelling mark is now reported
  and, in a redaction, refused with the words of a value across a run boundary until it is written
  in one run: the copy is not written, as for any such value.
