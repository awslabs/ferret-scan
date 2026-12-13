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
  findings are lost in 26 files (33 of them numbers of drawings, 7 names and one date), 19 are added
  in 5 files, 5 move to a higher band, and 22 of the 34 files whose redaction was refused with "still
  present in the document's own parts" now get a copy; the 1,408 copies that were written before are
  the same bytes, and 5 differ because their findings changed. The public corpus changes in one
  finding, which is on another line.
  ⚠ Findings in Word documents with paragraph properties or drawings move to another line (622
  findings in 82 files of the sample), so their suppression rules no longer match once: regenerate
  them (677 of the sample's 7,185 rules, in 101 files). ⚠ A document whose body holds only a
  floating picture is now listed as "no body text" (74 more files of the sample): a plain scan
  still exits 0, `--fail-on-incomplete` exits 3 (it was 0), and the published hook's arguments
  still exit 0 and print the "not examined" note. ⚠ A name whose two words stand on the two sides
  of a drawing, an embedded object or a positional tab is now reported (it was not), and its
  redaction is refused with the words of a value across a boundary, as for a name across a tab.
  ⚠ A value with an inline picture inside it (`498-62-`, picture, `7315`) was reported and is not
  any more, because the picture now reads as a space; the hook's arguments go from exit 1 to 0 on
  that shape. Text that stood directly in a run outside `w:t`, and the tail of a picture's
  alternative text after a `>`, were read by accident and are not any more. A value split by a
  spelling mark is reported and its copy is written clean.
