### 🐛 Bug Fixes

- **pdf (text):** the text reader now reads a page's content itself, with the streams of a
  `/Contents` array read as one stream, as the PDF standard defines them. A page that its producer
  divides between two streams inside an array, as some Adobe InDesign, Acrobat Distiller and
  QuarkXPress files are written, is now read with its text; the scan of a file with such a page did
  not finish. A string divided between two streams is read whole. Of 264 public PDFs (the 61 of the
  public corpus and 203 research papers) three papers have such a page and are now read, with
  11,250, 9,198 and 1,678 words; the other 261 extract byte for byte as before, and every check
  reports the same findings on the public corpus. The reader works to the limits listed in the
  extractor's README, among them 64 MiB of decoded content for one page, 32 MiB of text for one
  document, 4 MiB for one string and 524,288 values between two operators
  ([#1289](https://github.com/awslabs/ferret-scan/pull/1289)).
  ⚠ A page past one of these limits is reported as a page that could not be read, so
  `--fail-on-incomplete` exits 3 and none of its text is scanned as if it were complete, where a
  page that large was read before. None of the 264 public PDFs has one.
