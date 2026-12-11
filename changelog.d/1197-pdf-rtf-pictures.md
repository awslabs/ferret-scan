### 🚀 Features

- **pdf (pictures):** a JPEG picture a PDF stores as an image XObject (`/Filter /DCTDecode` alone) is
  now read as an embedded part, under the Office reader's limits (50 MB per picture, 4,096
  pictures, the 200 MB budgets), and its findings are attributed `file.pdf -> page1-Im1.jpg`, the
  page it is first drawn on and its resource name
  ([#1197](https://github.com/awslabs/ferret-scan/issues/1197)). Nothing read the pictures: the same
  geotagged JPEG reported `GPS 100` on its own and inside a `.docx`, and nothing inside a `.pdf`,
  with no note. A picture a limit keeps out is disclosed only when it holds an Exif, XMP or IPTC
  block. A JPEG behind a second filter, a JPEG 2000 stream and an inline image are not read. There is
  no PDF redactor, so a finding in a picture is left in cleartext as every PDF finding is; it is not
  counted under `VALUES LEFT IN CLEARTEXT`, which counts the findings attributed to the file itself.
  ⚠ A PDF that holds pictures can newly report image metadata findings (the public corpus: 1 more
  finding, in 1 of its 61 PDFs), and a finding that was never reported before can now trip a gate on
  findings.
- **rtf (pictures):** the bytes of a picture stored with `\bin` no longer reach the prose. Inside the
  skipped `\pict` they were read one by one, so a `}` among them closed the group and the rest of the
  picture was scanned as text: an SSN shape in a picture's bytes was reported as an SSN of the
  document. A `\bin` length past the end of the file is disclosed as `coverage cut short`; a length
  near the integer limit overflowed and the file read as `cannot parse`, its body unreported. The
  pictures themselves are not read yet: an RTF picture has no path to the image reader.
