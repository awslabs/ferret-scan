### 🚀 Features

- **metadata:** `.heic`, `.heif` and `.avif` files are read. A HEIF container keeps its Exif block and its XMP
  packet as items listed in the `meta` box, so a HEIC photo (the iPhone's default format) was skipped as an
  unsupported type and its GPS, camera make and model, software and author were never reported. The same
  picture with the same EXIF block reported `GPS 100` as `.jpg` and nothing as `.heic`. The container is
  recognised by the brand in its `ftyp` box, not by the extension, so a HEIC saved as `.jpg` is read and a
  JPEG saved as `.heic` is still read as a JPEG. The Exif item goes through the decoder the JPEG path uses, so
  the finding text is the JPEG's; an XMP item is reported under the labels the JPEG path gives XMP. The image
  data is compressed HEVC or AV1, so none of the raw byte scans run inside a HEIF container: the item table is
  the only source. A meta box, item table or item that is truncated, over a size limit or uses a layout this
  reader does not implement is disclosed as `image metadata may be incomplete: ...` (coverage cut short, exit 3
  under `--fail-on-incomplete`); a HEIF file with no Exif and no XMP item is processed with no note.
  ⚠ Redaction is not added: `--enable-redaction` on a HEIC writes no copy and reports the value as left in
  cleartext with the cause `no redactor for this file type`, as it does for `.tiff` and `.webp`. A folder
  of iPhone photos that was skipped as `.heic × N` is now scanned, so a run can newly report GPS and device
  findings ([#1158](https://github.com/awslabs/ferret-scan/issues/1158)).
