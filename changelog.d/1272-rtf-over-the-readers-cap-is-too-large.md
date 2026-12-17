### 🐛 Bug Fixes

- **rtf:** a well-formed RTF file over the reader's own cap of 64 MiB is now listed as `file too large
  to scan`, with the line `RTF over 64 MiB is not read, so file content was NOT scanned`, and not as
  `cannot parse` with `contents do not match the .rtf format`. A 67,108,865-byte file is the case
  measured. The file is still not scanned, still counted as not examined, and `--fail-on-incomplete`
  still exits 3 ([#1272](https://github.com/awslabs/ferret-scan/issues/1272)).
