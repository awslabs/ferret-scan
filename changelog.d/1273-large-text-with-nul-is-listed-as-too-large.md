### 🐛 Bug Fixes

- **coverage (a text file over the size limit with a NUL byte near its start):** such a file is now
  listed as `file too large to scan` and counted under `files_not_examined`, as the same file
  without the NUL byte already was ([#1273](https://github.com/awslabs/ferret-scan/issues/1273)).
  A text file over 100 MB with a NUL byte in its first 512 bytes was recorded as a skipped
  unsupported type with nothing said: `No files to process` in the text format, and exit 0 under
  `--fail-on-incomplete`. Measured on a 104,857,601-byte file with a NUL byte at byte 40 (under
  `.txt`, `.log` and no extension): exit 0 before, exit 3 after. The size refusal and the refusal of
  a small NUL-bearing text file now read one mapping from the sniff verdict to processable, refused
  or unsupported (`outcomeOfVerdict`), so the two cannot disagree again. Files over the limit that
  are not text (a ZIP archive, an executable) are still skipped with nothing said.
  ⚠ A run over a tree that holds such a file can now exit 3 under `--fail-on-incomplete` where it
  exited 0.
