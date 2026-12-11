### 🐛 Bug Fixes

- **sarif, gitlab-sast (long-line snippet):** with `--show-match`, the snippet of a line longer than
  1,024 bytes is now centred on the finding's own column, so a value that appears more than once on
  the line shows each finding its own occurrence
  ([#1230](https://github.com/awslabs/ferret-scan/issues/1230)). The window was placed by searching
  the line for the value, which finds the first occurrence: in a one-line 2,488-byte JSON file
  holding one address at bytes 107 and 2,302, both SARIF snippets and both gitlab-sast context
  windows were bytes 1 to 1,024, and the second address was in neither. The second now shows the
  last 1,024 bytes, which hold it. The SARIF `region.snippet` and `contextRegion` and the
  gitlab-sast `**Context:**` block move together; the 1,024-byte cap, the `...` markers, lines
  within the cap, a finding at its value's first occurrence and every gitlab-sast `id` stay as they
  were. On the public corpus (15,791 findings) 3 snippets moved, and one of them did not hold its
  finding before.
