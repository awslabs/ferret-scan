### 🐛 Bug Fixes

- **video (location):** a `.mov` or `.mp4` that carries its location in the Apple key
  `com.apple.quicktime.location.ISO6709` reported two `GPS` findings at 100 on some files: the
  coordinate and the text `Apple QuickTime Location`, a label the extractor wrote itself and the
  METADATA validator reported as a location. Whether it appeared depended on the size and box order
  of the file (2 of 4 files built from the same tags). The extractor no longer writes the label, the
  validator no longer lists `gps_source` among the sensitive video fields, and the location key is
  now marked decoded like every other key of the table, so the raw text scrape never answers it
  again. The coordinate is reported once on all four files
  ([#1159](https://github.com/awslabs/ferret-scan/issues/1159)).
