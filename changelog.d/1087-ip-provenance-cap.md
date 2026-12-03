### 🐛 Bug Fixes

- **intellectual property:** a copyright or confidentiality marker inside a document's software-provenance
  metadata field (PDF `Creator`/`Producer`, Office `Application`/`AppVersion`, image `Software`/`CreatorTool`),
  such as `Acme PDF Library 5.2.1 Copyright (c) 2026 Acme Inc`, no longer reads HIGH or MEDIUM.
  The `INTELLECTUAL_PROPERTY` finding is held at 55 (LOW) with `confidence_ceiling=55`; it is still reported and,
  where the format has a redactor, still redacted.
  The same sentence in body text is unchanged ([#1087](https://github.com/awslabs/ferret-scan/issues/1087)).
  ⚠ A vendor copyright line in a producer field drops from HIGH or MEDIUM to LOW, so a hook that gates on
  HIGH or MEDIUM stops failing on it.
