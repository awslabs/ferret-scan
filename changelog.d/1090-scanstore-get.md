### 🔨 Internal

- **web:** `(*scanStore).get` lost its `missing` result, which no caller read (the export handler
  deliberately does not echo the id); it now returns the scans and whether every id resolved. No
  behaviour change ([#1090](https://github.com/awslabs/ferret-scan/issues/1090)).
