### 🔨 Internal

- **office-text-extractor:** `(*ooxmlPackage).matching` lost its `suffix` parameter, which all
  ten callers passed as `".xml"`; the suffix is now fixed inside the function. No behaviour
  change ([#1090](https://github.com/awslabs/ferret-scan/issues/1090)).
