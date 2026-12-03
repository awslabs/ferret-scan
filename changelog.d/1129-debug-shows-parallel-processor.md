### 🐛 Bug Fixes

- `--debug`, `FERRET_DEBUG`, `defaults.debug` and a profile's `debug` now include the parallel processor and worker pool in the debug output: one `parallel_processor` / `process_files` record per run, one `worker_pool` / `process_job` record per file, and a `parallel_processor` / `file_processing` `success:false` record for a file that could not be processed. On a 3-file scan `--debug` goes from 36 to 40 JSON records. Records carry counts, durations and paths only, never a matched value. Runs without debug are unchanged and still write nothing. (#1129)
- The observer's writer is now safe for concurrent workers, and a `nil` writer is treated as `io.Discard` instead of risking a nil dereference at debug level. (#1129)
