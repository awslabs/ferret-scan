# Observability Component

Operation telemetry for ferret-scan components. Components hold an `Observer`
(`interfaces.go`); `*StandardObserver` is the production implementation.

## Construction

```go
obs := observability.New(debug, os.Stderr)
```

- `debug == false`: the observer writes nothing.
- `debug == true`: every `StartTiming` / `LogOperation` call writes one JSON
  record per line, and `obs.Debug()` returns a `DebugObserver` for the
  step-by-step lines (`StartStep`, `LogDetail`, `LogMetric`) on the same writer.
- A `nil` writer is replaced by `io.Discard`; no level or constructor can panic
  on it. Writes are serialised, so one observer may be shared by goroutines.

## Levels

| Level | Output |
|---|---|
| `ObservabilityOff` | none |
| `ObservabilityMetrics` | none. It behaves exactly like Off and is kept only for the construction sites that still name it (#1129). There is no metrics sink. |
| `ObservabilityDebug` | JSON records, and step lines through `DebugObserver` |

## Record shape

```go
type StandardObservabilityData struct {
    Component     string                 `json:"component"`
    Operation     string                 `json:"operation"`
    RequestID     string                 `json:"request_id"`
    FilePath      string                 `json:"file_path,omitempty"`
    DurationMs    int64                  `json:"duration_ms,omitempty"`
    Success       bool                   `json:"success"`
    Error         string                 `json:"error,omitempty"`
    ContentLength int                    `json:"content_length,omitempty"`
    MatchCount    int                    `json:"match_count,omitempty"`
    Metadata      map[string]interface{} `json:"metadata,omitempty"`
}
```

## Usage

```go
done := obs.StartTiming("worker_pool", "process_job", filePath)
// ... work ...
done(true, map[string]interface{}{"matches": n})

obs.LogOperation(observability.StandardObservabilityData{
    Component: "parallel_processor", Operation: "file_processing",
    FilePath: filePath, Success: false, Error: err.Error(),
})
```

## Rules

- Records carry counts, IDs, durations and file paths. Never put a matched
  value, extracted text or any other file payload in a record or an `Error`.
- Write only through the observer, never `fmt.Print*`.
