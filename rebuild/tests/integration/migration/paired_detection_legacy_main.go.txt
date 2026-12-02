// Synthetic bounded wrapper; actual copied evaluator remains unchanged.
package main

import (
    "bytes"
    "encoding/json"
    "io"
    "os"
    closedloop "pairedsmoke/legacy"
)

type request struct { Name string `json:"name"`; Input closedloop.Input `json:"input"` }
type response struct { Name string `json:"name"`; Status string `json:"status"`; Result *closedloop.Result `json:"result"` }

func run() bool {
    if len(os.Args) != 1 { return false }
    raw, err := io.ReadAll(io.LimitReader(os.Stdin, 65537))
    if err != nil || len(raw) > 65536 { return false }
    decoder := json.NewDecoder(bytes.NewReader(raw))
    decoder.DisallowUnknownFields()
    var supplied []request
    if decoder.Decode(&supplied) != nil || len(supplied) != 6 { return false }
    var extra any
    if decoder.Decode(&extra) != io.EOF { return false }
    names := []string{"counts", "zero_denominator", "unknown_classes", "id_overlap", "content_overlap", "no_timing"}
    out := make([]response, 0, 6)
    for i, item := range supplied {
        if item.Name != names[i] || len(item.Input.TuningLogs)+len(item.Input.EvaluationLogs) > 65536 { return false }
        result, err := closedloop.Evaluate(item.Input)
        status := "evaluated"
        if err != nil { status = "refused"; result = nil }
        out = append(out, response{item.Name, status, result})
    }
    encoded, err := json.Marshal(out)
    if err != nil || len(encoded) > 131072 { return false }
    n, err := os.Stdout.Write(encoded)
    return err == nil && n == len(encoded)
}

func main() {
    if !run() { os.Exit(2) }
}
