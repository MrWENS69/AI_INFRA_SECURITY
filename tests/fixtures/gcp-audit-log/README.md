# Google Cloud Audit Logs, Vertex AI

No entry here was written from memory.

- `published-stream-raw-predict.json`: the Data Access entry of a real call to a model on Vertex AI, as shown in a
  published article (dev.classmethod.jp, "claude-code-vertex-ai-audit-log", read in December 2026). The article masks
  the project, the identity, the address and the ids: they are written here as `example-project`,
  `developer@example.com` and a documentation address (198.51.100.0/24). Nothing else is changed.

The tests build the other cases from this entry by changing the method, the identity, the location, the time and the
status. The names of the methods are the ones of Google's client library (google-cloud-aiplatform 2.13.0); two
other published entries show the same form for `PredictionService.GenerateContent` and
`PredictionService.CountTokens`. No entry of a model deployed, of a changed setting or of a refused call was found: these
cases have the documented shape, they are not entries of a project. No live project was available.
