# Amazon Bedrock model invocation logs

No record here was written from memory.

- `aws-example.json`: the example entry of AWS's page "Monitor model invocation using CloudWatch Logs and Amazon
  S3", as published (a `Converse` call whose bodies are shown empty).
- `incident-record.json`: the entry published by Sysdig in its analysis of the use of stolen cloud keys to run
  models ("LLMjacking"): an `InvokeModel` call with a `prompt` and its `completion`. The article redacts the time,
  the account and the identity: they are filled with documentation placeholders (account 123456789012, an IAM user
  named `build-bot`). Every other field is as published, the text of the answer included.

The tests build the other cases (a prompt injection, a tool result that carries one, a tool the model then calls,
a secret) from these two entries, with request bodies in the forms the Converse API reference and the page on
Anthropic's messages document. No live account was available to verify the reader on its own logs.
