# CloudTrail records for Amazon Bedrock

No record here was written from memory.

- `aws-examples.json`: the three example records of AWS's page "Monitor Amazon Bedrock API calls using CloudTrail"
  (`InvokeModel`, `ApplyGuardrail` with a guardrail that intervened, and the stream-completion event of a
  `ConverseStream` call), in the `{"Records": [...]}` form of a log file. Changed: the two example account numbers of
  that page are written 123456789012, the example access key id is the marker `__ACCESS_KEY_ID__` (the tests put
  AWS's documented example back at run time, so that no key-shaped text is in the repository), and a trailing space
  in one event id is removed.
- `llmjacking-probe.json`: the CloudTrail record published by Sysdig in its analysis of the use of stolen cloud keys
  to run models ("LLMjacking"): `InvokeModel` refused with `ValidationException`, `max_tokens_to_sample: range:
  1..1,000,000`. The article redacts the identity, the account, the key and the time: they are filled with
  documentation placeholders (an IAM user named `build-bot`, account 123456789012, a time). Its source address, a
  public one, is replaced by a documentation address (RFC 5737). Every other field is as published.

The tests build the longer sequences (a history of several days, then a change) from these records, by changing
the time, the identity, the region and the error: they are records in the documented shape, not records of an
account. No live AWS account was available to verify the reader on its own logs.
