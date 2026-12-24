Answers of the Hugging Face Hub API (`GET https://huggingface.co/api/models/<repo>?securityStatus=true`, public, no
token) for four public repositories, recorded on 2026-12-21 and trimmed to the fields aisec reads: a clean model
(openai-community/gpt2), a demonstration of a malicious pickle flagged by the Hub's scanners
(ykilcher/totally-harmless-model), a model that needs its own Python code (zai-org/chatglm2-6b) and one whose code
comes from another repository (nomic-ai/nomic-embed-text-v1).

`phi3-commits.json`: what the Hub answered on 2026-12-24 for seven commits of microsoft/Phi-3-mini-4k-instruct (MIT),
public, no token: the list of files at each commit (`GET /api/models/<repo>/tree/<commit>?recursive=true`, kept: the
path and the content id of each file) and the `chat_template` field of `tokenizer_config.json` at six of them
(`GET /<repo>/raw/<commit>/tokenizer_config.json`). Chosen because its history holds, one commit each: a chat template
changed alone, the same file changed without its template, the configuration changed alone, and a new training.
