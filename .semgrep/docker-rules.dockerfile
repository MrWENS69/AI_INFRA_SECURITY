# Test cases for .semgrep/docker-rules.yml (semgrep --test). Never built.
FROM python:3.12-slim

# ruleid: docker-ai-key-in-image
ENV OPENAI_API_KEY=sk-test-placeholder
# ruleid: docker-ai-key-in-image
ENV HF_TOKEN hf_placeholder_value
# ruleid: docker-ai-key-in-image
ARG ANTHROPIC_API_KEY=placeholder
# ok: docker-ai-key-in-image
ENV OPENAI_API_KEY=${OPENAI_API_KEY}
# ok: docker-ai-key-in-image
ENV OPENAI_BASE_URL=https://api.example.com/v1
# ruleid: docker-ai-key-build-arg
ARG HF_TOKEN
# ok: docker-ai-key-build-arg
ARG MODEL_NAME

# ruleid: docker-ai-model-download-unpinned
RUN huggingface-cli download meta-llama/Llama-3.1-8B --local-dir /models
# ok: docker-ai-model-download-unpinned
RUN huggingface-cli download meta-llama/Llama-3.1-8B --revision 0123456789abcdef0123456789abcdef01234567 --local-dir /models
# ruleid: docker-ai-model-download-unpinned
RUN hf download org/model

# ruleid: docker-ai-trust-remote-code
CMD ["vllm", "serve", "org/model", "--trust-remote-code"]
# ok: docker-ai-trust-remote-code
CMD ["vllm", "serve", "org/model", "--trust-remote-code", "--revision", "0123456789abcdef0123456789abcdef01234567"]
