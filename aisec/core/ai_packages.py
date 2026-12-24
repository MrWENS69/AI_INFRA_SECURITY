"""The packages aisec counts as AI software: SDKs of model providers, agent frameworks, MCP, machine learning
frameworks, clients of vector databases, AI security tools. Used by the AI-BOM (which packages of a lockfile are AI
software) and by the advisories lookup (is a release known as malicious one of an AI package)."""
from __future__ import annotations

import re

# category -> exact names and name prefixes (PyPI names normalized as in PEP 503)
PYPI_AI = {
    "llm-sdk": ({"anthropic", "openai", "mistralai", "cohere", "google-generativeai", "google-genai", "groq", "together",
                 "replicate", "ollama", "litellm", "huggingface-hub", "google-cloud-aiplatform", "tiktoken",
                 "claude-agent-sdk"}, ()),
    "agent-framework": ({"langchain", "langgraph", "llama-index", "crewai", "pyautogen", "ag2", "semantic-kernel",
                         "haystack-ai", "dspy", "dspy-ai", "instructor", "pydantic-ai", "smolagents", "openai-agents"},
                        ("langchain-", "langgraph-", "llama-index-", "autogen-", "crewai-")),
    "mcp": ({"mcp", "fastmcp"}, ("mcp-server-",)),
    "ml-framework": ({"torch", "tensorflow", "keras", "jax", "transformers", "sentence-transformers", "diffusers",
                      "accelerate", "peft", "datasets", "safetensors", "tokenizers", "onnx", "onnxruntime",
                      "onnxruntime-gpu", "scikit-learn", "xgboost", "lightgbm", "stable-baselines3", "vllm",
                      "llama-cpp-python", "mlflow", "ray", "ultralytics"}, ()),
    "vector-db-client": ({"chromadb", "qdrant-client", "pymilvus", "weaviate-client", "pinecone", "pinecone-client",
                          "faiss-cpu", "faiss-gpu", "lancedb", "pgvector"}, ()),
    "ai-security": ({"garak", "pyrit", "guardrails-ai", "nemoguardrails", "llm-guard"}, ()),
}
NPM_AI = {
    "llm-sdk": ({"openai", "@google/generative-ai", "@google/genai", "@mistralai/mistralai", "cohere-ai", "ollama",
                 "groq-sdk", "@huggingface/inference", "ai"}, ("@anthropic-ai/", "@ai-sdk/")),
    "agent-framework": ({"langchain", "llamaindex", "@openai/agents"}, ("@langchain/", "@llamaindex/")),
    "mcp": (set(), ("@modelcontextprotocol/",)),
    "ml-framework": ({"onnxruntime-node", "onnxruntime-web", "@xenova/transformers", "@huggingface/transformers"},
                     ("@tensorflow/",)),
    "vector-db-client": ({"chromadb", "weaviate-client", "@zilliz/milvus2-sdk-node"}, ("@qdrant/", "@pinecone-database/")),
    "ai-security": ({"promptfoo"}, ()),
}


def normalize(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def ai_category(ecosystem: str, name: str) -> str | None:
    table, key = (PYPI_AI, normalize(name)) if ecosystem == "pypi" else (NPM_AI, name)
    for category, (exact, prefixes) in table.items():
        if key in exact or key.startswith(prefixes):
            return category
    return None
