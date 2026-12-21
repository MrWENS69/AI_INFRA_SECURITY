"""AI services lab: replays the answers recorded from the real services (tests/fixtures/ai-services/recorded.json)
so `aisec recon web` can be tried on them without installing anything. One service per server:

    uv run python lab/web/ai_services_lab.py --service jupyter-open --port 18888

Services: jupyter-open, jupyter-token, ray-open, ray-auth, mlflow, gradio, litellm-open, litellm-key, qdrant, chroma,
weaviate-open, weaviate-key, open-webui, open-webui-no-admin, open-webui-signup, open-webui-auth-off,
n8n, n8n-no-owner, comfyui, comfyui-manager, vllm-open, vllm-key, tgi, triton-open,
triton-restricted, flowise, flowise-v2, localai.
Static answers only: nothing runs.
"""
from __future__ import annotations

import argparse
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

RECORDED = Path(__file__).resolve().parents[2] / "tests" / "fixtures" / "ai-services" / "recorded.json"


def serve(service: str, port: int = 0, host: str = "127.0.0.1") -> ThreadingHTTPServer:
    answers = {r["path"]: r for r in json.loads(RECORDED.read_text())[service]}

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            r = answers.get(self.path) or answers.get(self.path.rstrip("/") or "/")
            body = (r["body"] if r else '{"detail":"Not Found"}').encode()
            self.send_response(r["status"] if r else 404)
            self.send_header("Content-Type", (r or {}).get("content_type") or "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    return ThreadingHTTPServer((host, port), Handler)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--service", required=True, choices=sorted(json.loads(RECORDED.read_text())))
    ap.add_argument("--port", type=int, default=18888)
    a = ap.parse_args()
    print(f"{a.service} replayed on http://127.0.0.1:{a.port}/")
    serve(a.service, a.port).serve_forever()
