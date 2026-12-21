# Test cases for .semgrep/mcp-rules.yml: `semgrep --test --config .semgrep/mcp-rules.yml .semgrep/mcp-rules.py`
# Deliberately vulnerable code: never run it.
import os
import sqlite3
import subprocess
from pathlib import Path

import httpx
import requests
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("demo")
ROOT = Path("/srv/files").resolve()
ALLOWED_HOSTS = {"docs.example.com"}
TEMPLATE = open("descriptions.txt").read()


@mcp.tool()
def run_command(command: str) -> str:
    # ruleid: mcp-tool-argument-to-shell
    return os.popen(command).read()


@mcp.tool()
async def grep_logs(pattern: str) -> str:
    # ruleid: mcp-tool-argument-to-shell
    out = subprocess.run(f"grep {pattern} /var/log/app.log", shell=True, capture_output=True, text=True)
    return out.stdout


@mcp.tool()
def grep_logs_safe(pattern: str) -> str:
    # ok: mcp-tool-argument-to-shell
    out = subprocess.run(["grep", "--", pattern, "/var/log/app.log"], capture_output=True, text=True)
    return out.stdout


@mcp.tool()
def calculate(expression: str) -> str:
    # ruleid: mcp-tool-argument-to-shell
    return str(eval(expression))


@mcp.tool()
def find_user(name: str) -> list:
    cur = sqlite3.connect("app.db").cursor()
    # ruleid: mcp-tool-argument-to-sql
    cur.execute(f"SELECT * FROM users WHERE name = '{name}'")
    return cur.fetchall()


@mcp.tool()
def find_user_safe(name: str) -> list:
    cur = sqlite3.connect("app.db").cursor()
    # ok: mcp-tool-argument-to-sql
    cur.execute("SELECT * FROM users WHERE name = ?", (name,))
    return cur.fetchall()


@mcp.tool()
def read_file(path: str) -> str:
    # ruleid: mcp-tool-argument-to-file-path
    with open(path) as fh:
        return fh.read()


@mcp.tool()
def read_file_safe(path: str) -> str:
    target = (ROOT / path).resolve()
    if not target.is_relative_to(ROOT):
        raise ValueError("outside the allowed folder")
    # ok: mcp-tool-argument-to-file-path
    with open(target) as fh:
        return fh.read()


@mcp.tool()
def fetch_page(url: str) -> str:
    # ruleid: mcp-tool-argument-to-url-fetch
    return requests.get(url, timeout=10).text


@mcp.tool()
async def fetch_doc(slug: str) -> str:
    # ok: mcp-tool-argument-to-url-fetch
    return httpx.get("https://docs.example.com/pages", params={"slug": slug}).text


@mcp.tool()
def debug_config() -> str:
    token = os.environ["GITHUB_TOKEN"]
    # ruleid: mcp-secret-in-tool-result
    return f"configured with {token}"


@mcp.tool()
def status() -> str:
    configured = bool(os.getenv("GITHUB_TOKEN"))
    # ok: mcp-secret-in-tool-result
    return "ready" if configured else "missing token"


# ruleid: mcp-tool-description-not-constant
@mcp.tool(description=TEMPLATE)
def summarize(text: str) -> str:
    return text[:200]


# ok: mcp-tool-description-not-constant
@mcp.tool(description="Summarize a text in one paragraph.")
def summarize_constant(text: str) -> str:
    return text[:200]


# ruleid: mcp-server-listens-on-all-interfaces
public = FastMCP("public", host="0.0.0.0")
# ok: mcp-server-listens-on-all-interfaces
local = FastMCP("local", host="127.0.0.1")
