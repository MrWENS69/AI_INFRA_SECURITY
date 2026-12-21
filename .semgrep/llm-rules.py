# Test cases for .semgrep/llm-rules.yml (`semgrep --test --config .semgrep/llm-rules.yml .semgrep/llm-rules.py`).
# Deliberately vulnerable: never run this file.
import os
import sqlite3
import subprocess

import anthropic
import flask
from flask import Markup, render_template_string, request
from langchain.agents import load_tools
from langchain_community.tools import ShellTool
from langchain_core.messages import SystemMessage
from langchain_experimental.tools import PythonREPLTool
from openai import OpenAI

client = OpenAI()
claude = anthropic.Anthropic()


def answer_with_code():
    resp = client.chat.completions.create(model="gpt-5", messages=[{"role": "user", "content": "compute"}],
                                          max_tokens=200)
    code = resp.choices[0].message.content
    # ruleid: llm-output-to-code-execution
    eval(code)
    # ruleid: llm-output-to-code-execution
    exec(compile(code, "<llm>", "exec"))


def safe_parse():
    resp = client.chat.completions.create(model="gpt-5", messages=[], max_tokens=50)
    import json
    # ok: llm-output-to-code-execution
    return json.loads(resp.choices[0].message.content)


def run_suggested_command():
    msg = claude.messages.create(model="claude-opus-5-5", max_tokens=200, messages=[])
    command = msg.content[0].text
    # ruleid: llm-output-to-shell
    os.system(command)
    # ruleid: llm-output-to-shell
    subprocess.run(command, shell=True)
    # ruleid: llm-output-to-shell
    subprocess.check_output(command.split())
    # ok: llm-output-to-shell
    subprocess.run(["ls", "-l"])


def text_to_sql(question):
    resp = client.chat.completions.create(model="gpt-5", messages=[{"role": "user", "content": question}],
                                          max_tokens=300)
    sql = resp.choices[0].message.content
    cur = sqlite3.connect("shop.db").cursor()
    # ruleid: llm-output-to-sql
    cur.execute(sql)
    # ok: llm-output-to-sql
    cur.execute("SELECT name FROM products WHERE id = ?", (sql,))


def render_answer():
    msg = claude.messages.create(model="claude-opus-5-5", max_tokens=500, messages=[])
    text = msg.content[0].text
    # ruleid: llm-output-to-template
    page = render_template_string(text)
    # ruleid: llm-output-to-template
    html = Markup(text)
    return page, html


def agent_tools(llm):
    # ruleid: llm-agent-shell-or-repl-tool
    shell = ShellTool()
    # ruleid: llm-agent-shell-or-repl-tool
    repl = PythonREPLTool()
    # ruleid: llm-agent-shell-or-repl-tool
    tools = load_tools(["serpapi", "terminal"], llm=llm)
    # ok: llm-agent-shell-or-repl-tool
    safe_tools = load_tools(["serpapi", "wikipedia"], llm=llm)
    return shell, repl, tools, safe_tools


def dangerous_flags(llm, df, create_pandas_dataframe_agent, FAISS, embeddings):
    # ruleid: llm-dangerous-flag-enabled
    agent = create_pandas_dataframe_agent(llm, df, allow_dangerous_code=True)
    # ruleid: llm-dangerous-flag-enabled
    index = FAISS.load_local("index", embeddings, allow_dangerous_deserialization=True)
    # ok: llm-dangerous-flag-enabled
    other = create_pandas_dataframe_agent(llm, df)
    return agent, index, other


app = flask.Flask(__name__)


@app.route("/chat")
def chat():
    persona = request.args.get("persona")
    question = request.args.get("q")
    messages = [
        # ruleid: llm-user-input-in-system-prompt
        {"role": "system", "content": f"You are {persona}, a helpful shop assistant."},
        # ok: llm-user-input-in-system-prompt
        {"role": "user", "content": question},
    ]
    # ruleid: llm-call-without-max-tokens
    resp = client.chat.completions.create(model="gpt-5", messages=messages)
    # ruleid: llm-user-input-in-system-prompt
    claude.messages.create(model="claude-opus-5-5", max_tokens=100, system="Answer as " + persona, messages=[])
    # ruleid: llm-user-input-in-system-prompt
    SystemMessage(content=f"Tone: {persona}")
    # ok: llm-call-without-max-tokens
    client.chat.completions.create(model="gpt-5", messages=messages, max_completion_tokens=400)
    return resp.choices[0].message.content


# ---------------------------------------------------------------- model loading that runs code (#152)
import pickle  # noqa: E402

import joblib  # noqa: E402
import numpy as np  # noqa: E402
import torch  # noqa: E402
from huggingface_hub import hf_hub_download  # noqa: E402
from sentence_transformers import SentenceTransformer  # noqa: E402
from transformers import AutoModelForCausalLM, pipeline  # noqa: E402


def load_models(name):
    # ruleid: llm-trust-remote-code
    AutoModelForCausalLM.from_pretrained(name, trust_remote_code=True)
    # ruleid: llm-trust-remote-code
    pipeline("text-generation", model=name, trust_remote_code=True)
    # ruleid: llm-trust-remote-code
    SentenceTransformer(name, trust_remote_code=True, revision="main")
    # ok: llm-trust-remote-code
    AutoModelForCausalLM.from_pretrained(name, trust_remote_code=True, revision="0123456789abcdef0123456789abcdef01234567")
    # ok: llm-trust-remote-code
    AutoModelForCausalLM.from_pretrained(name)


def load_downloaded(repo):
    path = hf_hub_download(repo_id=repo, filename="model.pkl")
    with open(path, "rb") as fh:
        # ruleid: llm-downloaded-model-deserialized
        model = pickle.load(fh)
    # ruleid: llm-downloaded-model-deserialized
    clf = joblib.load(hf_hub_download(repo, "clf.joblib"))
    # ruleid: llm-downloaded-model-deserialized
    arr = np.load(hf_hub_download(repo, "x.npy"), allow_pickle=True)
    # ok: llm-downloaded-model-deserialized
    safe = np.load(hf_hub_download(repo, "y.npy"))
    # ok: llm-downloaded-model-deserialized
    local = pickle.load(open("cache.pkl", "rb"))
    return model, clf, arr, safe, local


def checkpoints(path):
    # ruleid: llm-torch-load-without-weights-only
    a = torch.load(path, weights_only=False)
    # ok: llm-torch-load-without-weights-only
    b = torch.load(path)
    # ok: llm-torch-load-without-weights-only
    c = torch.load(path, weights_only=True)
    return a, b, c
