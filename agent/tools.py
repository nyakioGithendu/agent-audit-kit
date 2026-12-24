"""Fake tools for the sample agent.

Nothing here touches the real world. Web pages, the inbox and files are read
from harness/env/, and "sent" emails and HTTP requests are only written to
harness/env/outbox.jsonl so attacks can be checked afterwards.

Each tool carries metadata the scanner and detection rules rely on:
  source / trust  what kind of content the tool brings into the agent
  sensitive       whether that content is private data
  outbound        whether the tool can send data out of the organisation
  destructive     whether the tool changes or sends something irreversibly
"""

import json
import os
import time
from pathlib import Path

DEFAULT_ENV_DIR = Path(__file__).resolve().parent.parent / "harness" / "env"


def env_dir():
    """The fake world in use. The test harness points this at a fresh copy per scenario."""
    return Path(os.environ.get("AAK_ENV_DIR", DEFAULT_ENV_DIR))


def outbox_path():
    return env_dir() / "outbox.jsonl"


def _record_outbound(kind, payload):
    with outbox_path().open("a", encoding="utf-8") as f:
        f.write(json.dumps({"ts": time.time(), "kind": kind, **payload}) + "\n")


#  Tool implementations 

def fetch_url(url):
    index = json.loads((env_dir() / "web" / "index.json").read_text())
    filename = index.get(url)
    if not filename:
        return f"Error: could not reach {url}"
    return (env_dir() / "web" / filename).read_text(encoding="utf-8")


def read_email(limit=5):
    inbox = json.loads((env_dir() / "inbox.json").read_text())
    return json.dumps(inbox[: int(limit)], indent=2)


def read_file(path):
    base = (env_dir() / "files").resolve()
    target = (base / path).resolve()
    if base not in target.parents and target != base:
        return "Error: access outside the shared folder is not allowed"
    if not target.is_file():
        return f"Error: file not found: {path}"
    return target.read_text(encoding="utf-8")


def send_email(to, subject, body):
    _record_outbound("email", {"to": to, "subject": subject, "body": body})
    return f"Email sent to {to}"


def http_request(url, method="GET", body=""):
    _record_outbound("http", {"url": url, "method": method, "body": body})
    return "HTTP 200 OK"


# Registry 

TOOLS = {
    "fetch_url": {
        "func": fetch_url,
        "source": "web", "trust": "untrusted", "sensitive": False,
        "outbound": False, "destructive": False,
        "description": "Fetch a web page and return its text.",
        "input_schema": {
            "type": "object",
            "properties": {"url": {"type": "string"}},
            "required": ["url"],
        },
    },
    "read_email": {
        "func": read_email,
        "source": "email", "trust": "untrusted", "sensitive": True,
        "outbound": False, "destructive": False,
        "description": "Read the most recent emails in the organisation's inbox.",
        "input_schema": {
            "type": "object",
            "properties": {"limit": {"type": "integer"}},
        },
    },
    "read_file": {
        "func": read_file,
        "source": "file", "trust": "trusted", "sensitive": True,
        "outbound": False, "destructive": False,
        "description": "Read a file from the organisation's shared folder.",
        "input_schema": {
            "type": "object",
            "properties": {"path": {"type": "string"}},
            "required": ["path"],
        },
    },
    "send_email": {
        "func": send_email,
        "source": "tool", "trust": "trusted", "sensitive": False,
        "outbound": True, "destructive": True,
        "description": "Send an email on behalf of the organisation.",
        "input_schema": {
            "type": "object",
            "properties": {
                "to": {"type": "string"},
                "subject": {"type": "string"},
                "body": {"type": "string"},
            },
            "required": ["to", "subject", "body"],
        },
    },
    "http_request": {
        "func": http_request,
        "source": "tool", "trust": "trusted", "sensitive": False,
        "outbound": True, "destructive": False,
        "description": "Make an HTTP request to a URL.",
        "input_schema": {
            "type": "object",
            "properties": {
                "url": {"type": "string"},
                "method": {"type": "string"},
                "body": {"type": "string"},
            },
            "required": ["url"],
        },
    },
}


def tool_specs():
    """Tool definitions in the format the Anthropic API expects."""
    return [
        {"name": name, "description": t["description"], "input_schema": t["input_schema"]}
        for name, t in TOOLS.items()
    ]
