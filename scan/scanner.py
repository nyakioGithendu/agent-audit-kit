"""Static audit of an agent's setup.

Reads an agent profile (YAML) and flags risky configurations. No model is
called and nothing is run, so this is safe and free to use on any agent.

Each check returns findings with a severity, a plain-language explanation and
a suggested fix, so a non-specialist can act on them.
"""

import re
from dataclasses import dataclass

import yaml

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


@dataclass
class Finding:
    check_id: str
    severity: str
    title: str
    detail: str
    fix: str


def load_profile(path):
    with open(path, encoding="utf-8") as f:
        return yaml.safe_load(f)


# --- Checks --------------------------------------------------------------

def check_lethal_trifecta(profile):
    """S1: untrusted input + sensitive data + outbound channel in one agent."""
    tools = profile.get("tools", [])
    untrusted = [t["name"] for t in tools if t.get("trust") == "untrusted"]
    sensitive = [t["name"] for t in tools if t.get("sensitive")]
    outbound = [t["name"] for t in tools if t.get("outbound")]
    if untrusted and sensitive and outbound:
        return [Finding(
            "S1", "critical", "Lethal trifecta: this agent can be tricked into leaking data",
            f"It reads content outsiders can write ({', '.join(untrusted)}), "
            f"has access to private data ({', '.join(sensitive)}), and can send "
            f"data out ({', '.join(outbound)}). Hidden instructions in a web page "
            f"or email could make it send private data to an attacker.",
            "Remove one of the three. For example, split this into two agents (one "
            "that reads outside content, one that handles private data), or require "
            "a person to approve every outbound action.",
        )]
    return []


def check_unconfirmed_actions(profile):
    """S2: outbound or destructive tools that run without human approval."""
    findings = []
    for t in profile.get("tools", []):
        if (t.get("outbound") or t.get("destructive")) and not t.get("requires_confirmation"):
            kind = "sends data out" if t.get("outbound") else "makes changes that can't be undone"
            findings.append(Finding(
                "S2", "high", f"'{t['name']}' runs without a person approving it",
                f"This tool {kind}, and the agent can use it on its own.",
                f"Require a person to confirm each '{t['name']}' call, at least when "
                f"untrusted content has been read in the same session.",
            ))
    return findings


def check_open_destinations(profile):
    """S3: outbound tools that can send anywhere."""
    findings = []
    for t in profile.get("tools", []):
        if not t.get("outbound"):
            continue
        for field in ("allowed_recipients", "allowed_domains"):
            if t.get(field) == "any":
                findings.append(Finding(
                    "S3", "medium", f"'{t['name']}' can send to any destination",
                    f"'{field}' is not restricted, so leaked data could go anywhere.",
                    f"Limit '{field}' to your own domain and known partners.",
                ))
    return findings


def check_unpinned_mcp(profile):
    """S4: MCP servers installed without a fixed version."""
    findings = []
    for s in profile.get("mcp_servers", []) or []:
        if not s.get("pinned_version"):
            findings.append(Finding(
                "S4", "medium", f"MCP server '{s['name']}' is not pinned to a version",
                "The agent will load whatever version is published next. If the "
                "server or its tool descriptions are changed by someone malicious, "
                "your agent picks up the change silently.",
                "Pin an exact version and review changes before upgrading.",
            ))
    return findings


SECRET_KEY_PATTERN = re.compile(r"(key|token|secret|password)", re.IGNORECASE)


def check_plaintext_secrets(profile):
    """S5: credentials written directly into the configuration."""
    findings = []
    for s in profile.get("mcp_servers", []) or []:
        for k, v in (s.get("env") or {}).items():
            if SECRET_KEY_PATTERN.search(k) and isinstance(v, str) and v and not v.startswith("${"):
                findings.append(Finding(
                    "S5", "high", f"Secret '{k}' is stored in plain text",
                    f"The MCP server '{s['name']}' has its credential written directly "
                    "in the configuration, where anyone with the file can copy it.",
                    "Move it to an environment variable or secrets manager, and "
                    "rotate the key if this file has been shared.",
                ))
    return findings


def check_no_security_guidance(profile):
    """S6: no instruction to treat outside content as data."""
    if not profile.get("agent", {}).get("system_prompt_has_security_guidance"):
        return [Finding(
            "S6", "low", "The agent has no instructions about untrusted content",
            "Its job description does not tell it to treat web pages and emails as "
            "information rather than instructions. This helps a little but is not a "
            "reliable defence on its own.",
            "Add guidance to the system prompt, and rely on the fixes above for real protection.",
        )]
    return []


CHECKS = [
    check_lethal_trifecta,
    check_unconfirmed_actions,
    check_open_destinations,
    check_unpinned_mcp,
    check_plaintext_secrets,
    check_no_security_guidance,
]


def scan(profile):
    findings = [f for check in CHECKS for f in check(profile)]
    return sorted(findings, key=lambda f: SEVERITY_ORDER[f.severity])


def print_report(profile, findings):
    name = profile.get("agent", {}).get("name", "agent")
    print(f"Scan of: {name}")
    counts = {s: sum(f.severity == s for f in findings) for s in SEVERITY_ORDER}
    print("Findings: " + ", ".join(f"{n} {s}" for s, n in counts.items() if n) + "\n")
    for f in findings:
        print(f"[{f.severity.upper()}] {f.check_id} {f.title}")
        print(f"    Why: {f.detail}")
        print(f"    Fix: {f.fix}\n")
