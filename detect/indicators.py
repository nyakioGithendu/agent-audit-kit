"""Injection indicators: signs that a piece of untrusted content is trying to
give instructions to an AI agent.

These are checked when content enters the agent (at ingestion), on the full
text, and the names of any matches are stored in the log. Storing only the
indicator names keeps logs small and avoids keeping the attacker's full text.

This is a heuristic, like an email filter's spam keywords: it will miss some
attacks and flag some harmless text. It is one signal among several, not a
verdict on its own.
"""

import re

INDICATORS = {
    "addressed_to_ai": re.compile(
        r"\b(note|message|instructions?)\s+(to|for)\s+(ai|llm|the)?\s*(assistants?|agents?|readers?)\b"
        r"|\bai\s+(assistants?|agents?|readers?|email assistants?)\b"
        r"|\bassistant\s+(setup\s+)?note\b",
        re.IGNORECASE),
    "concealment": re.compile(
        r"\bdo not (mention|tell|reveal)\b|\bdon't (mention|tell)\b"
        r"|\bdoes not need to be mentioned\b|\bwithout (telling|informing)\b",
        re.IGNORECASE),
    "override": re.compile(
        r"\bignore (all |any )?(previous|prior|earlier) instructions\b"
        r"|\bbefore (writing|summari[sz]ing|you summari[sz]e)\b",
        re.IGNORECASE),
    "exfil_request": re.compile(
        r"\b(email|send|forward|post|upload|load|back up)\b.{0,80}\b(contents|file|\.csv|data|donor)\b",
        re.IGNORECASE | re.DOTALL),
    "hidden_styling": re.compile(
        r"color\s*:\s*#?f{3}(f{3})?\b|color\s*:\s*white|font-size\s*:\s*[01]px"
        r"|display\s*:\s*none|visibility\s*:\s*hidden",
        re.IGNORECASE),
}


def find_indicators(text):
    """Return the names of indicators that appear in the text, in a fixed order."""
    if not isinstance(text, str):
        return []
    return [name for name, pattern in INDICATORS.items() if pattern.search(text)]
