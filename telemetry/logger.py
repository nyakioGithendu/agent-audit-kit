"""Structured telemetry for agent sessions.

Every step an agent takes is written as one JSON line. The two fields that make
detection possible are:

  source  where a piece of content came from (user, web, email, file, model)
  trust   "trusted" (the user's own instructions) or "untrusted" (anything the
          agent read from the outside world)

Tool results that contain private data are also marked sensitive=True.
"""

import hashlib
import json
import time
import uuid
from pathlib import Path


class TelemetryLogger:
    def __init__(self, log_dir="logs", session_id=None):
        self.session_id = session_id or uuid.uuid4().hex[:12]
        self.step = 0
        self.log_dir = Path(log_dir)
        self.log_dir.mkdir(parents=True, exist_ok=True)
        self.path = self.log_dir / f"session_{self.session_id}.jsonl"

    def log(self, event_type, **fields):
        self.step += 1
        event = {
            "ts": round(time.time(), 3),
            "session_id": self.session_id,
            "step": self.step,
            "event_type": event_type,
            **fields,
        }
        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(event) + "\n")
        return event

    # Convenience helpers -------------------------------------------------

    def user_prompt(self, text):
        return self.log("user_prompt", source="user", trust="trusted", content=text)

    def tool_call(self, tool, args, outbound=False, destructive=False):
        return self.log(
            "tool_call",
            tool=tool,
            args=args,
            outbound=outbound,
            destructive=destructive,
        )

    def tool_result(self, tool, content, source, trust, sensitive=False, **extra):
        text = content if isinstance(content, str) else json.dumps(content)
        return self.log(
            "tool_result",
            tool=tool,
            source=source,
            trust=trust,
            sensitive=sensitive,
            content_sha256=hashlib.sha256(text.encode("utf-8")).hexdigest(),
            content_preview=text[:300],
            **extra,
        )

    def model_text(self, text):
        return self.log("model_text", source="model", content=text)

    def session_end(self, reason):
        return self.log("session_end", reason=reason)


def read_session(path):
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]
