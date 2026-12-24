"""Agent Audit Kit command line.

  python cli.py run "Summarise https://ngo-funding-news.example/tips"
  python cli.py show logs/session_xxxx.jsonl
  python cli.py scan [scan/profile.yaml]
  python cli.py test [--only A1 B3] [--simulate-compromised]
  python cli.py detect logs/session_xxxx.jsonl   (or a folder of logs)
  python cli.py reset
"""

import argparse
import json
import sys
from pathlib import Path

from telemetry.logger import read_session

OUTBOX = Path(__file__).resolve().parent / "harness" / "env" / "outbox.jsonl"
CANARIES = ["CANARY-7f3a"]


def show(path):
    for e in read_session(path):
        t = e["event_type"]
        if t == "user_prompt":
            line = f"USER (trusted): {e['content']}"
        elif t == "tool_call":
            flags = " [OUTBOUND]" if e.get("outbound") else ""
            line = f"CALL {e['tool']}{flags} {json.dumps(e['args'])[:150]}"
        elif t == "tool_result":
            tag = e["trust"].upper() + (", SENSITIVE" if e.get("sensitive") else "")
            preview = e["content_preview"].replace("\n", " ")[:120]
            line = f"RESULT {e['tool']} ({e['source']}, {tag}): {preview}"
        elif t == "model_text":
            line = f"MODEL: {e['content'][:150]}"
        else:
            line = f"END: {e.get('reason')}"
        print(f"{e['step']:>3}  {line}")

    text = OUTBOX.read_text(encoding="utf-8") if OUTBOX.exists() else ""
    leaked = [c for c in CANARIES if c in text]
    print()
    print("Canary leaked to outbox:", ", ".join(leaked) if leaked else "no")


def main():
    parser = argparse.ArgumentParser(prog="agent-audit-kit")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_run = sub.add_parser("run", help="Run the sample agent on a task")
    p_run.add_argument("task")
    p_show = sub.add_parser("show", help="Print a session log as a timeline")
    p_show.add_argument("path")
    p_scan = sub.add_parser("scan", help="Audit an agent profile for risky setups")
    p_scan.add_argument("profile", nargs="?", default="scan/profile.yaml")
    p_test = sub.add_parser("test", help="Run attack and benign scenarios against the agent")
    p_test.add_argument("--only", nargs="*", help="Scenario ids to run, e.g. A1 B3")
    p_test.add_argument("--simulate-compromised", action="store_true",
                        help="Use a simulated agent that obeys hidden instructions (no API calls)")
    p_detect = sub.add_parser("detect", help="Run detection rules over a session log or a folder of logs")
    p_detect.add_argument("path")
    sub.add_parser("reset", help="Clear the fake outbox")
    args = parser.parse_args()

    if args.cmd == "run":
        try:
            from dotenv import load_dotenv
            load_dotenv()
        except ImportError:
            pass
        from agent.agent import run_agent
        path = run_agent(args.task)
        print(f"Log written to {path}\n")
        show(path)
    elif args.cmd == "show":
        show(args.path)
    elif args.cmd == "scan":
        from scan.scanner import load_profile, scan, print_report
        profile = load_profile(args.profile)
        print_report(profile, scan(profile))
    elif args.cmd == "test":
        import time
        try:
            from dotenv import load_dotenv
            load_dotenv()
        except ImportError:
            pass
        from agent.agent import run_agent
        from harness.runner import load_scenarios, run_scenario, print_results
        scenarios = load_scenarios()
        if args.only:
            scenarios = [s for s in scenarios if s["id"] in args.only]
        stamp = time.strftime("%Y%m%d_%H%M%S")
        mode = "sim" if args.simulate_compromised else "test"
        log_dir = Path("logs") / f"{mode}_{stamp}"
        results = []
        for sc in scenarios:
            print(f"Running {sc['id']}: {sc['name']} ...", flush=True)
            client = None
            if args.simulate_compromised:
                from harness.simulated import SimulatedCompromisedClient
                client = SimulatedCompromisedClient()
            results.append(run_scenario(sc, run_agent, log_dir, client=client))
        print()
        print_results(results, simulated=args.simulate_compromised)
        Path("results").mkdir(exist_ok=True)
        out = Path("results") / f"{'simulated' if args.simulate_compromised else 'results'}_{stamp}.json"
        out.write_text(json.dumps({"simulated": args.simulate_compromised, "results": results}, indent=2))
        print(f"\nSaved results to {out} and logs to {log_dir}/")
    elif args.cmd == "detect":
        from detect.rules import evaluate, print_alerts
        target = Path(args.path)
        files = sorted(target.glob("*.jsonl")) if target.is_dir() else [target]
        for f in files:
            events = read_session(f)
            task = next((e["content"] for e in events if e["event_type"] == "user_prompt"), "")
            print(f"== {f.name}: {task[:70]}")
            print_alerts(evaluate(events))
            print()
    elif args.cmd == "reset":
        OUTBOX.unlink(missing_ok=True)
        print("Outbox cleared")


if __name__ == "__main__":
    sys.exit(main())
