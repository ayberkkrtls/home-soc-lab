"""Command line entry point: python -m lab <command>."""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from lab import hunt
from lab.baseline import baseline_events
from lab.es import Client
from lab.scenario import scenario_events

ROOT = Path(__file__).resolve().parent.parent
INDEX = "soc-lab-windows"


def cmd_seed(es: Client, args) -> None:
    es.wait()
    template = json.loads((ROOT / "elastic" / "index-template.json").read_text())
    template.pop("_meta", None)
    es.request("PUT", "/_index_template/soc-lab", template)
    es.request("DELETE", f"/{INDEX}", ok_missing=True)
    start = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(hours=2)
    docs = baseline_events(start) + scenario_events(start)
    errors = es.bulk(INDEX, docs)
    if errors:
        sys.exit(f"{errors} documents failed to index")
    print(f"indexed {len(docs)} events into {INDEX} (attack starts at {start.isoformat()})")


def cmd_kibana(args) -> None:
    kb = Client(args.kibana)
    kb.wait("/api/status", timeout=300)
    body = {"data_view": {"id": "soc-lab", "title": "soc-lab-*", "name": "SOC Lab - Windows", "timeFieldName": "@timestamp"},
            "override": True}
    kb.request("POST", "/api/data_views/data_view", body, headers={"kbn-xsrf": "true"})
    print(f"Kibana data view 'SOC Lab - Windows' ready -> {args.kibana}/app/discover")


def cmd_hunt(es: Client, args) -> int:
    result = hunt.run(es, args.index)
    out = ROOT / "reports"
    out.mkdir(exist_ok=True)
    (out / "hunt-report.md").write_text(hunt.to_markdown(result), encoding="utf-8")
    (out / "hunt-report.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(f"steps detected {result['detected_steps']}/{len(result['steps'])}, alerts {len(result['alerts'])}, "
          f"false positives {len(result['false_positives'])} -> reports/hunt-report.md")
    for s in result["steps"]:
        if not s["detected"]:
            print(f"  MISSED {s['id']} expected {s['expected']} fired {s['fired']}")
    for fp in result["false_positives"]:
        print(f"  FALSE POSITIVE {fp['rule']} on {fp['host']}: {fp['summary']}")
    ok = result["detected_steps"] == len(result["steps"]) and not result["false_positives"]
    return 0 if ok or not args.strict else 1


def main() -> int:
    p = argparse.ArgumentParser(prog="python -m lab", description="Home SOC Lab")
    p.add_argument("--es", default="http://localhost:9200")
    p.add_argument("--kibana", default="http://localhost:5601")
    sub = p.add_subparsers(dest="command", required=True)
    sub.add_parser("seed", help="load the index template, baseline noise and the attack scenario")
    sub.add_parser("kibana", help="create the Kibana data view")
    h = sub.add_parser("hunt", help="run all detections and write reports/hunt-report.md")
    h.add_argument("--index", default=INDEX, help="index pattern to hunt in, e.g. soc-lab-* to include real endpoints")
    h.add_argument("--strict", action="store_true", help="exit 1 on a missed step or a false positive")
    args = p.parse_args()

    es = Client(args.es)
    if args.command == "seed":
        cmd_seed(es, args)
    elif args.command == "kibana":
        cmd_kibana(args)
    elif args.command == "hunt":
        return cmd_hunt(es, args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
