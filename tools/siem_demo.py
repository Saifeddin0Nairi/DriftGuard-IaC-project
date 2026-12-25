"""Load data/events.jsonl in Elasticsearch and look at it in Kibana, without any translation.

    python tools/siem_demo.py up       start both (127.0.0.1 only), load the events, prepare Kibana
    python tools/siem_demo.py down     delete both containers
"""
from __future__ import annotations

import os
import subprocess
import sys
import time

from common import ROOT, use_project_python

ELASTIC, KIBANA = "http://127.0.0.1:9201", "http://127.0.0.1:5602"
STREAM = "logs-driftguard.events-default"  # Elasticsearch knows the ECS types of every "logs-" stream


def compose(*args: str) -> None:
    done = subprocess.run(["docker", "compose", "--profile", "dashboard", *args], cwd=ROOT, capture_output=True, text=True,
                          encoding="utf-8", errors="replace", env=os.environ)
    if done.returncode != 0:
        sys.exit(f"docker compose failed: {done.stderr.strip()[-500:]}")


def up() -> int:
    import requests

    from driftguard.events import events_file
    from driftguard.settings import load_settings

    compose("up", "-d", "--wait", "elasticsearch")
    compose("up", "-d", "kibana")
    lines = [line for line in events_file(load_settings()).read_text("utf-8").split("\n") if line]
    requests.delete(f"{ELASTIC}/_data_stream/{STREAM}", timeout=30)  # our own stream: start again from zero
    body = "".join('{"create":{}}\n' + line + "\n" for line in lines)
    reply = requests.post(f"{ELASTIC}/{STREAM}/_bulk?refresh=true", data=body.encode(), timeout=60,
                          headers={"Content-Type": "application/x-ndjson"}).json()
    refused = [item["create"]["error"] for item in reply["items"] if "error" in item["create"]]
    print(f"{len(lines)} lines in data/events.jsonl, {len(lines) - len(refused)} accepted by Elasticsearch, {len(refused)} refused")
    found = requests.post(f"{ELASTIC}/{STREAM}/_search?size=0", timeout=30, json={
        "query": {"term": {"event.kind": "alert"}},
        "aggs": {"rules": {"terms": {"field": "rule.name"}, "aggs": {"risk": {"max": {"field": "event.severity"}}}}}}).json()
    print("\nQuestion to Elasticsearch: alerts by rule, with ECS field names only")
    for bucket in found["aggregations"]["rules"]["buckets"]:
        print(f"    {bucket['doc_count']} x {bucket['key']} (risk score {bucket['risk']['value']:.0f})")
    types = requests.get(f"{ELASTIC}/{STREAM}/_mapping/field/event.severity,event.duration,@timestamp,rule.id", timeout=30).json()
    fields = next(iter(types.values()))["mappings"]
    print("Types chosen by Elasticsearch: " + ", ".join(
        f"{name} = {next(iter(item['mapping'].values()))['type']}" for name, item in sorted(fields.items())))

    for _ in range(150):
        try:
            if requests.get(f"{KIBANA}/api/status", timeout=5).json()["status"]["overall"]["level"] == "available":
                break
        except (requests.RequestException, KeyError, ValueError):
            pass
        time.sleep(1)
    else:
        sys.exit("Kibana did not start in time")
    view = requests.post(f"{KIBANA}/api/data_views/data_view", timeout=60, headers={"kbn-xsrf": "driftguard"}, json={
        "override": True, "data_view": {"id": "driftguard", "name": "DriftGuard events", "title": "logs-driftguard.events-*",
                                        "timeFieldName": "@timestamp"}})
    good = view.status_code == 200 and not refused and bool(lines)
    print(f"\nKibana is ready on {KIBANA}, data view \"DriftGuard events\": HTTP {view.status_code}")
    print("PASSED: the events are searchable without any translation" if good else "FAILED")
    return 0 if good else 1


if __name__ == "__main__":
    use_project_python()
    action = sys.argv[1] if len(sys.argv) > 1 else ""
    if action == "up":
        sys.exit(up())
    if action != "down":
        sys.exit(__doc__)
    compose("rm", "--stop", "--force", "elasticsearch", "kibana")
    print("Elasticsearch and Kibana are deleted")
