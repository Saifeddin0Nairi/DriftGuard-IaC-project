"""Measure DriftGuard: from a manual change to the alert, and the time of a scan.

    python tools/measure.py              10 runs with "driftguard watch --every 30s"

How it is measured
  - A separate lab (own emulator, own data folder) is deployed, and "watch" checks it every 30 s.
  - 10 times, a person (played by this script) opens SSH or Remote Desktop to 0.0.0.0/0 at a random
    moment. The clock starts when the cloud has accepted the change. It stops when n8n (or the
    stand-in) has answered, which is the event "alert-sent" in events.jsonl.
  - The gate is run 5 times on the lab code.
Every value is saved in results/metrics.json, not only the median.
"""
from __future__ import annotations

import argparse
import json
import platform
import random
import statistics
import subprocess
import sys
import time
from datetime import datetime, timezone

from common import ROOT, use_project_python
from story import Story

RESULT = ROOT / "results" / "metrics.json"


def seconds_between(start: float, stamp: str) -> float:
    return datetime.fromisoformat(stamp.replace("Z", "+00:00")).timestamp() - start


class Lab(Story):
    def events(self, action: str) -> list[dict]:
        file = self.data / "events.jsonl"
        lines = file.read_text("utf-8").splitlines() if file.exists() else []
        return [event for event in map(json.loads, filter(None, lines)) if event["event.action"] == action]

    def cloud_client(self):
        import boto3
        return boto3.client("ec2", endpoint_url=self.env["DRIFTGUARD_AWS_ENDPOINT"], region_name="eu-west-3",
                            aws_access_key_id="testing", aws_secret_access_key="testing")


def measure_alerts(lab: Lab, runs: int, interval: int) -> list[dict]:
    ec2 = lab.cloud_client()
    group = ec2.describe_security_groups(Filters=[{"Name": "group-name", "Values": ["driftguard-admin"]}])["SecurityGroups"][0]["GroupId"]

    def rule(port: int) -> list[dict]:
        return [{"IpProtocol": "tcp", "FromPort": port, "ToPort": port, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]

    watch = subprocess.Popen([sys.executable, "-m", "driftguard.cli", "watch", "--every", f"{interval}s", "--count", str(runs * 5)],
                             cwd=ROOT, env=lab.env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    results, dice = [], random.SystemRandom()
    try:
        while not lab.events("drift-check"):  # wait for the first, clean check
            time.sleep(0.5)
        print(f"{'RUN':<5}{'CHANGE BY HAND':<18}{'ALERT AFTER':<13}DECISION")
        for number in range(1, runs + 1):
            time.sleep(dice.uniform(0, interval))  # any moment between two checks
            port, other = (22, 3389) if number % 2 else (3389, 22)
            if number > 1:
                ec2.revoke_security_group_ingress(GroupId=group, IpPermissions=rule(other))
            known = len(lab.events("alert-sent"))
            ec2.authorize_security_group_ingress(GroupId=group, IpPermissions=rule(port))
            changed = datetime.now(timezone.utc).timestamp()
            limit = time.monotonic() + 4 * interval
            while len(lab.events("alert-sent")) == known:
                if time.monotonic() > limit or watch.poll() is not None:
                    raise SystemExit(f"FAILED: no alert after {4 * interval} s in run {number}")
                time.sleep(0.2)
            alert = lab.events("alert-sent")[known]
            delay = round(seconds_between(changed, alert["@timestamp"]), 1)
            results.append({"run": number, "port": port, "seconds": delay})
            print(f"{number:<5}port {port:<13}{delay:>5} s      {alert['message'].split(': ', 1)[1]}", flush=True)
    finally:
        watch.terminate()  # our own process
        watch.wait(30)
    return results


def measure_scans(times: int) -> list[float]:
    results = []
    for _ in range(times):
        clock = time.perf_counter()
        subprocess.run(["driftguard", "scan"], cwd=ROOT, check=True, capture_output=True)
        results.append(round(time.perf_counter() - clock, 1))
    return results


def summary(values: list[float]) -> dict:
    return {"median": round(statistics.median(values), 1), "max": max(values), "min": min(values), "values": values}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--runs", type=int, default=10)
    parser.add_argument("--interval", type=int, default=30)
    args = parser.parse_args()
    scans = measure_scans(5)
    lab = Lab("measure", "auto")
    lab.step("deploy", "driftguard", "deploy", wanted=0)
    alerts = measure_alerts(lab, args.runs, args.interval)
    checks = [event["event.duration"] / 1e9 for event in lab.events("drift-check")]
    ticket = json.loads(sorted((lab.data / "incidents").glob("INC-*.json"))[-1].read_text("utf-8"))["ticket"]
    lab.cloud.stop()
    delays = [item["seconds"] for item in alerts]
    RESULT.parent.mkdir(exist_ok=True)
    RESULT.write_text(json.dumps({
        "what": "Lab results on one computer with a local AWS emulator. They are not promises for a real account.",
        "date": datetime.now().astimezone().isoformat(timespec="seconds"),
        "computer": f"{platform.system()} {platform.release()}, {platform.processor()}",
        "alert_answered_by": ticket["engine"],
        "watch_interval_seconds": args.interval,
        "change_to_alert_seconds": summary(delays),
        "one_check_seconds": summary([round(value, 1) for value in checks]),
        "gate_scan_seconds": summary(scans),
        "runs": alerts}, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(f"\nChange to alert   median {statistics.median(delays):.1f} s, max {max(delays)} s ({len(delays)} runs, one check every {args.interval} s)")
    print(f"One check         median {statistics.median(checks):.1f} s, max {max(checks):.1f} s ({len(checks)} checks)")
    print(f"Gate scan         median {statistics.median(scans):.1f} s, max {max(scans)} s ({len(scans)} runs)")
    print(f"Alerts answered by {ticket['engine']}. Saved in results/metrics.json")
    return 0


if __name__ == "__main__":
    use_project_python()
    sys.exit(main())
