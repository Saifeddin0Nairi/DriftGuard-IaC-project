"""Turn a raw change into a finding: which rule, how serious, and why."""
from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .settings import DriftGuardError, read_rules

SEVERITIES = ("low", "medium", "high", "critical")  # from the least to the most serious
PUBLIC_GROUPS = ("/global/AllUsers", "/global/AuthenticatedUsers")
WHO_OR_WHERE = ("aws:sourcevpc", "aws:sourcevpce", "aws:sourceip", "aws:sourcearn", "aws:sourceaccount",
                "aws:principalorgid", "aws:principalarn", "aws:principalaccount")
ADMIN_POLICIES = ("/AdministratorAccess", "/IAMFullAccess", "/PowerUserAccess")


@dataclass(frozen=True)
class Change:
    """One difference between the code and the real infrastructure."""

    address: str            # aws_security_group.admin
    type: str               # aws_security_group
    attribute: str          # ingress, or "*" for the whole resource
    kind: str               # changed, deleted or unmanaged
    before: Any = None
    after: Any = None


# ---------------------------------------------------------------- reading the values

def as_list(value: Any) -> list:
    return [] if value is None else value if isinstance(value, list) else [value]


def added(before: Any, after: Any) -> list:
    """Elements of a list that were not there before."""
    old = [json.dumps(item, sort_keys=True) for item in as_list(before)]
    return [item for item in as_list(after) if json.dumps(item, sort_keys=True) not in old]


def is_internet(address: str) -> bool:
    """0.0.0.0/0, and also very wide ranges: 0.0.0.0/1 and 128.0.0.0/1 together are the whole internet."""
    try:
        network = ipaddress.ip_network(address, strict=False)
    except ValueError:
        return False
    return network.prefixlen < (8 if network.version == 4 else 16)


def new_statements(change: Change) -> list[dict]:
    """Statements of the policies after the change. For a list of policies, only the new ones."""
    if change.attribute == "inline_policy":
        texts = [item["policy"] for item in added(change.before, change.after)]
    else:
        texts = [change.after]
    found = []
    for text in texts:
        try:
            found += as_list(json.loads(text or "{}").get("Statement"))
        except (TypeError, ValueError, AttributeError):
            continue
    return [statement for statement in found if isinstance(statement, dict)]


# ---------------------------------------------------------------- the tests named in severity.yml

def network_only(entries: Any) -> list[dict]:
    """The rules without their description: a new text is not a new opening."""
    return [{key: value for key, value in entry.items() if key != "description"} for entry in as_list(entries)]


def opens_to_internet(change: Change, rule: dict) -> bool:
    for entry in added(network_only(change.before), network_only(change.after)):
        if not any(map(is_internet, as_list(entry.get("cidr_blocks")) + as_list(entry.get("ipv6_cidr_blocks")))):
            continue
        ports = rule.get("ports")
        everything = entry.get("protocol") == "-1"
        if not ports or everything or any(entry["from_port"] <= port <= entry["to_port"] for port in ports):
            return True
    return False


def protects(condition: dict | None) -> bool:
    """A condition only protects when it says who or where, and does not accept everything."""
    for operator, tests in (condition or {}).items():
        if isinstance(tests, dict) and "Not" not in operator and "IfExists" not in operator:
            for key, values in tests.items():
                if key.lower() in WHO_OR_WHERE and not any(value == "*" or is_internet(str(value)) for value in as_list(values)):
                    return True
    return False


def allows_anyone(change: Change, rule: dict) -> bool:
    for statement in new_statements(change):
        principal = statement.get("Principal")
        who = as_list(principal.get("AWS")) if isinstance(principal, dict) else as_list(principal)
        if statement.get("Effect") == "Allow" and not protects(statement.get("Condition")) and (
                "*" in who or "NotPrincipal" in statement):
            return True
    return False


def allows_everything(change: Change, rule: dict) -> bool:
    return any(statement.get("Effect") == "Allow" and (
        {"*", "*:*", "iam:*"} & set(as_list(statement.get("Action"))) or "NotAction" in statement)
        for statement in new_statements(change))


def public_grant(change: Change, rule: dict) -> bool:
    if isinstance(change.after, str):
        return change.after.startswith("public")
    return any(str(grant.get("uri", "")).endswith(PUBLIC_GROUPS) for grant in added(change.before, change.after))


def attaches_admin_policy(change: Change, rule: dict) -> bool:
    return any(str(arn).endswith(ADMIN_POLICIES) for arn in added(change.before, change.after))


def something_added(change: Change, rule: dict) -> bool:
    return bool(added(change.before, change.after))


def deleted(change: Change, rule: dict) -> bool:
    return change.kind == "deleted"


def unmanaged(change: Change, rule: dict) -> bool:
    return change.kind == "unmanaged"


TESTS = {test.__name__: test for test in (
    opens_to_internet, allows_anyone, allows_everything, public_grant, attaches_admin_policy, something_added,
    deleted, unmanaged)}


# ---------------------------------------------------------------- words for humans

def describe(change: Change) -> str:
    """One short line: what is different now."""
    if change.kind == "deleted":
        return "the whole resource was deleted"
    if change.attribute in ("ingress", "egress"):
        way = "from" if change.attribute == "ingress" else "to"
        return "; ".join(f"{word} {_network_rule(entry, way)}" for word, entries in (
            ("added", added(change.before, change.after)), ("removed", added(change.after, change.before)))
            for entry in entries) or "order changed"
    statements = new_statements(change) if "policy" in change.attribute else []
    if statements:
        return "now: " + "; ".join(_statement(statement) for statement in statements)
    if isinstance(change.before, list) and isinstance(change.after, list) and not any(
            isinstance(item, dict) for item in change.before + change.after):
        return "; ".join([f"added {item}" for item in added(change.before, change.after)]
                         + [f"removed {item}" for item in added(change.after, change.before)])
    if change.attribute == "replication_configuration" and change.after:
        places = sorted({place.get("bucket", "?") for item in as_list(change.after) for rule in as_list(item.get("rules"))
                         for place in as_list(rule.get("destination"))})
        return f"new files are copied to {', '.join(places) or 'another place'}"
    if change.attribute == "grant":
        return "; ".join(f"added {'+'.join(g['permissions'])} for {g['uri'].rsplit('/', 1)[-1] or g['id'][:12]}"
                         for g in added(change.before, change.after)) or "a grant was removed"
    return "; ".join(_leaves(change.before, change.after)) or "created by hand"


def _network_rule(entry: dict, way: str) -> str:
    ports = "all ports" if entry.get("protocol") == "-1" else f"{entry['protocol']} {entry['from_port']}" + (
        f"-{entry['to_port']}" if entry["to_port"] != entry["from_port"] else "")
    peers = [peer for name in ("cidr_blocks", "ipv6_cidr_blocks", "security_groups", "prefix_list_ids") for peer in as_list(entry.get(name))]
    return f"{ports} {way} {', '.join(peers + ['the group itself'] * bool(entry.get('self'))) or 'nobody'}"


def _statement(statement: dict) -> str:
    actions = ", ".join(as_list(statement.get("Action"))) or f"everything except {', '.join(as_list(statement.get('NotAction')))}"
    text = f"{statement.get('Effect')} {actions}"
    if resources := as_list(statement.get("Resource")):
        text += f" on {', '.join(r.replace('arn:aws:s3:::', '') for r in resources)}"
    principal = statement.get("Principal")
    if principal:
        names = principal.values() if isinstance(principal, dict) else [principal]
        text += f" for {', '.join('anyone' if n == '*' else n for value in names for n in as_list(value))}"
    return text + (f", if {json.dumps(statement['Condition'])}" if statement.get("Condition") else "")


def _leaves(before: Any, after: Any, path: str = "") -> list[str]:
    """Compare nested values and keep only what is different."""
    if isinstance(before, list) and isinstance(after, list) and len(before) == len(after) == 1:
        before, after = before[0], after[0]
    if isinstance(before, dict) and isinstance(after, dict):
        return [line for key in sorted({*before, *after}) if before.get(key) != after.get(key)
                for line in _leaves(before.get(key), after.get(key), f"{path}.{key}".lstrip("."))]
    if before == after:
        return []
    old, new = (json.dumps(value) if value is not None else "nothing" for value in (before, after))
    return [f"{path + ': ' if path else ''}{old[:60]} -> {new[:60]}"]


# ---------------------------------------------------------------- choosing the rule

def rule_finding(rule: dict, change: Change) -> dict:
    return {"rule": rule["id"], "title": rule["title"], "severity": rule["severity"], "reason": rule["reason"],
            "technique": rule.get("technique", ""), "resource": change.address, "attribute": change.attribute,
            "kind": change.kind, "change": describe(change), "before": change.before, "after": change.after}


class Rules:
    def __init__(self, path: Path):
        content = read_rules(path)
        self.rules, self.echoes = content["rules"], content.get("echoes", {})
        self.filled_by_aws = set(content.get("filled_by_aws", []))
        for rule in self.rules:
            if rule["severity"] not in SEVERITIES or rule.get("test", "deleted") not in TESTS:
                raise DriftGuardError(f"{path.name}: rule {rule['id']} has an unknown severity or test")

    @staticmethod
    def matches(rule: dict, change: Change) -> bool:
        return bool({"*", change.type} & set(rule["types"]) and {"*", change.attribute} & set(rule["attributes"])
                    and ("test" not in rule or TESTS[rule["test"]](change, rule)))

    def critical_value(self, change: Change) -> dict | None:
        """A value that is not allowed in the code either. Used for the final plan, before a deployment."""
        return next((rule_finding(rule, change) for rule in self.rules
                     if rule.get("also_in_code") and self.matches(rule, change)), None)

    def judge(self, change: Change) -> dict:
        """First rule that matches, as a finding."""
        for rule in self.rules:
            if self.matches(rule, change):
                return rule_finding(rule, change)
        raise DriftGuardError(f"No rule for {change.address}. Keep DG-ANY-02 at the end of severity.yml.")

    def findings(self, changes: list[Change]) -> list[dict]:
        """Judge every change, drop the echoes, and put the most serious first."""
        judged = [(change, self.judge(change)) for change in changes]
        kept = []
        for change, finding in judged:
            sources = self.echoes.get(f"{change.type}.{change.attribute}", [])
            originals = [other for source, other in judged if source.type in sources]
            if change.attribute == "tags_all":
                originals = [other for source, other in judged
                             if source.address == change.address and source.attribute == "tags"]
            if originals and level(finding) <= max(level(other) for other in originals):
                continue
            kept.append(finding)
        return sorted(kept, key=lambda finding: (-level(finding), finding["resource"], finding["attribute"]))


def level(finding: dict) -> int:
    return SEVERITIES.index(finding["severity"])


def highest(findings: list[dict]) -> str:
    return SEVERITIES[max(map(level, findings))] if findings else ""
