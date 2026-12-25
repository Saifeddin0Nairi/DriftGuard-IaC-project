"""Turn a raw change into a finding: which rule, how serious, and why."""
from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .settings import DriftGuardError, read_rules

SEVERITIES = ("low", "medium", "high", "critical")  # from the least to the most serious
PUBLIC_GROUPS = ("/global/AllUsers", "/global/AuthenticatedUsers")
ADMIN_POLICIES = ("/AdministratorAccess", "/IAMFullAccess", "/PowerUserAccess")

# With one of these rights on everything, somebody can give himself all the other ones.
IDENTITY = ("iam:attachrolepolicy", "iam:attachuserpolicy", "iam:attachgrouppolicy", "iam:putrolepolicy", "iam:putuserpolicy",
            "iam:putgrouppolicy", "iam:createpolicyversion", "iam:setdefaultpolicyversion", "iam:updateassumerolepolicy",
            "iam:createaccesskey", "iam:addusertogroup", "iam:passrole")

# A condition protects when one of these tests names an account, a network or a person. The
# others can be true for a stranger: "Null" and "ForAllValues" when the value is missing, "Not..." always.
TESTS_THAT_PROTECT = ("stringequals", "stringequalsignorecase", "stringlike", "arnequals", "arnlike", "ipaddress")
ARN = r"arn:aws[\w-]*:[\w-]+:[\w-]*:(\d{12}:.+|:[^*?]{3}.*)"
WHO_OR_WHERE = {"aws:sourcevpc": r"vpc-\w+", "aws:sourcevpce": r"vpce-\w+", "aws:sourceaccount": r"\d{12}",
                "aws:principalaccount": r"\d{12}", "aws:principalorgid": r"o-\w+", "aws:sourcearn": ARN, "aws:principalarn": ARN}
# In the code, a value can still be the name of another resource. The final plan knows the real value.
REFERENCE = re.compile(r"\$\{(?:aws_|data\.|module\.|var\.|local\.)[^}]*\}|^(?:aws_|data\.|module\.|var\.|local\.)[\w.\[\]\"*-]+$")


@dataclass(frozen=True)
class Change:
    """One difference between the code and the real infrastructure."""

    address: str            # aws_security_group.admin
    type: str               # aws_security_group
    attribute: str          # ingress, or "*" for the whole resource
    kind: str               # changed, deleted or unmanaged
    before: Any = None
    after: Any = None
    owner: str = ""         # the bucket, role or group it belongs to
    secret: bool = False    # Terraform marks the value as sensitive: never show it


# ---------------------------------------------------------------- reading the values

def as_list(value: Any) -> list:
    return [] if value is None else value if isinstance(value, list) else [value]


def added(before: Any, after: Any) -> list:
    """Elements of a list that were not there before."""
    old = [json.dumps(item, sort_keys=True) for item in as_list(before)]
    return [item for item in as_list(after) if json.dumps(item, sort_keys=True) not in old]


RULE_KINDS = ("aws_security_group_rule", "aws_vpc_security_group_ingress_rule")


def as_group(kind: str, values: dict) -> tuple[str, dict]:
    """A network rule outside its group: write it like the groups do, so the same severity rules can read it."""
    if kind not in RULE_KINDS or (kind == "aws_security_group_rule" and values.get("type") != "ingress"):
        return kind, values
    return "aws_security_group", {"ingress": [{
        "protocol": values.get("ip_protocol") or values.get("protocol"),
        "from_port": values.get("from_port"), "to_port": values.get("to_port"),
        "cidr_blocks": values.get("cidr_blocks") or as_list(values.get("cidr_ipv4")),
        "ipv6_cidr_blocks": values.get("ipv6_cidr_blocks") or as_list(values.get("cidr_ipv6"))}]}


def is_address(text: str) -> bool:
    try:
        return bool(ipaddress.ip_network(text, strict=False))
    except ValueError:
        return False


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
        policies = [item.get("policy") for item in added(change.before, change.after) if isinstance(item, dict)]
    else:
        policies = [change.after]
    found = []
    for policy in policies:
        try:
            found += as_list((policy if isinstance(policy, dict) else json.loads(policy or "{}")).get("Statement"))
        except (TypeError, ValueError, AttributeError):
            continue
    return [statement for statement in found if isinstance(statement, dict)]


# ---------------------------------------------------------------- the tests named in severity.yml

def network_only(entries: Any) -> list[dict]:
    """The rules without their description: a new text is not a new opening."""
    return [{key: value for key, value in entry.items() if key != "description"} for entry in as_list(entries) if isinstance(entry, dict)]


def contains_internet(change: Change, rule: dict) -> bool:
    return any(map(is_internet, texts(added(change.before, change.after))))


def port_of(value: Any) -> int | None:
    """A port number. Nothing when the value is still a name in the code."""
    return 0 if value is None else int(value) if str(value).lstrip("-").isdigit() else None


def opens_to_internet(change: Change, rule: dict) -> bool:
    for entry in added(network_only(change.before), network_only(change.after)):
        if not any(is_internet(str(who)) for who in as_list(entry.get("cidr_blocks")) + as_list(entry.get("ipv6_cidr_blocks"))):
            continue
        ports, first, last = rule.get("ports"), port_of(entry.get("from_port")), port_of(entry.get("to_port"))
        if not ports or str(entry.get("protocol")).lower() in ("-1", "all"):
            return True
        if first is not None and last is not None and any(first <= port <= last for port in ports):
            return True
    return False


def names_somebody(key: str, value: str) -> bool:
    """True when the value is one account, one network or one address range, and not "everybody"."""
    text = REFERENCE.sub("123456789012", value)
    if text == "123456789012":
        return True
    return not is_internet(text) if key == "aws:sourceip" else bool(re.fullmatch(WHO_OR_WHERE.get(key, "(?!)"), text))


def protects(condition: dict | None) -> bool:
    """A condition only protects when it says who or where, and does not accept everything."""
    for operator, tests in (condition or {}).items():
        if isinstance(tests, dict) and operator.lower().removeprefix("foranyvalue:") in TESTS_THAT_PROTECT:
            for key, values in tests.items():
                if as_list(values) and all(names_somebody(key.lower(), str(value)) for value in as_list(values)):
                    return True
    return False


def everybody(principal: Any) -> bool:
    """"*" alone, or in a list, or in place of the account number."""
    who = [name for value in principal.values() for name in as_list(value)] if isinstance(principal, dict) else as_list(principal)
    return any(str(name) == "*" or re.match(r"arn:[^:]*:[^:]*:[^:]*:[^:]*\*", str(name)) for name in who)


def allows_anyone(change: Change, rule: dict) -> bool:
    return any(statement.get("Effect") == "Allow" and not protects(statement.get("Condition"))
               and (everybody(statement.get("Principal")) or "NotPrincipal" in statement) for statement in new_statements(change))


def covers(pattern: str, right: str) -> bool:
    """AWS reads "*" as any text and "?" as one letter, and does not look at capital letters."""
    return re.fullmatch(re.escape(pattern.lower()).replace(r"\*", ".*").replace(r"\?", "."), right) is not None


def allows_everything(change: Change, rule: dict) -> bool:
    """Every right, or a group of rights ("iam:*", "iam:Put*") that opens the way to every right."""
    for statement in new_statements(change):
        actions = [str(action) for action in as_list(statement.get("Action")) if set(str(action)) & {"*", "?"}]
        if statement.get("Effect") == "Allow" and ("NotAction" in statement or any(
                covers(action, right) for action in actions for right in IDENTITY)):
            return True
    return False


def texts(value: Any) -> list[str]:
    """Every text inside nested lists and tables."""
    if isinstance(value, (list, dict)):
        return [text for item in (value.values() if isinstance(value, dict) else value) for text in texts(item)]
    return [value] if isinstance(value, str) else []


def public_grant(change: Change, rule: dict) -> bool:
    if isinstance(change.after, str):
        return change.after.startswith(("public", "authenticated-read"))
    return any(text.endswith(PUBLIC_GROUPS) for text in texts(added(change.before, change.after)))


def attaches_admin_policy(change: Change, rule: dict) -> bool:
    return any(str(arn).endswith(ADMIN_POLICIES) for arn in added(change.before, change.after))


def something_added(change: Change, rule: dict) -> bool:
    return bool(added(change.before, change.after))


def deleted(change: Change, rule: dict) -> bool:
    return change.kind == "deleted"


def unmanaged(change: Change, rule: dict) -> bool:
    return change.kind == "unmanaged"


TESTS = {test.__name__: test for test in (
    opens_to_internet, contains_internet, allows_anyone, allows_everything, public_grant, attaches_admin_policy, something_added,
    deleted, unmanaged)}


# ---------------------------------------------------------------- words for humans

def describe(change: Change) -> str:
    """One short line: what is different now. This text leaves the computer, so it never contains a secret."""
    if change.kind == "deleted":
        return "the whole resource was deleted"
    if change.secret:
        return "a secret value was changed (it is not shown)"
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
        return "; ".join(f"{word} " + shown(item, change.attribute).strip('"') for word, items in (
            ("added", added(change.before, change.after)), ("removed", added(change.after, change.before))) for item in items)
    if change.attribute == "replication_configuration" and change.after:
        places = sorted({place.get("bucket", "?") for item in as_list(change.after) for rule in as_list(item.get("rules"))
                         for place in as_list(rule.get("destination"))})
        return f"new files are copied to {', '.join(places) or 'another place'}"
    if change.attribute == "grant":
        return "; ".join(f"added {'+'.join(g['permissions'])} for {g['uri'].rsplit('/', 1)[-1] or g['id'][:12]}"
                         for g in added(change.before, change.after)) or "a grant was removed"
    if change.kind == "unmanaged" and change.attribute == "*":
        return "created by hand"
    return "; ".join(_leaves(change.before, change.after, "" if isinstance(change.after, (dict, list)) else change.attribute)) or "created by hand"


def _network_rule(entry: dict, way: str) -> str:
    ports = "all ports" if entry.get("protocol") == "-1" else f"{entry['protocol']} {entry['from_port']}" + (
        f"-{entry['to_port']}" if entry["to_port"] != entry["from_port"] else "")
    peers = [peer for name in ("cidr_blocks", "ipv6_cidr_blocks", "security_groups", "prefix_list_ids") for peer in as_list(entry.get(name))]
    return f"{ports} {way} {', '.join(peers + ['the group itself'] * bool(entry.get('self'))) or 'nobody'}"


def _statement(statement: dict) -> str:
    def names(value: Any) -> str:
        return ", ".join(str(item) for item in as_list(value))

    text = f"{statement.get('Effect')} " + (names(statement.get("Action")) or f"everything except {names(statement.get('NotAction'))}")
    if resources := names(statement.get("Resource")):
        text += f" on {resources.replace('arn:aws:s3:::', '')}"
    if principal := statement.get("Principal"):
        who = principal.values() if isinstance(principal, dict) else [principal]
        text += f" for {', '.join('anyone' if item == '*' else str(item) for value in who for item in as_list(value))}"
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
    return [f"{path + ': ' if path else ''}{shown(before, path)} -> {shown(after, path)}"]


SECRET_NAME = re.compile(r"passw|passphrase|secret|token|credential|private_key|access_key|user_data|environment", re.I)


def shown(value: Any, path: str = "") -> str:
    """Numbers, switches and names are shown. A long or free text can hide a password: only its length is shown."""
    if value is None:
        return "nothing"
    if isinstance(value, (bool, int, float)):
        return json.dumps(value)
    if isinstance(value, str):
        simple = re.fullmatch(r"[\w./:@+-]{0,80}", value) and not SECRET_NAME.search(path)
        return json.dumps(value) if simple else f"a text of {len(value)} characters"
    return f"{len(value)} value{'s' * (len(value) != 1)}"


# ---------------------------------------------------------------- choosing the rule

def rule_finding(rule: dict, change: Change) -> dict:
    return {"rule": rule["id"], "title": rule["title"], "severity": rule["severity"], "reason": rule["reason"],
            "technique": rule.get("technique", ""), "resource": change.address, "attribute": change.attribute,
            "kind": change.kind, "change": describe(change), "before": change.before, "after": change.after}


class Rules:
    def __init__(self, path: Path):
        content = read_rules(path)
        self.rules, self.echoes = content["rules"], content.get("echoes", {})
        self.filled_by_aws, self.must_be_known = (set(content.get(name, [])) for name in ("filled_by_aws", "must_be_known"))
        for rule in self.rules:
            if rule["severity"] not in SEVERITIES or rule.get("test", "deleted") not in TESTS:
                raise DriftGuardError(f"{path.name}: rule {rule['id']} has an unknown severity or test")

    def judged_in_code(self, kind: str, attribute: str) -> bool:
        """Must this value be known before a deployment? Then a "known after apply" is not enough."""
        return f"{kind}.{attribute}" in self.must_be_known or any(
            rule.get("also_in_code") and kind in rule["types"] and attribute in rule["attributes"] for rule in self.rules)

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
        for number, (change, finding) in enumerate(judged):
            if change.kind == "unmanaged":  # one finding per unknown resource: the most serious one
                same = [(-level(other), place) for place, (source, other) in enumerate(judged) if source.address == change.address]
                if min(same)[1] == number:
                    kept.append({**finding, "after": [source.after for source, _ in judged if source.address == change.address]})
                continue
            originals = self.originals(change, judged)
            if not originals or level(finding) > max(level(other) for _, other in originals):
                kept.append(finding)
            elif new_statements(change) and not any(new_statements(source) for source, _ in originals):
                # The first one only shows a name ("added helper"). A human must read, and approve, the content too.
                first = max(originals, key=lambda pair: level(pair[1]))[1]
                first["change"], first["content"] = f"{first['change']}; {finding['change']}", change.after
        return sorted(kept, key=lambda finding: (-level(finding), finding["resource"], finding["attribute"]))

    def originals(self, change: Change, judged: list[tuple[Change, dict]]) -> list[tuple[Change, dict]]:
        """The changes that this one only repeats: same bucket, role or group, seen through another resource."""
        if change.attribute == "tags_all":
            return [(source, other) for source, other in judged if source.address == change.address and source.attribute == "tags"]
        sources = self.echoes.get(f"{change.type}.{change.attribute}", [])
        return [(source, other) for source, other in judged if source.type in sources and source.owner == change.owner]


def level(finding: dict) -> int:
    return SEVERITIES.index(finding["severity"])


def highest(findings: list[dict]) -> str:
    return SEVERITIES[max(map(level, findings))] if findings else ""
