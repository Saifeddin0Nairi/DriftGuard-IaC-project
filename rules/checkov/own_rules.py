"""The rules of severity.yml with "also_in_code", as checks for Checkov.

Checkov has already replaced the variables here. So one rule file judges the same danger three
times: in the code, in the final plan, and in the real cloud.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from checkov.common.models.enums import CheckCategories, CheckResult  # noqa: E402
from checkov.terraform.checks.resource.base_resource_check import BaseResourceCheck  # noqa: E402

from driftguard.rules import RULE_KINDS, Change, Rules, as_group, as_list, is_address, texts  # noqa: E402

RULES = [rule for rule in Rules(ROOT / "rules" / "severity.yml").rules if rule.get("also_in_code")]


def plain(value):
    """Checkov puts every value in a list. Take the lists with one element away."""
    if isinstance(value, list):
        return plain(value[0]) if len(value) == 1 else [plain(item) for item in value]
    if isinstance(value, dict):
        return {key: plain(item) for key, item in value.items() if not str(key).startswith("__")}
    return value


def types_of(rule: dict) -> list[str]:
    return rule["types"] + (list(RULE_KINDS) if "ingress" in rule["attributes"] else [])


class OwnRule(BaseResourceCheck):
    def __init__(self, rule: dict):
        self.rule = rule
        super().__init__(name=rule["title"], id=rule["id"], categories=[CheckCategories.GENERAL_SECURITY],
                         supported_resources=types_of(rule))

    def scan_resource_conf(self, conf: dict) -> CheckResult:
        kind, values = as_group(self.entity_type, plain(conf))
        for name in self.rule["attributes"]:
            if name in values and Rules.matches(self.rule, Change("", kind, name, "changed", None, values[name])):
                return CheckResult.FAILED
        return CheckResult.PASSED


class DecidedLater(BaseResourceCheck):
    """Not a problem, but the reader must know: the code does not show the value, only the final plan will."""

    def __init__(self):
        super().__init__(name="Value that only the final plan shows", id="DG-PLAN-01", categories=[CheckCategories.GENERAL_SECURITY],
                         supported_resources=sorted({kind for rule in RULES for kind in types_of(rule)}))

    def scan_resource_conf(self, conf: dict) -> CheckResult:
        kind, values = as_group(self.entity_type, plain(conf))
        names = {name for rule in RULES if kind in rule["types"] for name in rule["attributes"]} & set(values)
        return CheckResult.FAILED if any(self.hidden(name, values[name]) for name in names) else CheckResult.PASSED

    @staticmethod
    def hidden(name: str, value) -> bool:
        if name == "ingress":
            return any(not isinstance(entry, dict) or any(not is_address(who) for who in texts(
                [entry.get("cidr_blocks"), entry.get("ipv6_cidr_blocks")])) for entry in as_list(value))
        if "policy_arn" in name:
            return any(not text.startswith("arn:") for text in texts(value))
        if isinstance(value, str) and "policy" in name:
            try:
                return not isinstance(json.loads(value), dict)
            except ValueError:
                return True
        return False


for rule in RULES:
    OwnRule(rule)
DecidedLater()
