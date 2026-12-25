"""What really exists in the cloud. Terraform only knows what it created itself."""
from __future__ import annotations

import requests

from .rules import Change
from .settings import DriftGuardError, Settings, require_local

NAME_IN_STATE = {"aws_vpc": "id", "aws_security_group": "id", "aws_s3_bucket": "bucket", "aws_iam_role": "name"}


def emulator_answers(settings: Settings) -> bool:
    session = requests.Session()
    session.trust_env = False  # never send this request to a proxy
    try:
        session.get(f"{require_local(settings.endpoint)}/moto-api/config", timeout=5)
        return True
    except requests.RequestException:
        return False


def real_resources(settings: Settings) -> dict[str, dict[str, dict]]:
    """{type: {name: details}}. The default VPC, its group, and the roles of AWS itself are ignored."""
    from botocore.exceptions import BotoCoreError, ClientError  # slow to import: only when needed
    try:
        return _ask(settings)
    except (BotoCoreError, ClientError) as error:
        raise DriftGuardError(f"The cloud stopped answering during the check ({type(error).__name__})") from error


def _ask(settings: Settings) -> dict[str, dict[str, dict]]:
    import boto3

    ec2, s3, iam = (boto3.client(name, **settings.aws) for name in ("ec2", "s3", "iam"))
    groups = [group for page in ec2.get_paginator("describe_security_groups").paginate()
              for group in page["SecurityGroups"] if group["GroupName"] != "default"]
    roles = [role for page in iam.get_paginator("list_roles").paginate() for role in page["Roles"]
             if not role["Path"].startswith("/aws-service-role/")]
    networks = ec2.describe_vpcs()["Vpcs"]
    return {
        "default network": {vpc["VpcId"]: {} for vpc in networks if vpc["IsDefault"]},
        "aws_vpc": {vpc["VpcId"]: {} for vpc in networks if not vpc["IsDefault"]},
        "aws_security_group": {group["GroupId"]: {"name": group["GroupName"], "ingress": ingress_of(group)}
                               for group in groups},
        "aws_s3_bucket": {bucket["Name"]: {"name": bucket["Name"]} for bucket in s3.list_buckets()["Buckets"]},
        "aws_iam_role": {role["RoleName"]: {"name": role["RoleName"]} for role in roles},
    }


def ingress_of(group: dict) -> list[dict]:
    """Write the rules of a group like Terraform does, so the same severity rules can read them."""
    return [{"protocol": rule["IpProtocol"], "from_port": rule.get("FromPort", 0), "to_port": rule.get("ToPort", 0),
             "cidr_blocks": [item["CidrIp"] for item in rule.get("IpRanges", [])],
             "ipv6_cidr_blocks": [item["CidrIpv6"] for item in rule.get("Ipv6Ranges", [])]}
            for rule in group["IpPermissions"]]


def remember_emulator(settings: Settings, real: dict[str, dict]) -> None:
    """The emulator creates a new default network at each start, so its name identifies this run."""
    (settings.data / "emulator-id").write_text(" ".join(sorted(real["default network"])), encoding="utf-8")


def same_emulator(settings: Settings, real: dict[str, dict]) -> bool:
    file = settings.data / "emulator-id"
    return file.exists() and file.read_text("utf-8") == " ".join(sorted(real["default network"]))


def nothing_left(state: dict[str, dict], real: dict[str, dict]) -> bool:
    """True when no resource of the state exists any more: a restart, or everything was deleted by hand."""
    known = [(item["type"], item["values"][NAME_IN_STATE[item["type"]]])
             for item in state.values() if item["type"] in NAME_IN_STATE]
    return bool(known) and not any(name in real[kind] for kind, name in known)


def unmanaged(state: dict[str, dict], real: dict[str, dict]) -> list[Change]:
    """Security groups, buckets and roles that exist but are not in the Terraform state."""
    changes = []
    for kind in ("aws_security_group", "aws_s3_bucket", "aws_iam_role"):
        known = {item["values"][NAME_IN_STATE[kind]] for item in state.values() if item["type"] == kind}
        for identity, details in real[kind].items():
            if identity not in known:
                label = f"{kind} \"{details['name']}\" (not in the code)"
                attribute, after = ("ingress", details["ingress"]) if details.get("ingress") else ("*", None)
                changes.append(Change(label, kind, attribute, "unmanaged", [] if after else None, after))
    return changes
