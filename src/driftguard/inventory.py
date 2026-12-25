"""What really exists in the cloud. Terraform only knows what it created itself."""
from __future__ import annotations

import json

import requests

from .rules import Change
from .settings import DriftGuardError, Settings, require_local

NAME_IN_STATE = {"aws_vpc": "id", "aws_security_group": "id", "aws_s3_bucket": "bucket", "aws_iam_role": "name", "aws_iam_user": "name"}
ALSO = {"aws_security_group": ("aws_default_security_group",), "aws_vpc": ("aws_default_vpc",)}  # other names for the same thing


def names_in(state: dict[str, dict], kind: str) -> set[str]:
    """The names of this kind that Terraform knows."""
    return {item["values"].get(NAME_IN_STATE[kind]) for item in state.values() if item["type"] in (kind, *ALSO.get(kind, ()))}


def emulator_answers(settings: Settings) -> bool:
    session = requests.Session()
    session.trust_env = False  # never send this request to a proxy
    try:
        session.get(f"{require_local(settings.endpoint)}/moto-api/config", timeout=5)
        return True
    except requests.RequestException:
        return False


def real_resources(settings: Settings, state: dict[str, dict] | None = None) -> dict[str, dict[str, dict]]:
    """{type: {name: details}}. With the state of Terraform, unknown roles, users and buckets are read in depth.

    Ignored: the default network of AWS, the roles of AWS itself, and default groups that nobody touched.
    """
    from botocore.exceptions import BotoCoreError, ClientError  # slow to import: only when needed
    try:
        return _ask(settings, state)
    except (BotoCoreError, ClientError) as error:
        raise DriftGuardError(f"The cloud stopped answering during the check ({type(error).__name__})") from error


def _ask(settings: Settings, state: dict[str, dict] | None) -> dict[str, dict[str, dict]]:
    import boto3

    ec2, s3, iam = (boto3.client(name, **settings.aws) for name in ("ec2", "s3", "iam"))

    def every(client, action: str, answer: str) -> list[dict]:
        return [item for page in client.get_paginator(action).paginate() for item in page[answer]]

    def unknown(kind: str, name: str) -> bool:
        return state is not None and name not in names_in(state, kind)

    networks = every(ec2, "describe_vpcs", "Vpcs")
    groups = [group for group in every(ec2, "describe_security_groups", "SecurityGroups") if not untouched_default(group)]
    return {
        "default network": {vpc["VpcId"]: {} for vpc in networks if vpc["IsDefault"]},
        "aws_vpc": {vpc["VpcId"]: {"name": vpc["VpcId"]} for vpc in networks if not vpc["IsDefault"]},
        "aws_security_group": {group["GroupId"]: {"name": group_name(group), "ingress": ingress_of(group)} for group in groups},
        "aws_s3_bucket": {bucket["Name"]: {"name": bucket["Name"], **(openings(s3, bucket["Name"]) if unknown("aws_s3_bucket", bucket["Name"]) else {})}
                          for bucket in s3.list_buckets()["Buckets"]},
        "aws_iam_role": {role["RoleName"]: {"name": role["RoleName"], **(
            {"assume_role_policy": json.dumps(role["AssumeRolePolicyDocument"]), **rights(iam, "role", role["RoleName"])}
            if unknown("aws_iam_role", role["RoleName"]) else {})}
            for role in every(iam, "list_roles", "Roles") if not role["Path"].startswith("/aws-service-role/")},
        "aws_iam_user": {user["UserName"]: {"name": user["UserName"], **(
            rights(iam, "user", user["UserName"]) if unknown("aws_iam_user", user["UserName"]) else {})}
            for user in every(iam, "list_users", "Users")},
    }


def group_name(group: dict) -> str:
    return f"default of {group.get('VpcId', '?')}" if group["GroupName"] == "default" else group["GroupName"]


def untouched_default(group: dict) -> bool:
    """AWS makes a "default" group in every network. It is normal as long as only its own members can enter."""
    return group["GroupName"] == "default" and all(
        not rule.get("IpRanges") and not rule.get("Ipv6Ranges") and not rule.get("PrefixListIds")
        and all(pair["GroupId"] == group["GroupId"] for pair in rule.get("UserIdGroupPairs", [])) for rule in group["IpPermissions"])


def rights(iam, kind: str, name: str) -> dict:
    """What an unknown role or user may do. A later change of these rights must be seen too."""
    who = {f"{kind.title()}Name": name}
    attached = getattr(iam, f"list_attached_{kind}_policies")(**who)["AttachedPolicies"]
    inline = getattr(iam, f"list_{kind}_policies")(**who)["PolicyNames"]
    return {"managed_policy_arns": sorted(policy["PolicyArn"] for policy in attached), "inline_policy": [
        {"name": policy, "policy": json.dumps(getattr(iam, f"get_{kind}_policy")(**who, PolicyName=policy)["PolicyDocument"], sort_keys=True)}
        for policy in sorted(inline)]}


def openings(s3, bucket: str) -> dict:
    """Who may use an unknown bucket: its policy and its access list."""
    from botocore.exceptions import ClientError
    try:
        policy = s3.get_bucket_policy(Bucket=bucket)["Policy"]
    except ClientError:  # it has no policy
        policy = ""
    grants = [{"uri": grant["Grantee"]["URI"], "id": "", "permissions": [grant["Permission"]]}
              for grant in s3.get_bucket_acl(Bucket=bucket)["Grants"] if grant["Grantee"].get("URI")]
    return {"policy": policy, "grant": grants}


def ingress_of(group: dict) -> list[dict]:
    """Write the rules of a group like Terraform does, so the same severity rules can read them."""
    return [{"protocol": rule["IpProtocol"], "from_port": rule.get("FromPort", 0), "to_port": rule.get("ToPort", 0),
             "cidr_blocks": [item["CidrIp"] for item in rule.get("IpRanges", [])],
             "ipv6_cidr_blocks": [item["CidrIpv6"] for item in rule.get("Ipv6Ranges", [])],
             "prefix_list_ids": [item["PrefixListId"] for item in rule.get("PrefixListIds", [])],
             "security_groups": [pair["GroupId"] for pair in rule.get("UserIdGroupPairs", [])]}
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
    """Networks, groups, buckets, roles and users that exist but are not in the Terraform state.

    Each one gives a change for "it exists", and one for each thing that it contains. The rules
    keep the most serious one.
    """
    changes = []
    for kind in NAME_IN_STATE:
        known = names_in(state, kind)
        for identity, details in real.get(kind, {}).items():
            if identity not in known:
                label = f"{kind} \"{details['name']}\" (not in the code)"
                changes.append(Change(label, kind, "*", "unmanaged", None, None, identity))
                changes += [Change(label, kind, name, "unmanaged", "" if isinstance(value, str) else [], value, identity)
                            for name, value in details.items() if name != "name" and value]
    return changes
