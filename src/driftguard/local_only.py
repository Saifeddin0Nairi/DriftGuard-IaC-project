"""The lock on the code itself: it may only reach the emulator on this computer.

terraform.py removes the real AWS profile and closes the way to the internet with environment
variables. But a provider block in the code can set its own profile and its own network, and a
provisioner can start any program. So only what is known here is accepted, and it is checked
two times: in the files before Terraform starts, and in the plan before anything is written.
"""
from __future__ import annotations

from pathlib import Path

from .hcl import Block, plain, read_blocks
from .settings import DriftGuardError

TOP = {"terraform", "provider", "variable", "locals", "output", "resource", "data", "module", "moved", "import", "removed", "check"}
SETTINGS = {"alias", "region", "access_key", "secret_key", "skip_credentials_validation", "skip_metadata_api_check",
            "skip_region_validation", "skip_requesting_account_id", "max_retries", "s3_use_path_style"}
SOURCE = "hashicorp/aws"


def refuse(problems: list[str]) -> None:
    if problems:
        raise DriftGuardError("REFUSED: this code could leave the local lab, or start a program. Nothing was done.\n"
                              + "\n".join(f"    {problem}" for problem in problems))


def check_code(folder: Path) -> None:
    """Before Terraform starts."""
    refuse([f"{file.name}:{block.line}: {why}" for file, block in read_blocks(folder) for why in problems_of(block, file, folder)])


def problems_of(block: Block, file: Path, folder: Path) -> list[str]:
    if block.kind not in TOP:
        return [f"unknown block \"{block.kind}\""]
    found = [f"{part.kind}: the code may not start a program" for part in block.all() if part.kind in ("provisioner", "connection")]
    if block.kind == "provider":
        found += provider_problems(block)
    if block.kind == "module":
        found += module_problems(block, file, folder)
    if block.kind == "terraform":
        found += terraform_problems(block)
    for part in block.all():
        if part.kind in ("resource", "data") and part.labels and not known_type(part.kind, part.labels[0]):
            found.append(f"{part.kind} \"{part.labels[0]}\" does not belong to the AWS provider")
    return found


def known_type(kind: str, name: str) -> bool:
    return name.startswith("aws_") or (kind == "resource" and name == "terraform_data")


def provider_problems(block: Block) -> list[str]:
    if block.labels != ["aws"]:
        return [f"provider \"{' '.join(block.labels)}\" is not known"]
    found = [f"provider \"aws\" may not set {name}" for name in block.arguments if name not in SETTINGS]
    found += [f"provider \"aws\" may not contain {part.kind}" for part in block.blocks if part.kind not in ("endpoints", "default_tags")]
    if {plain(block.arguments.get(name)) for name in ("access_key", "secret_key")} != {"testing"}:
        found.append('provider "aws" must use the fake keys "testing"')
    addresses = [value for part in block.blocks if part.kind == "endpoints" for value in part.arguments.values()]
    if not addresses or set(addresses) != {"var.aws_endpoint"}:
        found.append('provider "aws" must use var.aws_endpoint for every service')
    return found


def module_problems(block: Block, file: Path, folder: Path) -> list[str]:
    source = plain(block.arguments.get("source")) or ""
    if not source.startswith(("./", "../")):
        return [f"module \"{' '.join(block.labels)}\" does not come from a folder of this project"]
    if not (file.parent / source).resolve().is_relative_to(folder.resolve()):
        return [f"module \"{' '.join(block.labels)}\" is outside of {folder.name}, so nobody checks it"]
    return []


def terraform_problems(block: Block) -> list[str]:
    found = [f"terraform may not set {name}" for name in block.arguments if name != "required_version"]
    for part in block.blocks:
        if part.kind == "required_providers":
            wanted = f'"{SOURCE}"'
            found += [f"the provider \"{name}\" is not known" for name, value in part.arguments.items()
                      if name != "aws" or wanted not in value.replace("registry.terraform.io/", "")]
        elif part.kind != "backend" or part.labels != ["local"] or part.arguments:
            found.append(f"the state must stay in the local file that DriftGuard gives ({part.kind} {' '.join(part.labels)})")
    return found


def check_plan(plan: dict) -> None:
    """Before a plan is applied. This time Terraform itself has read the code."""
    found, configuration = [], plan.get("configuration", {})
    for name, provider in configuration.get("provider_config", {}).items():
        if provider.get("full_name", "").endswith("/builtin/terraform"):
            continue
        values = provider.get("expressions", {})
        addresses = [value.get("references") for block in values.get("endpoints", []) for value in block.values()]
        if not provider.get("full_name", "").endswith(f"/{SOURCE}") or set(values) - SETTINGS - {"endpoints", "default_tags"}:
            found.append(f"provider {name} is not the local one")
        elif {values.get(key, {}).get("constant_value") for key in ("access_key", "secret_key")} != {"testing"}:
            found.append(f"provider {name} does not use the fake keys")
        elif not addresses or any(address != ["var.aws_endpoint"] for address in addresses):
            found.append(f"provider {name} has another address")
    refuse(found + [f"{address} starts a program" for address in with_programs(configuration.get("root_module", {}))])


def with_programs(module: dict) -> list[str]:
    found = [item["address"] for item in module.get("resources", []) if item.get("provisioners")]
    return found + [address for call in module.get("module_calls", {}).values() for address in with_programs(call.get("module", {}))]
