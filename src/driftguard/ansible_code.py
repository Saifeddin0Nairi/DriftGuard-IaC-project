"""Read the Ansible tasks without Checkov.

Checkov silently skips a playbook with an encrypted value, a task without a name, handlers, and
the short form "get_url: url=... validate_certs=no". A task is a table with the name of a module
in it, so here every table of every YAML file is looked at, wherever it stands.
"""
from __future__ import annotations

import shlex
from pathlib import Path

import yaml

from .settings import ScanError

DOWNLOADS = {"get_url": ("url",), "unarchive": ("src",), "apt": ("deb",), "yum": ("name", "baseurl"), "dnf": ("name",), "uri": ("url",),
             "apt_key": ("url",), "rpm_key": ("key",), "yum_repository": ("baseurl",), "pip": ("name", "extra_args")}
CERTIFICATE = {"validate_certs": False, "sslverify": False, "validate_ssl": False}
SIGNATURE = {"allow_unauthenticated": True, "disable_gpg_check": True, "gpgcheck": False, "force": True}
WORDS = {"no": False, "false": False, "off": False, "0": False, "n": False, "f": False,
         "yes": True, "true": True, "on": True, "1": True, "y": True, "t": True}


class Loader(yaml.SafeLoader):
    """Accepts tags like !vault and !unsafe, and remembers the line of each table."""

    def table(self, node):
        yield (content := {})
        content.update(self.construct_mapping(node, deep=True))
        content["__line__"] = node.start_mark.line + 1


def any_tag(loader: Loader, suffix: str, node):
    if isinstance(node, yaml.MappingNode):
        return loader.construct_mapping(node, deep=True)
    return loader.construct_sequence(node, deep=True) if isinstance(node, yaml.SequenceNode) else str(node.value)


Loader.add_constructor("tag:yaml.org,2002:map", Loader.table)
Loader.add_multi_constructor("!", any_tag)


def findings(target: Path) -> list[dict]:
    """Unsafe downloads and packages: [{check, name, resource, file, line}]."""
    found = []
    for file in sorted([*target.rglob("*.yml"), *target.rglob("*.yaml")]):
        if ".git" in file.parts or not file.is_file():
            continue
        try:
            text = file.read_text("utf-8-sig")
            documents = [] if text.startswith("$ANSIBLE_VAULT;") else list(yaml.load_all(text, Loader))
        except (yaml.YAMLError, ValueError, OSError, RecursionError) as error:
            line = getattr(getattr(error, "problem_mark", None), "line", None)
            raise ScanError(f"DriftGuard cannot read {file.name}{f', line {line + 1}' if line is not None else ''}: it is not correct YAML") from error
        if text.startswith("$ANSIBLE_VAULT;"):
            found.append(item("DG-ANS-00", "Encrypted file, nobody can check it", "encrypted file", file, target, 1))
        for task in tables(documents):
            for module, options in modules_of(task):
                name = f"{module}: {task['name']}" if task.get("name") else module
                found += [item(check, title, name, file, target, task["__line__"]) for check, title in judge(module, options)]
    return found


def item(check: str, title: str, resource: str, file: Path, target: Path, line: int) -> dict:
    return {"check": check, "name": title, "resource": resource, "file": file.relative_to(target).as_posix(), "line": line}


def tables(value) -> list[dict]:
    """Every table, each one once: with the anchors of YAML, a small file can contain itself a million times."""
    found, seen, todo = [], set(), [value]
    while todo:
        part = todo.pop()
        if isinstance(part, (dict, list)) and id(part) not in seen:
            seen.add(id(part))
            found += [part] if isinstance(part, dict) else []
            todo += reversed(list(part.values() if isinstance(part, dict) else part))
    return found


def modules_of(task: dict) -> list[tuple[str, dict]]:
    """The modules that this table uses, with their options: get_url, ansible.builtin.get_url, action: get_url ..."""
    if "__line__" not in task:
        return []
    found = []
    for key, value in task.items():
        if key in ("action", "local_action"):
            name, _, rest = value.partition(" ") if isinstance(value, str) else (str(value.get("module", "")), "", value) if isinstance(value, dict) else ("", "", "")
            key, value = name, rest
        module = str(key).removeprefix("ansible.builtin.").removeprefix("ansible.legacy.")
        if module in DOWNLOADS:
            more = task.get("args") if isinstance(task.get("args"), dict) else {}
            found.append((module, {**options_of(value), **more}))
    return found


def options_of(value) -> dict:
    if isinstance(value, dict):
        return value
    if not isinstance(value, str):
        return {"name": value}
    try:
        words = shlex.split(value)
    except ValueError:
        words = value.split()
    return dict(word.split("=", 1) for word in words if "=" in word)


def switch(value):
    return WORDS.get(str(value).strip().lower(), value)


def judge(module: str, options: dict) -> list[tuple[str, str]]:
    found = []
    places = [str(place) for name in DOWNLOADS[module] for place in (options.get(name) if isinstance(options.get(name), list) else [options.get(name)])]
    if any("http://" in place.lower() for place in places):
        found.append(("DG-ANS-01", "Download without encryption"))
    if any(name in options and switch(options[name]) is wrong for name, wrong in CERTIFICATE.items()):
        found.append(("DG-ANS-02", "Certificate of the server not checked"))
    if any(name in options and switch(options[name]) is wrong for name, wrong in SIGNATURE.items() if name != "force" or module == "apt"):
        found.append(("DG-ANS-03", "Signature of the package not checked"))
    return found
