"""A small reader for Terraform files: which blocks they contain, with which arguments.

DriftGuard needs it before the first Terraform command, because "terraform plan" already starts
the providers. The reader calculates nothing and never guesses: what it cannot read is an error.
"""
from __future__ import annotations

import json
import os
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

from .settings import ScanError

SPACE = re.compile(r"(?:[ \t\r]|#[^\n]*|//[^\n]*|/\*.*?\*/)*", re.S)
LINES = re.compile(r"(?:\s|#[^\n]*|//[^\n]*|/\*.*?\*/)*", re.S)
NAME = re.compile(r"[^\W\d][\w-]*")
HEREDOC = re.compile(r"<<-?([^\W\d][\w-]*)\r?\n")
CLOSE = {"(": ")", "[": "]", "{": "}"}


@dataclass
class Block:
    kind: str                                               # resource, provider, ingress ...
    labels: list[str]
    line: int
    arguments: dict[str, str] = field(default_factory=dict)  # name: text of the value
    blocks: list["Block"] = field(default_factory=list)

    def all(self) -> Iterator["Block"]:
        """This block and every block inside it."""
        yield self
        for block in self.blocks:
            yield from block.all()


class Reader:
    def __init__(self, text: str):
        self.text, self.at = text, 0

    def fail(self, why: str):
        raise ValueError(f"line {self.line()}: {why}")

    def line(self) -> int:
        return self.text.count("\n", 0, self.at) + 1

    def skip(self, pattern: re.Pattern) -> str:
        """Move behind the pattern. Returns the next character, or nothing at the end."""
        self.at = pattern.match(self.text, self.at).end()
        return self.text[self.at:self.at + 1]

    def name(self) -> str:
        found = NAME.match(self.text, self.at) or self.fail("a name is missing")
        self.at = found.end()
        return found[0]

    def body(self, inside: bool) -> tuple[dict[str, str], list[Block]]:
        arguments, blocks = {}, []
        while (char := self.skip(LINES)) and char != "}":
            line, name = self.line(), self.name()
            if self.skip(SPACE) == "=":
                self.at += 1
                arguments[name] = self.value()
                continue
            labels = []
            while (char := self.skip(SPACE)) != "{":
                labels.append(self.string()[1:-1] if char == '"' else self.name())
            self.at += 1
            blocks.append(Block(name, labels, line, *self.body(inside=True)))
        if inside != (char == "}"):
            self.fail("a block is not closed" if inside else "a bracket has no beginning")
        self.at += inside
        return arguments, blocks

    def value(self) -> str:
        """Everything until the end of the line, or until the end of the brackets that it opens."""
        self.skip(SPACE)
        start = self.at
        while (char := self.skip(SPACE)) and char not in "\n}":
            self.piece(char)
        return self.text[start:self.at].strip()

    def piece(self, char: str) -> None:
        if char == '"':
            self.string()
        elif char in CLOSE:
            self.at += 1
            self.inside(CLOSE[char])
        elif found := HEREDOC.match(self.text, self.at):
            end = re.compile(rf"^[ \t]*{re.escape(found[1])}[ \t\r]*$", re.M).search(self.text, found.end())
            self.at = end.end() if end else self.fail("a long text is not closed")
        elif char in ")]":
            self.fail("a bracket has no beginning")
        else:
            self.at += 1

    def inside(self, end: str) -> None:
        while (char := self.skip(LINES)) != end:
            if not char:
                self.fail("a bracket is not closed")
            self.piece(char)
        self.at += 1

    def string(self) -> str:
        start = self.at
        self.at += 1
        while (char := self.text[self.at:self.at + 1]) != '"':
            if char in ("", "\n"):
                self.fail("a text is not closed")
            if char == "\\":
                self.at += 2
            elif self.text[self.at:self.at + 3] in ("$${", "%%{"):
                self.at += 3
            elif self.text[self.at:self.at + 2] in ("${", "%{"):
                self.at += 2
                self.inside("}")
            else:
                self.at += 1
        self.at += 1
        return self.text[start:self.at]


def unreadable(error: OSError) -> None:
    """For os.walk(): without this function, it skips a folder that it cannot open, and says nothing."""
    raise ScanError(f"DriftGuard cannot read the folder {Path(error.filename).name} ({type(error).__name__})") from error


def refuse_unread(folder: Path) -> None:
    """Code that Terraform can use, but that the gate would not read. The answer must not be "passed"."""
    top = folder.resolve()
    for place, names, files in os.walk(folder, onerror=unreadable):
        here = Path(place)
        # Nobody reviews the working folder of Terraform. For Windows, .Terraform is the same name.
        own = ".terraform" in str(here.relative_to(folder)).lower().split(os.sep)
        for link in (here / name for name in names):
            # A symbolic link that stays in the folder is fine: its files are read at their real place.
            leaves = link.is_junction() or link.is_symlink() and not link.resolve().is_relative_to(top)
            if leaves and not (own and next(link.rglob("*.tf"), None) is None):  # Terraform links its providers itself
                raise ScanError(f"{link.name} is a link to another folder, and nobody checks what is in it. Copy the files in the project.")
        if "terraform.d" in map(str.lower, names):
            raise ScanError("The folder terraform.d can contain a provider, a program that Terraform starts. Delete that folder.")
        if own and (code := [name for name in files if name.endswith(".tf")]):
            raise ScanError(f"{code[0]} is in the folder .terraform. Terraform can use it, but nobody checks it.\nDelete that folder: \"terraform init\" makes it again.")
        for name in files:
            if own and name.lower() == "modules.json":
                refuse_moved_modules(here / name)


def refuse_moved_modules(file: Path) -> None:
    """In this list, "terraform init" writes the folder of each module. A changed list sends Terraform to other code."""
    try:
        modules = {item["Key"]: item for item in json.loads(file.read_text("utf-8"))["Modules"]}
        for key, item in modules.items():
            parent = key.rpartition(".")[0]
            wanted = os.path.join(modules[parent]["Dir"] if parent else ".", item["Source"])
            if set(item) - {"Key", "Source", "Version", "Dir"} or os.path.normpath(item["Dir"]) != os.path.normpath(wanted):
                raise ValueError(f"the module \"{key}\" is not in the folder that the code names")
    except (ValueError, KeyError, TypeError, AttributeError) as error:
        raise ScanError(f"modules.json in the folder .terraform is wrong: {error}.\nDelete that folder: \"terraform init\" makes it again.") from error


def read_blocks(folder: Path) -> list[tuple[Path, Block]]:
    """Every block at the top of every .tf file, also in the folders inside."""
    refuse_unread(folder)
    found = []
    for file in sorted(folder.rglob("*.tf")):
        try:
            arguments, blocks = Reader(file.read_text("utf-8-sig")).body(inside=False)
            if arguments:
                raise ValueError("a value stands outside of a block")
        except (ValueError, OSError) as error:  # a text that is not UTF-8 is a ValueError too
            raise ScanError(f"DriftGuard cannot read {file.name}, {error}") from error
        found += [(file, block) for block in blocks]
    return found


def plain(value: str | None) -> str | None:
    """The text of a simple string. Nothing when it must be calculated."""
    return value[1:-1] if value and re.fullmatch(r'"[^"\\$%]*"', value) else None
