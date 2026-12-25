"""A small reader for Terraform files: which blocks they contain, with which arguments.

DriftGuard needs it before the first Terraform command, because "terraform plan" already starts
the providers. The reader calculates nothing and never guesses: what it cannot read is an error.
"""
from __future__ import annotations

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


def refuse_links(folder: Path) -> None:
    """The scanners do not follow a link to another folder, but Terraform does. Its code would not be read."""
    for place, names, _ in os.walk(folder):
        for name in names:
            link = Path(place) / name
            if (link.is_symlink() or link.is_junction()) and any(next(link.resolve().rglob(end), None) for end in ("*.tf", "*.yml", "*.yaml")):
                raise ScanError(f"{name} is a link to another folder with code. DriftGuard cannot read it. Copy the code in the project.")


def read_blocks(folder: Path) -> list[tuple[Path, Block]]:
    """Every block at the top of every .tf file, also in the folders inside."""
    refuse_links(folder)
    found = []
    for file in sorted(folder.rglob("*.tf")):
        if ".terraform" in file.parts:
            continue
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
