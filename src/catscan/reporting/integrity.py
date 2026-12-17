"""Evidence integrity: SHA-256 manifest for the ``evidence/`` folder (offline, no network).

``seal`` writes ``SHA256SUMS.txt`` (``<hash>  <relative path>``, the format of ``sha256sum``);
``verify`` recomputes every hash and reports files that are modified, missing or not listed.

Design notes
* Text files (.txt/.json/.html/.md/.csv) are hashed after converting CRLF to LF. Git on Windows
  may check files out with CRLF, and the same evidence must verify on every machine. For a text
  file that contains CRLF the value therefore differs from the raw ``sha256sum`` of the file;
  all other files are hashed byte for byte.
* The manifest itself is never listed (it cannot contain its own hash).
* The manifest is untrusted input when verifying: absolute paths and ``..`` are rejected so it
  cannot make CatScan read files outside the evidence folder. A path listed twice is rejected
  too, because only one of the two hashes could be checked.
* Symbolic links (and anything else that leads outside the folder, such as a Windows junction)
  are rejected by both ``seal`` and ``verify``: the manifest must describe files that are really
  in the folder.
* A manifest detects accidental or later changes. It does not prove *who* made the evidence;
  someone who edits a file can also regenerate the manifest. The Git history is the second
  witness, which is why both are kept.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

SUMS_NAME = "SHA256SUMS.txt"
TEXT_SUFFIXES = frozenset({".txt", ".json", ".html", ".md", ".csv"})
IGNORED_NAMES = frozenset({SUMS_NAME, ".gitkeep"})
_LINE = re.compile(r"^([0-9a-f]{64})  (.+)$")


class IntegrityError(ValueError):
    """The manifest is missing, unreadable or malformed."""


@dataclass
class VerifyResult:
    ok: list[str] = field(default_factory=list)
    modified: list[str] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)
    new: list[str] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return not (self.modified or self.missing or self.new)


def file_digest(path: Path) -> str:
    data = path.read_bytes()
    if path.suffix.lower() in TEXT_SUFFIXES:
        data = data.replace(b"\r\n", b"\n")
    return hashlib.sha256(data).hexdigest()


def _evidence_files(directory: Path) -> dict[str, Path]:
    found: dict[str, Path] = {}
    root = directory.resolve()
    for p in sorted(directory.rglob("*")):
        if p.is_symlink() or not p.resolve().is_relative_to(root):
            raise IntegrityError(f"{p.relative_to(directory).as_posix()}: link rejected, "
                                 "evidence must be regular files inside the folder")
        if p.is_file() and p.name not in IGNORED_NAMES:
            found[p.relative_to(directory).as_posix()] = p
    return found


def seal(directory: str | Path, sums_path: str | Path | None = None) -> tuple[Path, int]:
    directory = Path(directory)
    if not directory.is_dir():
        raise IntegrityError(f"{directory} is not a folder")
    out = Path(sums_path) if sums_path else directory / SUMS_NAME
    files = _evidence_files(directory)
    lines = [f"{file_digest(p)}  {rel}\n" for rel, p in files.items()]
    out.write_text("".join(lines), encoding="utf-8", newline="\n")
    return out, len(files)


def parse_sums(sums_path: str | Path) -> dict[str, str]:
    try:
        text = Path(sums_path).read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise IntegrityError(f"cannot read {sums_path}: {exc.strerror or exc}") from None
    entries: dict[str, str] = {}
    for number, raw in enumerate(text.splitlines(), start=1):
        if not raw.strip():
            continue
        match = _LINE.match(raw)
        if not match:
            raise IntegrityError(f"{sums_path} line {number} is not '<sha256>  <path>'")
        digest, rel = match.groups()
        pure = PurePosixPath(rel)
        if pure.is_absolute() or ".." in pure.parts or "\\" in rel or re.match(r"^[A-Za-z]:", rel):
            raise IntegrityError(f"{sums_path} line {number}: unsafe path rejected")
        if rel in entries:
            raise IntegrityError(f"{sums_path} line {number}: duplicate entry rejected")
        entries[rel] = digest
    return entries


def verify(directory: str | Path, sums_path: str | Path | None = None) -> VerifyResult:
    directory = Path(directory)
    if not directory.is_dir():
        raise IntegrityError(f"{directory} is not a folder")
    expected = parse_sums(sums_path or directory / SUMS_NAME)
    actual = _evidence_files(directory)
    result = VerifyResult()
    for rel, digest in expected.items():
        path = actual.get(rel)
        if path is None:
            result.missing.append(rel)
        elif file_digest(path) == digest:
            result.ok.append(rel)
        else:
            result.modified.append(rel)
    result.new = sorted(set(actual) - set(expected))
    return result
