"""Append-only, hash-chained audit log of triage decisions (constitution principle 11).

The log is a JSON Lines file. Each entry records its position (``seq``), the hash of the entry
before it (``prev_hash``) and its own ``hash``: the SHA-256 of the entry's canonical JSON without
the ``hash`` field. Changing, deleting, inserting or reordering any entry breaks the chain, and
``verify`` reports the first line where it breaks.

What the chain cannot show on its own: entries cut off the end, or a whole log rewritten from
scratch. To catch those, keep a copy of the head hash (the last entry's hash, which ``verify``
prints) somewhere else, and later check that the log still contains it (``require_entry``, or
``govscan audit verify --contains``). Signing entries would close the gap but needs a secret
key, which this offline tool deliberately does not hold (principle 14).
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

try:
    import fcntl
except ImportError:  # Windows: scanning and verifying still work; appending needs a file lock
    fcntl = None  # type: ignore[assignment]

GENESIS = "0" * 64
CHAIN_FIELDS = ("seq", "prev_hash", "hash")


class AuditError(Exception):
    """The audit log is missing, unreadable or fails verification."""


@dataclass(frozen=True)
class AuditLog:
    """A verified log: its entries in order and its head hash."""

    entries: tuple[dict[str, Any], ...]
    head: str


def _entry_hash(entry: dict[str, Any]) -> str:
    body = {k: v for k, v in entry.items() if k != "hash"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _verify_lines(lines: list[str]) -> AuditLog:
    entries: list[dict[str, Any]] = []
    prev = GENESIS
    for number, line in enumerate(lines, start=1):
        where = f"line {number}"
        try:
            entry = json.loads(line)
        except json.JSONDecodeError as exc:
            raise AuditError(f"{where}: not valid JSON ({exc.msg})") from None
        if not isinstance(entry, dict) or any(f not in entry for f in CHAIN_FIELDS):
            raise AuditError(f"{where}: missing {', '.join(CHAIN_FIELDS)}")
        if type(entry["seq"]) is not int or entry["seq"] != number:
            raise AuditError(f"{where}: expected seq {number}, found {entry['seq']!r}")
        if entry["prev_hash"] != prev:
            raise AuditError(f"{where}: prev_hash does not match the entry before it")
        if entry["hash"] != _entry_hash(entry):
            raise AuditError(f"{where}: hash does not match the entry's content")
        entries.append(entry)
        prev = entry["hash"]
    return AuditLog(tuple(entries), prev)


def _lines(text: str) -> list[str]:
    if text and not text.endswith("\n"):
        raise AuditError("last line is incomplete (the log may have been cut off mid-write)")
    return text.splitlines()


def verify(path: Path) -> AuditLog:
    """Read and verify the whole log. Raises AuditError at the first problem."""
    if not path.is_file():
        raise AuditError(f"{path}: audit log not found")
    with path.open("rb") as handle:
        if fcntl is not None:
            # Shared lock: wait for any append in progress, so a half-written line is never
            # mistaken for tampering; other readers are not blocked
            fcntl.flock(handle, fcntl.LOCK_SH)
        data = handle.read()
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise AuditError(f"{path}: not valid UTF-8") from None
    try:
        return _verify_lines(_lines(text))
    except AuditError as exc:
        raise AuditError(f"{path} {exc}") from None


def require_entry(log: AuditLog, expected_hash: str) -> None:
    """Fail unless an entry with this hash is still in the log.

    Keep a copy of the head hash somewhere else (a CI job, a second reviewer). Later, the log may
    have grown, but that entry must still be in it; if not, entries were cut from the end or the
    log was rewritten. This closes the gap a plain hash chain leaves, given a saved hash.
    """
    if not any(entry["hash"] == expected_hash for entry in log.entries):
        raise AuditError(
            f"no entry has hash {expected_hash}: since that hash was recorded, entries were "
            "removed from the end or the log was rewritten"
        )


def append(path: Path, record: dict[str, Any]) -> dict[str, Any]:
    """Verify the log, then add one entry chained to the last. Creates the log if needed.

    An exclusive lock stops two reviewers appending at once and forking the chain. The new file
    is readable by its owner only, since decisions describe where data is exposed (principle 9).
    """
    if fcntl is None:
        raise AuditError("recording decisions needs file locking, available on macOS and Linux")
    clash = sorted(set(record) & set(CHAIN_FIELDS))
    if clash:
        raise ValueError(f"record may not set {', '.join(clash)}")
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(fd, "r+", encoding="utf-8", newline="") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        handle.seek(0)
        try:
            log = _verify_lines(_lines(handle.read()))
        except AuditError as exc:
            raise AuditError(f"{path} {exc}; nothing was appended") from None
        entry = {**record, "seq": len(log.entries) + 1, "prev_hash": log.head}
        entry["hash"] = _entry_hash(entry)
        handle.write(json.dumps(entry, sort_keys=True, ensure_ascii=False) + "\n")
        handle.flush()
        os.fsync(handle.fileno())
    return entry
