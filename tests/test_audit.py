import json
import os
import stat
from pathlib import Path

import pytest

from govscan.audit import GENESIS, AuditError, append, verify
from govscan.cli import main


def decision(finding_id: str, decision: str = "dismiss", reason: str = "a reason") -> dict:
    """A well-formed triage record, so the CLI's entry checks pass."""
    return {
        "type": "triage",
        "finding_id": finding_id,
        "subject": "s",
        "fingerprint": "f" * 64,
        "decision": decision,
        "reason": reason,
        "reviewer": "r",
        "os_user": "u",
        "recorded_at": "2026-12-01T00:00:00+00:00",
        "scan_as_of": "2026-12-01",
        "review_by": "2027-03-01",
    }


@pytest.fixture
def log(tmp_path: Path) -> Path:
    path = tmp_path / "audit.jsonl"
    for n in range(1, 4):
        append(path, decision(f"R1-0000000{n}", reason=f"r{n}"))
    return path


def _lines(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def _write(path: Path, entries: list[dict]) -> None:
    path.write_text("".join(json.dumps(e, sort_keys=True) + "\n" for e in entries), "utf-8")


def test_entries_are_numbered_and_chained_from_genesis(log):
    entries = _lines(log)
    assert [e["seq"] for e in entries] == [1, 2, 3]
    assert entries[0]["prev_hash"] == GENESIS
    assert entries[1]["prev_hash"] == entries[0]["hash"]
    assert entries[2]["prev_hash"] == entries[1]["hash"]
    result = verify(log)
    assert len(result.entries) == 3
    assert result.head == entries[2]["hash"]


def test_editing_any_field_of_any_entry_is_detected(log):
    for index in range(3):
        for field in ("reason", "decision", "finding_id"):
            entries = _lines(log)
            original = json.dumps(entries)
            entries[index][field] += "x"
            tampered = log.with_name(f"t{index}{field}.jsonl")
            _write(tampered, entries)
            with pytest.raises(AuditError, match=f"line {index + 1}: hash does not match"):
                verify(tampered)
            assert json.dumps(_lines(log)) == original


def test_edit_with_recomputed_hash_is_caught_by_the_next_entry(log):
    from govscan.audit import _entry_hash

    entries = _lines(log)
    entries[0]["reason"] = "rewritten"
    entries[0]["hash"] = _entry_hash(entries[0])
    _write(log, entries)
    with pytest.raises(AuditError, match="line 2: prev_hash does not match"):
        verify(log)


def test_deleting_an_entry_is_detected(log):
    entries = _lines(log)
    _write(log, [entries[0], entries[2]])
    with pytest.raises(AuditError, match="line 2: expected seq 2, found 3"):
        verify(log)


def test_reordering_entries_is_detected(log):
    entries = _lines(log)
    _write(log, [entries[1], entries[0], entries[2]])
    with pytest.raises(AuditError, match="line 1: expected seq 1"):
        verify(log)


def test_inserting_an_entry_is_detected(log):
    entries = _lines(log)
    _write(log, [entries[0], dict(entries[1]), entries[1], entries[2]])
    with pytest.raises(AuditError, match="line 3: expected seq 3, found 2"):
        verify(log)


def test_truncated_or_garbled_lines_are_detected(log):
    text = log.read_text(encoding="utf-8")
    log.write_text(text[:-10], encoding="utf-8")
    with pytest.raises(AuditError, match="incomplete"):
        verify(log)
    log.write_text(text + "not json\n", encoding="utf-8")
    with pytest.raises(AuditError, match="line 4: not valid JSON"):
        verify(log)


def test_removing_whole_entries_from_the_end_passes_but_changes_the_head(log):
    # The documented limit of a plain chain: only the head hash, kept elsewhere, reveals this
    head = verify(log).head
    _write(log, _lines(log)[:2])
    assert verify(log).head != head


def test_append_refuses_to_extend_a_broken_log(log):
    entries = _lines(log)
    entries[1]["reason"] = "edited"
    _write(log, entries)
    before = log.read_bytes()
    with pytest.raises(AuditError, match="nothing was appended"):
        append(log, {"finding_id": "R1-x", "decision": "dismiss", "reason": "r"})
    assert log.read_bytes() == before


def test_records_cannot_set_chain_fields(tmp_path):
    with pytest.raises(ValueError, match="may not set"):
        append(tmp_path / "a.jsonl", {"seq": 1, "hash": "0"})


@pytest.mark.skipif(os.name != "posix", reason="POSIX file modes")
def test_new_log_is_readable_by_its_owner_only(log):
    assert stat.S_IMODE(log.stat().st_mode) == 0o600


def test_cli_verify_reports_intact_log_and_head_hash(log, capsys):
    assert main(["audit", "verify", str(log)]) == 0
    out = capsys.readouterr().out
    assert "3 entries" in out
    assert verify(log).head in out


def test_cli_verify_exits_3_on_tampering_or_missing_log(log, tmp_path, capsys):
    entries = _lines(log)
    entries[2]["decision"] = "accept"
    _write(log, entries)
    assert main(["audit", "verify", str(log)]) == 3
    assert "line 3: hash does not match" in capsys.readouterr().err
    assert main(["audit", "verify", str(tmp_path / "missing.jsonl")]) == 3


def _append_many(path: str, worker: int) -> None:
    for n in range(25):
        append(Path(path), {"finding_id": f"R1-{worker}-{n}", "decision": "dismiss", "reason": "r"})


def test_concurrent_appends_from_separate_processes_keep_one_chain(tmp_path):
    import multiprocessing

    path = tmp_path / "audit.jsonl"
    context = multiprocessing.get_context("spawn")
    workers = [context.Process(target=_append_many, args=(str(path), w)) for w in range(6)]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join(timeout=60)
        assert worker.exitcode == 0
    assert len(verify(path).entries) == 150


def test_without_file_locking_append_refuses_and_writes_nothing(tmp_path, monkeypatch):
    import govscan.audit

    monkeypatch.setattr(govscan.audit, "fcntl", None)
    with pytest.raises(AuditError, match="needs file locking"):
        append(tmp_path / "a.jsonl", {"decision": "dismiss"})
    assert not (tmp_path / "a.jsonl").exists()


def test_verify_waits_for_an_append_in_progress(log):
    import fcntl
    import threading

    result: list = []
    with log.open("a", encoding="utf-8") as writer:
        fcntl.flock(writer, fcntl.LOCK_EX)
        writer.write('{"half": ')  # a write in progress, not yet a whole line
        writer.flush()
        reader = threading.Thread(target=lambda: result.append(len(verify(log).entries)))
        reader.start()
        reader.join(timeout=0.5)
        assert reader.is_alive(), "verify read the log while it was being written"
        # Finish the write as append would: roll back the partial line, release the lock
        writer.truncate(log.stat().st_size - len('{"half": '))
    reader.join(timeout=5)
    assert result == [3]


def test_contains_passes_as_the_log_grows_and_fails_after_truncation(log, capsys):
    saved = verify(log).head
    append(log, decision("R1-00000004"))
    assert main(["audit", "verify", str(log), "--contains", saved]) == 0
    _write(log, _lines(log)[:2])
    assert main(["audit", "verify", str(log), "--contains", saved]) == 3
    assert "removed from the end or the log was rewritten" in capsys.readouterr().err


def test_contains_fails_when_the_log_is_rewritten_from_scratch(log):
    saved = verify(log).head
    log.unlink()
    for n in range(1, 4):
        append(log, decision(f"R1-0000000{n}", "accept", "forged"))
    assert main(["audit", "verify", str(log), "--contains", saved]) == 3


def test_contains_rejects_something_that_is_not_a_hash(log, capsys):
    with pytest.raises(SystemExit):
        main(["audit", "verify", str(log), "--contains", "abc"])
    assert "not a SHA-256 hash" in capsys.readouterr().err
