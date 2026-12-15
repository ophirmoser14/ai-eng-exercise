"""Generated outputs are Confidential (principle 9): git must ignore them, so they cannot be
committed by accident."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent

OUTPUTS = [
    "out/findings.json",
    "out/report.html",
    "reports/2026-12-01/findings.json",
    "elsewhere/findings.json",
    "elsewhere/report.html",
    "audit.jsonl",
    "audit-2026.jsonl",
]


@pytest.mark.skipif(
    shutil.which("git") is None or not (ROOT / ".git").exists(), reason="needs a git checkout"
)
@pytest.mark.parametrize("path", OUTPUTS)
def test_reports_and_audit_logs_are_ignored_by_git(path):
    # git check-ignore exits 0 when the path would be ignored; the path need not exist.
    # Fixed arguments: the git binary, a constant subcommand and a path from the list above.
    result = subprocess.run(  # noqa: S603
        ["git", "check-ignore", "--quiet", "--no-index", path],  # noqa: S607
        cwd=ROOT,
        check=False,
    )
    assert result.returncode == 0, f"{path} is not ignored by git"


def test_the_report_template_is_not_ignored():
    # A broad ignore rule once hid the HTML template itself (session 4)
    result = subprocess.run(  # noqa: S603
        ["git", "check-ignore", "--quiet", "--no-index", "src/govscan/templates/report.html.j2"],  # noqa: S607
        cwd=ROOT,
        check=False,
    )
    assert result.returncode == 1
