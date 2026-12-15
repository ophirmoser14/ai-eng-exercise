# 0008 Supply chain: hash-locked installs, dependency audit, secret scanning

**Status:** Accepted

## Context

`pyproject.toml` pins direct dependencies, but not what they pull in (MarkupSafe through Jinja, pytest's own dependencies), and a version pin alone does not prove the package's bytes are the ones reviewed. The plan also promised secret scanning and a dependency check in CI. A tool built for a bank should show the controls a bank would expect of its own build.

## Decision

- **Ranges in `pyproject.toml`, exact versions in the lock.** `pyproject.toml` states which versions are compatible (for example `pyyaml>=6.0.3,<7`); the lock states exactly what is installed and checked. This is how constitution principle 14's "pinned" is met. Exact pins in both files made every update a pair of changes that could not pass CI separately, which Dependabot's first run showed.
- **Hash-locked installs.** `requirements/ci.txt` locks every runtime and dev package, transitive ones included, and setuptools, the build tool, with SHA-256 hashes for every published file. It is generated from `pyproject.toml` with `pip-compile --generate-hashes` on Python 3.12, the CI version (dependency markers differ between Python versions). CI installs with `--require-hashes`, then builds the package itself with `--no-deps --no-build-isolation --no-index`, so the locked setuptools is used and nothing is downloaded unchecked, then runs `pip check`, which fails if `pyproject.toml` and the lock have drifted apart.
- **Dependency audit.** A CI job runs `pip-audit` on the lock and fails on any known vulnerability. It also runs weekly on a schedule, since vulnerabilities are disclosed without anyone pushing. pip-audit is installed from its own hash-locked file, `requirements/audit.txt`. It needs the network, so it runs only in CI; installing, scanning and testing govscan stay offline (principle 14).
- **Secret scanning.** A CI job scans the whole git history with gitleaks on every push and pull request, with findings redacted from the log. The gitleaks release is pinned by version and by the SHA-256 of its download, checked before it runs. GitHub's own secret scanning and push protection are also on for the repository; the CI job makes the control visible and reproducible from the repository itself.
- **Job hardening.** The workflow token is read-only, checkouts do not keep it in `.git/config` (no job pushes), and every job has a 10-minute timeout.
- **Updates.** Dependabot proposes weekly updates for GitHub Actions and the lock files, one pull request per update. Each arrives as a pull request that runs the checks above and is merged only after human review (principle 12).

## Alternatives considered

- **Pin MarkupSafe in `pyproject.toml`.** Closes the version gap, but not the integrity gap, and leaves pytest's dependencies unpinned.
- **The gitleaks GitHub Action.** Pinning the action's commit does not pin the gitleaks binary it downloads, and by default it scans only the pushed commits. Running the release directly pins exactly what runs.
- **Exact pins in `pyproject.toml` as well.** Tried first: Dependabot then opened one pull request per file for the same update, each failing `pip check` on its own.
- **Rely on GitHub's native secret scanning only.** Good coverage, but it lives in a setting a reviewer of the repository cannot see.

## Consequences

- The plain `pip install -e ".[dev]"` route takes the newest versions within the ranges, not the locked ones; the README gives the locked install for an exact match with CI.
- Changing a dependency means editing `pyproject.toml` and regenerating the lock (command in `AGENTS.md`); CI fails until both agree.
- The lock is resolved for Python 3.12 on Linux. Other platforms install from `pyproject.toml` as before, without hash checking.
- Dependabot security alerts and security updates are repository settings, not code; turning them on is recommended alongside this.
