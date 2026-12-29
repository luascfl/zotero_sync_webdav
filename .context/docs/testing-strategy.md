---
type: doc
name: testing-strategy
description: Test frameworks, patterns, coverage requirements, and quality gates
category: testing
generated: 2026-04-30
status: filled
---

# Testing strategy

The repository maintains an automated `unittest` suite under `tests/` alongside Ruff linting, Python bytecode compilation, and shell/JS syntax checks. All checks run offline via the shared `./scripts/verify.sh` entrypoint in CI (`.github/workflows/tests.yml`) and locally via `.githooks/pre-commit`.

## Test types
- Unit tests: cover path resolution, filename normalization, hash cache behavior, response coercion, snapshot/folder sync, desktop assets, and filesystem decision helpers under `tests/` using temporary directories and isolation (`tests/test_000_isolation.py`).
- Integration tests: opt-in only, because they require real Zotero credentials and a mounted WebDAV folder.
- End-to-end tests: not defined yet. They should not be introduced until the script has a safe fixture or fake Zotero boundary.

## Running tests
- Install dev/lint dependencies (Ruff, required by `./scripts/verify.sh` and `.githooks/pre-commit`):
  ```bash
  python3 -m pip install -r requirements-dev.txt
  ```
- Enable the tracked pre-commit hook once per clone:
  ```bash
  git config core.hooksPath .githooks
  ```
- Full local verification (shared script executed by `.github/workflows/tests.yml` and `.githooks/pre-commit`):
  ```bash
  ./scripts/verify.sh
  ```

## Quality gates
Both `.github/workflows/tests.yml` and `.githooks/pre-commit` invoke `./scripts/verify.sh`, which requires `ruff` on `PATH` and enforces these offline gates:
- `ruff check --select E4,E7,E9,F .`
- Dynamic `bash -n` syntax checks across all repository shell scripts (`.githooks/pre-commit`, root `*.sh`, and `scripts/*.sh`)
- `python3 -c "import inspect, zotero_sync_webdav as z; assert 'upload_timeout' in inspect.signature(z.zotero.Zotero.__init__).parameters; z.resolve_pyzotero_upload_timeout()"`
- `python3 -m py_compile zotero_sync_webdav.py zotero_storage_quota_audit.py bench_web_cache_selection.py`
- `bash -n <(python3 -c "from pathlib import Path; import zotero_sync_webdav as z; print(z.render_launcher_script(Path(z.__file__).resolve(), 'python3'))")`
- `node --check zotero_sync_recognizer/bootstrap.js`
- `sha256sum -c zotero-sync-recognizer.xpi.sha256`
- `python3 -m unittest discover -s tests`

## Test boundaries
- Unit tests must not require `ZOTERO_API_KEY`, a live Zotero account, or a mounted WebDAV folder.
- Tests should use temporary directories for filesystem cases.
- Tests should verify negative cases, especially missing env, destination collision, unreadable file, malformed API response, and failed copy or rename.
