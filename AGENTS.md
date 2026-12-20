# AGENTS.md

## Project role
This repository contains automation scripts for a personal Linux Zotero/WebDAV workflow. The scripts are not separate products. Treat the synchronizer as the primary workflow and the diagnostic, duplicate cleanup, and Obsidian mirror scripts as supporting utilities.

## Operating constraints
- Target environment: Linux with a mounted WebDAV folder.
- Primary runtime: Python 3.
- External systems: Zotero API, local Zotero storage, mounted WebDAV directory, optional Obsidian vault folder.
- Automation goal: the main synchronizer should run unattended once configured. Do not add manual confirmation gates to the normal sync path unless a story explicitly asks for an emergency guardrail.
- Secrets belong in `.env` or `~/.config/zotero_sync_webdav/zotero_sync.env`. Never commit secrets.

## Current commands
- Lint check (Pyflakes and error rules, matching CI):
  ```bash
  ruff check --select E4,E7,E9,F .
  ```
- Enable repository Git hooks (runs pre-commit verification automatically):
  ```bash
  git config core.hooksPath .githooks
  ```
- Install pinned runtime and dev/lint dependencies (required for local verification and pre-commit):
  ```bash
  python3 -m pip install -r requirements.txt
  python3 -m pip install -r requirements-dev.txt
  ```
- Verify Pyzotero upload timeout support:
  ```bash
  python3 -c "import inspect, zotero_sync_webdav as z; assert 'upload_timeout' in inspect.signature(z.zotero.Zotero.__init__).parameters; z.resolve_pyzotero_upload_timeout()"
  ```
- Full offline verification (shared entrypoint executed by `.github/workflows/tests.yml` and `.githooks/pre-commit`):
  ```bash
  ./scripts/verify.sh
  ```
- Run unit tests:
  ```bash
  python3 -m unittest discover -s tests
  ```
- Rebuild desktop recognizer XPI and SHA-256 checksum (required whenever `zotero_sync_recognizer/` changes):
  ```bash
  python3 zotero_sync_webdav.py build-xpi
  ```
- Verify tracked XPI checksum:
  ```bash
  sha256sum -c zotero-sync-recognizer.xpi.sha256
  ```
- Main sync:
  ```bash
  python3 zotero_sync_webdav.py
  ```
- Diagnostics:
  ```bash
  python3 zotero_sync_webdav.py diagnostico
  ```
- Desktop recognizer plugin health check (authenticated):
  ```bash
  python3 zotero_sync_webdav.py plugin-ping
  ```
- Duplicate removal dry run (mutating subcommands default to dry-run; pass `--apply` to commit changes):
  ```bash
  python3 zotero_sync_webdav.py remove-duplicatas --dry-run
  ```
- Duplicate removal real run (moves attachments to the Zotero trash, recoverable from the app; `--executar` remains as a deprecated alias for `--apply`):
  ```bash
  python3 zotero_sync_webdav.py remove-duplicatas --apply
  ```
- Read-only duplicates report (same-content PDFs classified against Zotero collections, plus bibliographic duplicates; changes nothing):
  ```bash
  python3 zotero_sync_webdav.py duplicatas-relatorio
  ```
- Setup autostart:
  ```bash
  python3 zotero_sync_webdav.py setup-autostart
  ```
- Obsidian setup (preview by default; pass `--apply` to write changes; `--target` defaults to `auto`):
  ```bash
  python3 zotero_sync_webdav.py obsidian-setup --bundle <path> --dry-run
  python3 zotero_sync_webdav.py obsidian-setup --bundle <path> --apply
  ```
- Retroactive institutional/header title repair (preview by default; pass `--apply` to update Zotero items):
  ```bash
  python3 zotero_sync_webdav.py reparar-titulos --dry-run
  python3 zotero_sync_webdav.py reparar-titulos --apply
  ```


- Storage audit:
  ```bash
  python3 zotero_storage_quota_audit.py --top 25
  ```

## Development rules
- Preserve automated operation for the main script.
- Make failures explicit. A failed API call, missing mount, missing secret, failed copy, or failed rename must be logged as a failure, not presented as success.
- Prefer pure, testable helpers for path resolution, filename normalization, cache behavior, and filesystem decisions.
- Do not contact Zotero API in tests unless a story explicitly defines an integration test with credentials.
- Add or update validation evidence in `.context/plans/STATE.md` when a cycle changes behavior.

## Ralph and GSD
- PRD source: `.context/workflow/prd.json`.
- GSD plan: `.context/plans/PROJECT.md`.
- Current state: `.context/plans/STATE.md`.
- Execute one Ralph story per cycle.
