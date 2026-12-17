---
type: doc
name: development-workflow
description: Day-to-day engineering processes, branching, and contribution guidelines
category: workflow
generated: 2026-04-30
status: filled
---

# Development workflow

Use the GSD plus Ralph workflow for changes. GSD defines milestones and dependencies, Ralph selects exactly one story per cycle, and Gemini executes the closed implementation prompt when available. Codex owns orchestration, validation, and context updates.

## Branching and releases
- Current branch observed: `main` tracking `origin/main`.
- Remote observed: `https://github.com/luascfl/zotero_sync_webdav.git`.
- Keep meaningful code, configuration, and context changes committed before closing a cycle.
- Do not discard user changes. The deletion of `padronizar_contatos_google.py` is intentional per user clarification.

## Local development
- Enable repository Git hooks once per clone (runs `.githooks/pre-commit` automatically on `git commit`):
  ```bash
  git config core.hooksPath .githooks
  ```
- Full local verification (matches `.github/workflows/tests.yml`):
  ```bash
  python3 -m py_compile zotero_sync_webdav.py zotero_storage_quota_audit.py bench_web_cache_selection.py
  bash -n <(python3 -c "from pathlib import Path; import zotero_sync_webdav as z; print(z.render_launcher_script(Path(z.__file__).resolve(), 'python3'))")
  bash -n run_sync_until_done.sh autoresearch.sh
  node --check zotero_sync_recognizer/bootstrap.js
  sha256sum -c zotero-sync-recognizer.xpi.sha256
  python3 -m unittest discover -s tests
  ```
- Main sync:
  ```bash
  python3 zotero_sync_webdav.py
  ```
- Diagnostics:
  ```bash
  python3 zotero_sync_webdav.py diagnostico
  ```
- Duplicate cleanup dry run:
  ```bash
  python3 zotero_sync_webdav.py remove-duplicatas
  ```
- Duplicate cleanup real run (moves attachments to the Zotero trash, recoverable from the app):
  ```bash
  python3 zotero_sync_webdav.py remove-duplicatas --executar
  ```
- Read-only duplicates report:
  ```bash
  python3 zotero_sync_webdav.py duplicatas-relatorio
  ```
- Setup autostart:
  ```bash
  python3 zotero_sync_webdav.py setup-autostart
  ```
- Folder/collection sync plan only (the sync still runs, but renames and collection deletions are only logged and the ledger is not written):
  ```bash
  ZOTERO_FOLDER_SYNC_DRY_RUN=1 python3 zotero_sync_webdav.py sync
  ```
- Obsidian mirror dry run:
  ```bash
  python3 zotero_sync_webdav.py obsidian-mirror --dry-run
  ```

## Code review expectations
- Verify live-system boundaries before editing code that calls Zotero or mutates files.
- Prefer adding tests around pure helpers and temporary directories before changing rename, copy, cache, or hash behavior.
- Keep automation as the default for the main synchronizer.
- Ensure failures are truthful in logs, exit behavior, and final reports.
- Update `.context/plans/STATE.md` with validation evidence after each cycle.

## Context update rule
When behavior changes, update the relevant docs under `.context/docs/`, the GSD state file, and the PRD story status through Ralph rather than creating an external backlog.
