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
- Install dev/lint dependencies (Ruff, required by `./scripts/verify.sh` and `.githooks/pre-commit`):
  ```bash
  python3 -m pip install -r requirements-dev.txt
  ```
- Full local verification (shared script executed by `.github/workflows/tests.yml` and `.githooks/pre-commit`):
  ```bash
  ./scripts/verify.sh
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
## Workspace Policy for Shared Checkouts

**Important**: The main checkout (`main` branch) is a shared workspace that may be accessed by multiple sessions (Codex, Gemini, Oh My Pi, etc.). This creates specific constraints:

- **No direct rebase/reset/pull** on the main checkout: operations that move `HEAD` or rewrite the working tree (e.g., `git rebase origin/main`, `git reset --hard origin/main`, `git pull`) are blocked by workspace policy because they could interfere with other sessions using this checkout.
- **Content vs. History**: After squash merges, the main checkout may show `ahead/behind` in commit count relative to `origin/main`, but the **content is identical** (confirmed with `git diff origin/main HEAD --stat` showing 0 differences). The divergence is purely historical (squash creates new commits without descendant relationship).
- **Use dedicated sync worktrees**: The `merge-sync-repos.sh` script creates dedicated `-main-sync` worktrees (`/home/lucas/Downloads/...-main-sync`) that track `origin/main` exactly. These are the source of truth for synchronization operations.
- **Verification**: Always confirm content equality with `git diff origin/main HEAD --stat` before taking action. If output is empty, the checkout is functionally aligned despite the `ahead/behind` status.
- **Verification Command**: `git diff --quiet origin/main HEAD && echo "Content identical"` should return no output.

**Recommended Workflow**:
1. Use the dedicated `-main-sync` worktree for operations requiring `origin/main` alignment.
2. For local development, work on feature branches off `main` in your dedicated checkout.
3. When PRs are ready, merge via GitHub CLI (`gh pr merge`) which handles the squash and updates the main branch cleanly.
4. Never force-push to `main` on the shared checkout.

This policy ensures consistency while respecting the shared workspace constraint.
