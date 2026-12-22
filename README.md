# zotero_sync_webdav

Python automation that keeps three locations aligned: your Zotero library, attachment files, and a Google Drive PDF folder that also serves as an Obsidian vault.

## Architecture

There are two file channels with distinct roles. This separation is intentional: it keeps PDF reading fast.

```mermaid
flowchart LR
  Z["Zotero Desktop<br/>~/Zotero (data and storage/)"]
  K["Koofr WebDAV<br/>/dav/Koofr/zotero"]
  G["Google Drive<br/>zoterodb"]
  O["Obsidian<br/>vault = zoterodb"]
  S["zotero_sync_webdav.py"]
  Z -- "Zotero file sync" --> K
  S -- "Zotero API" --> Z
  S -- "rclone mount" --> G
  O --- G
  S -- "local reading copy" --> Z
```

| Channel | Used by | Role |
|---|---|---|
| Koofr WebDAV (`/dav/Koofr/zotero`) | Zotero itself, natively | Delivers the complete PDF to Zotero without streaming, keeping file opening fast. |
| Google Drive (`zoterodb`) | This script and Obsidian | Folder/collection organization, Markdown notes, and backup. |

Zotero does not read Google Drive directly. This script bridges the two by reading and writing `zoterodb` through the rclone mount (`~/Google Drive`) and communicating with Zotero via its API and local data directory.

### What each location stores

- **`~/Zotero`** is the Zotero Desktop data directory. `storage/` holds local attachment copies (one folder per attachment), enabling fast local reading and providing the hash anchor used by sync.
- **Koofr** stores attachments in Zotero's WebDAV format: a `KEY.zip` archive containing the PDF and a `KEY.prop` file with timestamp and hash.
- **`zoterodb`** stores PDFs in folders mirroring Zotero collections, alongside Obsidian `.md` notes.

## Unified vault

The `zoterodb` folder is simultaneously the physical PDF destination and the Obsidian vault. The script only manages `.pdf` files and ignores Markdown files and the `.obsidian` directory.

## Bidirectional folder and collection sync

Each collection is identified by its Zotero key. `.zotero_folders.json` at the vault root records each key's path from the last clean run. Comparing that ledger against Zotero and Drive translates each change into the equivalent operation on the other side.

| Change since last run | What sync does |
|---|---|
| Collection renamed or moved in Zotero | Renames the Drive folder in one step and reuses the hash cache |
| Folder renamed in Drive or Obsidian | Renames the Zotero collection in place, keeping items and subcollections |
| Collection deleted in Zotero | Removes only empty folders, never PDFs |
| Folder deleted in Drive | Deletes only empty collections with no subcollections |

Safeguards: if no recorded folder exists, sync assumes Drive is unmounted and takes no action; ledgers older than 14 days are only refreshed; at most 10 collections are deleted per run; every action is logged to `~/.cache/zotero_sync_webdav/duplicate_actions.jsonl`. Set `ZOTERO_FOLDER_SYNC_DRY_RUN=1` to log the plan without applying changes.

## Data safety

Duplicates and removed files are never deleted immediately. Files move to a local hash-verified quarantine and expire after 30 days. Zotero items go to Zotero's built-in trash, where they can be restored from the UI.

## Usage

```bash
python3 zotero_sync_webdav.py                      # main synchronization
python3 zotero_sync_webdav.py diagnose             # diagnostics (alias: diagnostico)
python3 zotero_sync_webdav.py duplicates-report    # read-only duplicate report (alias: duplicatas-relatorio)
python3 zotero_sync_webdav.py remove-duplicates    # dry-run; --apply moves to trash (alias: remove-duplicatas)
python3 zotero_sync_webdav.py repair-titles        # repair institutional titles (alias: reparar-titulos)
python3 zotero_sync_webdav.py setup-autostart      # systemd launcher, timer, and watcher
ZOTERO_FOLDER_SYNC_DRY_RUN=1 python3 zotero_sync_webdav.py sync
```

Configuration lives in `~/.config/zotero_sync_webdav/zotero_sync.env`: `ZOTERO_LIBRARY_ID`, `ZOTERO_LIBRARY_TYPE`, `ZOTERO_API_KEY`, and `ZOTERO_SYNC_TARGET_FOLDER`. Never commit this file.

### Language (English default / Portuguese toggle)

CLI output, help text, desktop notifications, and the Zotero Desktop status window default to **English (`en`)** and support **Portuguese (`pt` / `pt-BR`)**:

- **CLI flag** (highest precedence): pass `--lang en`, `--lang pt`, or `--lang pt-BR` (case-insensitive) to `zotero_sync_webdav.py` or `zotero_storage_quota_audit.py`.
- **Environment variable**: set `ZOTERO_LANG=pt` or `ZOTERO_LANG=pt-BR` (defaults to `en`).
- **Zotero Desktop plugin**: click the language toggle button (`PT-BR` / `EN`) in the **Zotero Sync Status** window; the preference is saved in `Zotero.Prefs` under `extensions.zotero-sync-recognizer.language`.
- **Backward-compatible Portuguese aliases**: `diagnostico`, `remove-duplicatas`, `duplicatas-relatorio`, `biblioteca-relatorio`, `explicar`, `eventos` (with `--codigo`, `--dias`, `--limite`, `--run ultimo`), and `reparar-titulos` continue to work alongside the canonical English commands.

## Logs, error codes, and debugging

Every relevant failure or pending item has a stable code in the `ZSW-AREA-NNN` format, defined in `ERROR_CATALOG`. Three severity levels:

| Severity | Meaning | Counts as error |
|---|---|---|
| `error` | Failure that marks the run as failed | Yes — increments `Errors` and sets a non-zero exit code |
| `pending` | Deferred work that will be retried | No — appears under `Pending` in notifications and the status panel |
| `warning` | Expected or informational condition | No |

Every event is written to the human-readable daily log (`~/.cache/zotero_sync_webdav/logs/zotero_sync_today.log`, tagged with the 8-character `run_id`) and to a structured JSONL file (`events-YYYY-MM-DD.jsonl`) in the same folder. The final sync report includes a summary of codes from the run.

```bash
python3 zotero_sync_webdav.py explain                    # list the error catalog (alias: explicar)
python3 zotero_sync_webdav.py explain ZSW-HASH-001       # probable cause and recommended action
python3 zotero_sync_webdav.py events --run latest        # everything from the latest run (alias: eventos --run ultimo)
python3 zotero_sync_webdav.py events --code ZSW-HASH-001 --days 7
```

The same subject (for example, a file path) is counted once per run, so 30 stuck PDFs appear as 30 events rather than hundreds of repeated lines. The daily log rotates to `zotero_sync_YYYY-MM-DD.log` at midnight and is pruned after 14 days (`ZOTERO_LOG_RETENTION_DAYS`).

## Tests

```bash
python3 -m unittest discover -s tests
```

GitHub Actions runs the same suite on every push via `.github/workflows/tests.yml`.

The full suite runs isolated from your local environment: the first loaded module (`tests/test_000_isolation.py`) sets up a disposable `HOME` and stub notifiers, so it never touches your real logs, hash cache, or audit files and never sends desktop notifications. Running a single test file directly (`python3 -m unittest tests.test_x`) bypasses that isolation.

## Planned direction: running off-PC

This is not implemented yet. Decision: sync will **not** write `.zip` and `.prop` files directly to Koofr WebDAV. A non-standard archive would cause Zotero to flag the attachment as corrupted, which is not worth the risk. PDF import remains exclusive to Zotero Desktop via the recognizer plugin, which is the official path.

Off-PC execution remains a possible import-free mode (not scheduled): folder/collection sync, renames, reporting, and duplicate cleanup only need the Zotero API and Drive access, while new PDFs would wait in the queue until the desktop runs sync. Hosting headless Zotero Desktop on a remote VM (such as Oracle Cloud) was evaluated and **discarded** because maintaining another machine is not worth the overhead. If an import-free mode is revisited later, the hash cache and lock would need to move off the local machine.

## What runs online safely

The `.github/workflows/library-health.yml` workflow runs every Monday and on demand (Actions tab -> "Run workflow"). It is **read-only and Zotero API-only**: it never touches Drive, never modifies the library, and never imports PDFs. The equivalent local command is `python3 zotero_sync_webdav.py library-health` (alias: `biblioteca-relatorio`).

The report shows library counts and highlights standalone PDFs without a parent item, duplicate item groups, empty collections, sibling collections with the same core name, and items carrying review tags. Because the repository is public, it outputs only **counts and item keys** — never titles, filenames, or collection names — enforced by automated tests.

To enable it, create two secrets under Settings -> Secrets and variables -> Actions:

- `ZOTERO_LIBRARY_ID`: your numeric user library ID.
- `ZOTERO_API_KEY`: a dedicated **read-only** key created at `zotero.org/settings/keys`. Do not reuse your write-enabled sync key.

Without those secrets, the workflow notes their absence in the summary and exits cleanly. It never runs on pull requests so secrets are never exposed to forks.

## Project context

Technical documentation lives in `.context/docs/`, plans in `.context/plans/`, and stories in `.context/workflow/prd.json`.
