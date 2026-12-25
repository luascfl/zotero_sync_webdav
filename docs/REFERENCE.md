# Reference — `zotero_sync_webdav`

> Back to [README (English)](../README.md) | [README (Português - Brasil)](../README.pt-BR.md)

## Table of Contents

- [CLI Subcommands](#cli-subcommands)
- [Environment Variables](#environment-variables)
  - [Configuration Precedence](#configuration-precedence)
  - [Runtime Variables](#runtime-variables)
- [Logging and Error Codes](#logging-and-error-codes)
- [Read-Only Library Health GitHub Action](#read-only-library-health-github-action)

---

## CLI Subcommands

Running `python3 zotero_sync_webdav.py` with no subcommand executes `sync`. Mutating subcommands default to `--dry-run`; pass `--apply` to commit changes.

> **Note:** CLI output defaults to English (`en`) and supports Portuguese (`pt` / `pt-BR`) via `--lang` or `ZOTERO_LANG`. Portuguese subcommand aliases (`diagnostico`, `remove-duplicatas`, `duplicatas-relatorio`, `biblioteca-relatorio`, `explicar`, `eventos`, `reparar-titulos`) are kept intact for backward compatibility with existing scripts and timers.

| Subcommand | Portuguese alias | Description | Key flags |
|---|---|---|---|
| `sync` | — | Run the main Zotero ↔ Google Drive synchronization (default when no subcommand is given) | `--lang` |
| `bootstrap` | — | Interactive setup wizard: checks required/optional dependencies, verifies optional `ZOTERO_MOUNT_UNIT` and target folder access, creates or updates `zotero_sync.env`, installs systemd autostart units, and checks plugin status | `--reconfigure`, `--lang` |
| `setup-autostart` | — | Generate `~/.local/bin/run_zotero_sync.sh` and install/enable `zotero-sync.service`, `zotero-sync.timer`, and `zotero-sync-watch.service` | `--dry-run`, `--lang` |
| `watch-zotero` | — | Resident watcher service that triggers periodic syncs whenever Zotero Desktop is open | `--lang` |
| `plugin-ping` | — | Check health and token authentication of the Zotero Desktop recognizer plugin (`/zoteroSyncRecognize/ping`) | `--lang` |
| `build-xpi` | — | Rebuild `zotero-sync-recognizer.xpi` and `zotero-sync-recognizer.xpi.sha256` from `zotero_sync_recognizer/` | `--lang` |
| `diagnose` | `diagnostico` | Run read-only diagnostics for duplicate files, missing attachments, and library discrepancies | `--lang` |
| `duplicates-report` | `duplicatas-relatorio` | Read-only report of content-duplicate PDFs and bibliographic duplicate items | `--lang` |
| `remove-duplicates` | `remove-duplicatas` | Detect and move duplicate attachments to Zotero trash and clean up empty folders | `--dry-run` (default), `--apply` (deprecated alias `--executar`), `--lang` |
| `library-health` | `biblioteca-relatorio` | Read-only, API-only library health report (outputs only counts and item keys, never titles) | `--lang` |
| `recover-orphans` | — | Materialize orphaned Zotero PDFs that are missing from the mounted sync folder | `--dry-run` (default), `--apply`, `--lang` |
| `repair-titles` | `reparar-titulos` | Detect and repair item titles scraped from institutional headers or colophons | `--dry-run` (default), `--apply`, `--lang` |
| `explain` | `explicar` | Explain a structured error code (`ZSW-AREA-NNN`), or list the full error catalog when called with no argument | `[code]`, `--lang` |
| `events` | `eventos` | Query structured JSONL event logs by error code, run ID, and lookback window | `--code`/`--codigo`, `--run` (`latest`/`ultimo`), `--days`/`--dias`, `--limit`/`--limite`, `--lang` |
| `obsidian-verify` | — | Inspect and validate the local Obsidian configuration | `--kind {auto,snap,deb,windows}`, `--app-dir`, `--strict`, `--lang` |
| `obsidian-export` | — | Export Obsidian app and vault `.obsidian` settings to a portable bundle | `--source`, `--app-dir`, `--out` (required), `--force`, `--dry-run`, `--apply`, `--lang` |
| `obsidian-apply` | — | Apply an exported Obsidian configuration bundle to this machine | `--target`, `--app-dir`, `--bundle` (required), `--map OLD=NEW`, `--create-missing-vaults`, `--dry-run`, `--apply`, `--lang` |
| `obsidian-mirror` | — | Mirror Zotero collections as folders in the unified Obsidian vault | `--dry-run` (default), `--apply`, `--lang` |
| `obsidian-setup` | — | Apply an Obsidian bundle and mirror Zotero collections in one command | `--target`, `--app-dir`, `--bundle` (required), `--map`, `--create-missing-vaults`, `--skip-mirror`, `--dry-run`, `--apply`, `--lang` |

---

## Environment Variables

### Configuration Precedence

Configuration is loaded in the following precedence order:

1. Explicit file specified by `ZOTERO_ENV_FILE` (if set)
2. `~/.config/zotero_sync_webdav/zotero_sync.env`
3. `./.env` in the repository root (fallback for unset keys only)

See [`.env.example`](../.env.example) for a ready-to-copy template containing all runtime variables.

### Runtime Variables

| Variable | Default | Description |
|---|---|---|
| `ZOTERO_LIBRARY_ID` | *(required)* | Numeric Zotero user or group library ID |
| `ZOTERO_LIBRARY_TYPE` | `user` | Library type: `user` or `group` |
| `ZOTERO_API_KEY` | *(required)* | Zotero API key with read/write permissions |
| `ZOTERO_SYNC_TARGET_FOLDER` | *(required for sync)* | Path to the mounted Google Drive sync folder / unified Obsidian vault (e.g. `~/Google Drive/zoterodb`) |
| `ZOTERO_SYNC_RCLONE_REMOTE` | auto-detected from `/proc/mounts` | Optional explicit `rclone` remote path (e.g. `Google Drive:zoterodb`) for managing the Drive-only `OCR` shortcuts folder |
| `ZOTERO_MOUNT_UNIT` | *(unset)* | Optional Linux `systemd --user` mount unit (e.g. `rclone-google-drive.service`). Leave empty for local folders, Dropbox, Syncthing, Nextcloud, or manually mounted drives. When unset, `zotero-sync.service` only depends on `network-online.target`. |
| `ZOTERO_STORAGE_DIR` | `~/Zotero/storage` | Optional override for the local Zotero attachment storage directory |
| `ZOTERO_PROFILE_ROOT` | auto-detected per OS | Optional override for the Zotero Desktop profile root (`~/.zotero/zotero` on Linux, `~/Library/Application Support/Zotero` on macOS, `%APPDATA%\Zotero\Zotero` on Windows) |
| `ZOTERO_ENV_FILE` | *(unset)* | Explicit path to an `.env` file, overriding default config lookup |
| `ZOTERO_LANG` | `en` | Output language for CLI and notifications (`en`, `pt`, or `pt-BR`) |
| `ZOTERO_DESKTOP_BINARY` | auto-detected (`PATH` or `~/.local/bin/zotero`) | Path to the Zotero Desktop executable |
| `ZOTERO_DESKTOP_CONNECTOR_URL` | `http://127.0.0.1:23119` | Base URL for Zotero Desktop's local HTTP connector |
| `ZOTERO_DESKTOP_RECOGNITION_ENABLED` | `true` (`1`) | Enable/disable automatic PDF metadata recognition via the desktop plugin |
| `ZOTERO_DESKTOP_RECOGNIZER_PLUGIN_DIR` | auto-detected | Directory containing unpacked `zotero_sync_recognizer` assets |
| `ZOTERO_DESKTOP_START_TIMEOUT_SECONDS` | `45` | Seconds to wait for Zotero Desktop to start in headless mode |
| `ZOTERO_DESKTOP_RECOGNIZE_TIMEOUT_SECONDS` | `900` | Timeout (seconds) for a desktop PDF recognition batch request |
| `ZOTERO_FOLDER_SYNC_DRY_RUN` | `0` | Set to `1` to log folder/collection sync plans without applying changes |
| `ZOTERO_FOLDER_LEDGER_MAX_AGE_DAYS` | `14` | Max age (days) of `.zotero_folders.json` before refreshing instead of applying diffs |
| `ZOTERO_SNAPSHOT_FULL_REFRESH_DAYS` | `7` | Days between full refreshes of the local Zotero library snapshot cache |
| `ZOTERO_HASH_TIMEOUT_SECONDS` | `30` | Base timeout (seconds) for hashing a PDF on the mounted drive |
| `ZOTERO_HASH_TIMEOUT_MAX_SECONDS` | `300` | Upper bound (seconds) for size-scaled PDF hash timeouts |
| `ZOTERO_HASH_QUARANTINE_TTL_HOURS` | `6` | Hours to quarantine a file path after repeated hash timeouts |
| `ZOTERO_CONTENT_PROBE_TIMEOUT_SECONDS` | `60` | Timeout (seconds) for the initial FUSE mount content probe |
| `ZOTERO_UPLOAD_TIMEOUT_SECONDS` | `900` | Native Pyzotero upload timeout (seconds); `0` disables the timeout |
| `ZOTERO_MATERIALIZE_DOWNLOAD_WORKERS` | `4` (clamped `1`–`8`) | Parallel download workers when materializing missing PDFs to the drive |
| `ZOTERO_WEB_CACHE_GROUP_ID` | *(empty / disabled)* | Optional Zotero group ID used as a rolling web-readable PDF cache |
| `ZOTERO_WEB_CACHE_BUDGET_MIB` | `270` | Storage budget in MiB for the optional web cache group |
| `ZOTERO_WEB_CACHE_UPLOAD_WORKERS` | `4` (clamped `1`–`8`) | Parallel upload workers for the optional web cache group |
| `ZOTERO_OPEN_WATCH_POLL_SECONDS` | `5` | Poll interval (seconds) for `watch-zotero` to detect Zotero Desktop opening |
| `ZOTERO_SYNC_INTERVAL_SECONDS` | `300` | Interval (seconds) between sync runs while Zotero Desktop stays open |
| `ZOTERO_LOG_RETENTION_DAYS` | `14` | Days to keep archived daily log and event files |
| `ZOTERO_HTTP_DEBUG` | `0` | Set to `1` to enable verbose `httpx`/`httpcore`/`hpack` debug logging |

---

## Logging and Error Codes

Significant failures and pending items are assigned stable codes in the format `ZSW-AREA-NNN`:

| Severity | Meaning | Counts as error |
|---|---|---|
| `error` | Failure that marks the run unsuccessful | Yes (affects exit code) |
| `pending` | Action deferred and retried on the next run | No (shown as pending) |
| `warning` | Expected or informational condition | No |

Daily human-readable logs live in `~/.cache/zotero_sync_webdav/logs/zotero_sync_today.log` (tagged with an 8-character `run_id`), alongside structured JSONL logs (`events-YYYY-MM-DD.jsonl`).

Inspect codes and recent events with:

```bash
python3 zotero_sync_webdav.py explain                     # list full error catalog (alias: explicar)
python3 zotero_sync_webdav.py explain ZSW-HASH-001        # probable cause & remediation
python3 zotero_sync_webdav.py events --run latest         # all events from latest run (alias: eventos --run ultimo)
python3 zotero_sync_webdav.py events --code ZSW-HASH-001 --days 7
```

---

## Read-Only Library Health GitHub Action

`.github/workflows/library-health.yml` runs every Monday and on manual dispatch (**Actions → Run workflow**). It executes `python3 zotero_sync_webdav.py library-health` (alias: `biblioteca-relatorio`) using the Zotero API in **read-only mode** (no Drive access, no mutations, and only counts/keys—never titles or filenames).

To enable it, add two repository secrets under **Settings → Secrets and variables → Actions**:

- `ZOTERO_LIBRARY_ID`: your numeric Zotero user library ID
- `ZOTERO_API_KEY`: a **read-only** API key created specifically for this workflow at `zotero.org/settings/keys`

If secrets are not configured, the workflow logs a notice and exits cleanly.
