# zotero_sync_webdav

Python automation for Linux that keeps three systems in sync: your **Zotero** library (via the Zotero API and local Zotero Desktop storage), your **Google Drive** PDF folder (mounted via `rclone`), and your **Obsidian** vault (pointing to the same folder).

> **GitHub repository description:** `Python automation for Linux that syncs Zotero libraries, Google Drive PDFs (via rclone), and an Obsidian vault.`

## Architecture

Zotero Sync separates attachment storage into two channels by design so reading PDFs in Zotero remains fast:

```mermaid
flowchart LR
  Z["Zotero Desktop<br/>~/Zotero (data & storage/)"]
  K["Koofr WebDAV<br/>/dav/Koofr/zotero"]
  G["Google Drive<br/>zoterodb"]
  O["Obsidian<br/>vault = zoterodb"]
  S["zotero_sync_webdav.py"]
  Z -- "native Zotero file sync" --> K
  S -- "Zotero API" --> Z
  S -- "rclone mount" --> G
  O --- G
  S -- "local read copy & recognizer" --> Z
```

| Channel | Used by | Role |
|---|---|---|
| WebDAV (e.g. Koofr `/dav/Koofr/zotero`) | Zotero Desktop natively | Delivers complete PDFs to Zotero without FUSE streaming for fast opening. |
| Google Drive (`zoterodb`) | `zotero_sync_webdav.py` and Obsidian | Collection-mirrored PDF folder hierarchy, Markdown notes, and backup. |

Zotero does not read Google Drive directly. `zotero_sync_webdav.py` bridges both sides through the `rclone` mount (`~/Google Drive`), the Zotero Web API, local `~/Zotero/storage/`, and the local Zotero Desktop recognizer plugin.

### What each component stores

- **`~/Zotero/storage/`**: Zotero Desktop's local attachment copies (one folder per attachment key), used for fast reading and SHA-256 content comparison.
- **WebDAV (Koofr)**: Zotero's native archive format (`KEY.zip` + `KEY.prop`).
- **`zoterodb` (Unified Obsidian Vault)**: PDFs organized in folders mirroring Zotero collections alongside your Obsidian `.md` notes. The synchronizer only manages `.pdf` files and ignores Markdown files and `.obsidian/`.

### Bidirectional folder and collection sync

Collection identity is tracked by Zotero collection key in `.zotero_folders.json` at the vault root:

| Change since last clean run | Sync behavior |
|---|---|
| Collection renamed or moved in Zotero | Renames the corresponding Drive folder in place and reuses hash cache |
| Folder renamed in Google Drive or Obsidian | Renames the Zotero collection in place, keeping items and subcollections |
| Collection deleted in Zotero | Removes the folder only if empty (never deletes PDFs) |
| Folder deleted in Google Drive | Deletes the Zotero collection only if empty and without subcollections |

Safeguards: if none of the ledger folders exist, the mount is treated as unmounted and no structural changes run; ledgers older than 14 days (`ZOTERO_FOLDER_LEDGER_MAX_AGE_DAYS`) are refreshed rather than acted upon; at most 10 collections are deleted per run; every action is logged in `~/.cache/zotero_sync_webdav/duplicate_actions.jsonl`. Set `ZOTERO_FOLDER_SYNC_DRY_RUN=1` to log the folder sync plan without applying changes.

### Data safety

Duplicates and removed PDFs are never permanently deleted immediately. Removed files move to a local hash-verified quarantine (`~/.cache/zotero_sync_webdav/quarantine`, retained for 30 days), and removed Zotero items go to Zotero's built-in trash.

---

## Prerequisites

- **OS**: Linux with `systemd --user`
- **Python**: Python **3.12** (tested in CI on Python 3.12)
- **System tools**:
  - `rclone` — optional cloud/WebDAV mount helper (e.g. Google Drive via FUSE)
  - `pdftotext` (`poppler-utils`) — extracts PDF text previews for title inspection and repair
  - **Zotero Desktop** — required for local PDF import and automatic metadata recognition

On Debian/Ubuntu:

```bash
sudo apt update
sudo apt install python3 python3-pip rclone poppler-utils
```

Install Zotero Desktop from <https://www.zotero.org/download/> and ensure `zotero` is available on your `PATH` (for example, symlink it to `~/.local/bin/zotero` or set `ZOTERO_DESKTOP_BINARY`).

---

## Installation

1. Clone the repository and install pinned Python dependencies:

   ```bash
   git clone https://github.com/luascfl/zotero_sync_webdav.git
   cd zotero_sync_webdav
   python3 -m pip install -r requirements.txt
   ```

   For local linting and running the verification suite, also install dev dependencies:

   ```bash
   python3 -m pip install -r requirements-dev.txt
   ```

2. Configure your `rclone` Google Drive remote if you have not already:

   ```bash
   rclone config
   ```

   Create a remote named `Google Drive` (or choose your own remote name when prompted by `bootstrap`).

---

## Quick Start with Interactive `bootstrap`

Run the interactive setup wizard:

```bash
python3 zotero_sync_webdav.py bootstrap
```

`bootstrap` walks through setup safely and idempotently:

1. **System dependencies**: checks `python3`, `pdftotext`, `zotero`, and optional `rclone`.
2. **Python dependencies**: checks `pyzotero`, `python-dotenv`, and `tqdm`.
3. **Sync target folder & optional mount unit**: checks `ZOTERO_MOUNT_UNIT` (if configured) and verifies `ZOTERO_SYNC_TARGET_FOLDER`.
4. **Zotero configuration (`zotero_sync.env`)**: checks for an existing config file (`~/.config/zotero_sync_webdav/zotero_sync.env`, `./.env`, or `ZOTERO_ENV_FILE`). If none exists (or with `--reconfigure`), prompts for `ZOTERO_LIBRARY_ID`, `ZOTERO_API_KEY` (masked), `ZOTERO_SYNC_TARGET_FOLDER`, and optional `ZOTERO_MOUNT_UNIT`, validates credentials against the Zotero API, and writes `~/.config/zotero_sync_webdav/zotero_sync.env` with `0600` permissions.
5. **Zotero API verification**: validates connectivity and offers inline credential repair if an existing config fails authentication.
6. **Systemd autostart & plugin status**: installs `~/.local/bin/run_zotero_sync.sh`, `zotero-sync.service`, `zotero-sync.timer`, and `zotero-sync-watch.service` (or prints manual scheduling guidance if `systemd --user` is unavailable), and reports the live status of the Zotero Desktop recognizer plugin (`plugin-ping`).

Re-running `bootstrap` on an already configured machine is safe: it skips already valid steps, preserves existing credentials and unit files, and reports only missing items. In non-interactive shells (`stdin` not a TTY), `bootstrap` never hangs on prompts and instead prints exact commands to complete any pending steps.

### Manual template-based setup (optional)

If you prefer configuring files manually instead of interactively:

```bash
# 1. Create your credentials file (chmod 600)
mkdir -p ~/.config/zotero_sync_webdav
cp .env.example ~/.config/zotero_sync_webdav/zotero_sync.env
chmod 600 ~/.config/zotero_sync_webdav/zotero_sync.env
# Edit ~/.config/zotero_sync_webdav/zotero_sync.env with your Zotero ID, API key, and target folder

# 2. Install the rclone Google Drive systemd user service
mkdir -p ~/.config/systemd/user
cp templates/rclone-google-drive.service.example ~/.config/systemd/user/rclone-google-drive.service
systemctl --user daemon-reload
systemctl --user enable --now rclone-google-drive.service

# 3. Install Zotero Sync autostart units
python3 zotero_sync_webdav.py setup-autostart
```

Never commit real `.env` files or API keys.

---

## Zotero Desktop Plugin (`zotero-sync-recognizer.xpi`)

Importing new PDFs and triggering Zotero's native metadata recognition uses the bundled Zotero Desktop plugin `zotero-sync-recognizer.xpi`.

### Installing the `.xpi`

1. Open **Zotero Desktop**.
2. Go to **Tools → Plugins** (or **Tools → Add-ons** in older versions).
3. Click the gear icon (**⚙**) and select **Install Plugin From File...**.
4. Choose `zotero-sync-recognizer.xpi` from the repository root and restart Zotero Desktop if prompted.

### Verifying plugin connectivity

With Zotero Desktop running, verify authentication and health:

```bash
python3 zotero_sync_webdav.py plugin-ping
```

A healthy plugin responds with HTTP 200. If you modify files under `zotero_sync_recognizer/`, rebuild the package and its SHA-256 checksum with:

```bash
python3 zotero_sync_webdav.py build-xpi
sha256sum -c zotero-sync-recognizer.xpi.sha256
```

---

## Language (English Default / Portuguese Toggle)

CLI output, help text, desktop notifications, and the Zotero Desktop status window default to **English (`en`)** and support **Portuguese (`pt` / `pt-BR`)**:

- **CLI flag** (highest precedence): pass `--lang en`, `--lang pt`, or `--lang pt-BR` (case-insensitive) to `zotero_sync_webdav.py` or `zotero_storage_quota_audit.py`.
- **Environment variable**: set `ZOTERO_LANG=pt` or `ZOTERO_LANG=pt-BR` (defaults to `en`).
- **Zotero Desktop plugin**: click the language toggle button (`PT-BR` / `EN`) in the **Zotero Sync Status** window; the preference is saved in `Zotero.Prefs` under `extensions.zotero-sync-recognizer.language`.
- **Backward-compatible Portuguese aliases**: `diagnostico`, `remove-duplicatas`, `duplicatas-relatorio`, `biblioteca-relatorio`, `explicar`, `eventos` (with `--codigo`, `--dias`, `--limite`, `--run ultimo`), and `reparar-titulos` continue to work alongside the canonical English commands.

---

## CLI Reference

Running `python3 zotero_sync_webdav.py` with no subcommand executes `sync`. Mutating subcommands default to `--dry-run`; pass `--apply` to commit changes.

| Subcommand | Portuguese alias | Description | Key flags |
|---|---|---|---|
| `sync` | — | Run the main Zotero ↔ Google Drive synchronization (default when no subcommand is given) | `--lang` |
| `bootstrap` | — | Interactive onboarding wizard: checks dependencies, configures `zotero_sync.env`, sets up autostart, and checks plugin status | `--reconfigure`, `--lang` |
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

### Common usage examples

```bash
python3 zotero_sync_webdav.py                             # main sync
python3 zotero_sync_webdav.py bootstrap                   # interactive setup
python3 zotero_sync_webdav.py plugin-ping                 # verify Zotero Desktop plugin
python3 zotero_sync_webdav.py diagnose                    # read-only diagnostics (alias: diagnostico)
python3 zotero_sync_webdav.py duplicates-report           # read-only duplicate report (alias: duplicatas-relatorio)
python3 zotero_sync_webdav.py remove-duplicates --dry-run # preview duplicate cleanup (alias: remove-duplicatas)
python3 zotero_sync_webdav.py remove-duplicates --apply   # move duplicates to Zotero trash
python3 zotero_sync_webdav.py recover-orphans --dry-run   # preview orphan recovery
python3 zotero_sync_webdav.py repair-titles --dry-run     # preview title repair (alias: reparar-titulos)
ZOTERO_FOLDER_SYNC_DRY_RUN=1 python3 zotero_sync_webdav.py sync
```

---

### Onboarding and Path Overrides (English)

Run interactive onboarding on any Linux, macOS, or Windows host:

```bash
python3 zotero_sync_webdav.py bootstrap
python3 zotero_sync_webdav.py bootstrap --reconfigure  # update settings while keeping unchanged fields
```

Supported optional environment variables in `~/.config/zotero_sync_webdav/zotero_sync.env` (or the shell environment):

- `ZOTERO_MOUNT_UNIT`: Optional Linux `systemd --user` mount unit (e.g. `my-drive.service`). Leave empty for local folders, Dropbox, Syncthing, Nextcloud, or manually mounted drives. When unset, `zotero-sync.service` only depends on `network-online.target`.
- `ZOTERO_STORAGE_DIR`: Overrides the local Zotero attachment storage directory (defaults to `~/Zotero/storage`).
- `ZOTERO_PROFILE_ROOT`: Overrides the Zotero Desktop profile root (defaults automatically to `~/.zotero/zotero` on Linux, `~/Library/Application Support/Zotero` on macOS, and `%APPDATA%\Zotero\Zotero` on Windows).

### One-Time Upgrade Note: Zotero Desktop Plugin ID

The bundled Zotero Desktop recognizer plugin now uses the project-owned ID `zotero-sync-recognizer@luascfl.github.io` instead of the legacy placeholder ID. If you previously installed an earlier version of the XPI in your Zotero Desktop profile:

1. Open Zotero Desktop -> **Tools** -> **Add-ons** and remove the old **Zotero Sync Recognizer** add-on (or remove the old `zotero-sync-recognizer*.xpi` file from your Zotero profile's `extensions/` directory).
2. Run `python3 zotero_sync_webdav.py setup-autostart` (or install `zotero-sync-recognizer.xpi` from this repository).
3. Restart Zotero Desktop so the new `zotero-sync-recognizer@luascfl.github.io` extension loads cleanly.

---

## Environment Variables

Configuration is loaded in the following precedence order:

1. Explicit file specified by `ZOTERO_ENV_FILE` (if set)
2. `~/.config/zotero_sync_webdav/zotero_sync.env`
3. `./.env` in the repository root (fallback for unset keys only)

See `.env.example` for a ready-to-copy template containing all runtime variables:

| Variable | Default | Description |
|---|---|---|
| `ZOTERO_LIBRARY_ID` | *(required)* | Numeric Zotero user or group library ID |
| `ZOTERO_LIBRARY_TYPE` | `user` | Library type: `user` or `group` |
| `ZOTERO_API_KEY` | *(required)* | Zotero API key with read/write permissions |
| `ZOTERO_SYNC_TARGET_FOLDER` | *(required for sync)* | Path to the mounted Google Drive sync folder / unified Obsidian vault (e.g. `~/Google Drive/zoterodb`) |
| `ZOTERO_SYNC_RCLONE_REMOTE` | auto-detected from `/proc/mounts` | Optional explicit `rclone` remote path (e.g. `Google Drive:zoterodb`) for managing the Drive-only `OCR` shortcuts folder |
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

## Logging, Error Codes, and Troubleshooting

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

### Common issues

- **Google Drive mount not available (`ZSW-SYS-002` / `ExecStartPre` failure)**:
  Check the systemd service and restart the mount:
  ```bash
  systemctl --user status rclone-google-drive.service
  systemctl --user restart rclone-google-drive.service
  ```
- **Plugin ping fails (HTTP 401 or connection refused)**:
  Ensure Zotero Desktop is running with `zotero-sync-recognizer.xpi` installed and enabled, then restart Zotero so it reads `~/.config/zotero_sync_webdav/plugin_auth_token`, and re-run `python3 zotero_sync_webdav.py plugin-ping`.
- **Missing Python dependencies (`pyzotero`, `python-dotenv`, `tqdm`)**:
  Install pinned dependencies with `python3 -m pip install -r requirements.txt`.
- **Missing `pdftotext`**:
  Install `poppler-utils` (`sudo apt install poppler-utils`).

---

## Read-Only Library Health GitHub Action

`.github/workflows/library-health.yml` runs every Monday and on manual dispatch (**Actions → Run workflow**). It executes `python3 zotero_sync_webdav.py library-health` (alias: `biblioteca-relatorio`) using the Zotero API in **read-only mode** (no Drive access, no mutations, and only counts/keys—never titles or filenames).

To enable it, add two repository secrets under **Settings → Secrets and variables → Actions**:

- `ZOTERO_LIBRARY_ID`: your numeric Zotero user library ID
- `ZOTERO_API_KEY`: a **read-only** API key created specifically for this workflow at `zotero.org/settings/keys`

If secrets are not configured, the workflow logs a notice and exits cleanly.

---

## Testing & Verification

Run the full offline verification suite (the same entrypoint executed by `.github/workflows/tests.yml` and `.githooks/pre-commit`):

```bash
./scripts/verify.sh
```

`scripts/verify.sh` runs:
1. `ruff check --select E4,E7,E9,F .`
2. Shell syntax checks (`bash -n`) on scripts and rendered launchers
3. `py_compile` syntax checks
4. `node --check zotero_sync_recognizer/bootstrap.js`
5. `sha256sum -c zotero-sync-recognizer.xpi.sha256`
6. `python3 -m unittest discover -s tests` (including documentation drift checks verifying all CLI subcommands and `ZOTERO_*` variables remain documented in `README.md` and `.env.example`)

To run unit tests directly:

```bash
python3 -m unittest discover -s tests
```

The suite loads `tests/test_000_isolation.py` first to isolate `HOME`, caches, logs, and notifications from your real environment.

---

## License

This project is licensed under the MIT License — see [LICENSE](LICENSE) for details.
