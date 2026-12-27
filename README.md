# zotero_sync_webdav

![English](https://img.shields.io/badge/lang-English-blue.svg)
[![Português (Brasil)](https://img.shields.io/badge/lang-Portugu%C3%AAs%20(Brasil)-green.svg)](README.pt-BR.md)
[![CI](https://img.shields.io/github/actions/workflow/status/luascfl/zotero_sync_webdav/tests.yml?branch=main&label=CI)](https://github.com/luascfl/zotero_sync_webdav/actions/workflows/tests.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

Python automation for Linux that keeps three systems in sync: your **Zotero** library (via the Zotero API and local Zotero Desktop storage), your **Google Drive** PDF folder (mounted via `rclone` or another sync folder), and your **Obsidian** vault (pointing to the same folder).

## Table of Contents

- [Architecture](#architecture)
- [Prerequisites](#prerequisites)
- [Installation](#installation)
- [Quick Start with Interactive `bootstrap`](#quick-start-with-interactive-bootstrap)
- [Zotero Desktop Plugin (`zotero-sync-recognizer.xpi`)](#zotero-desktop-plugin-zotero-sync-recognizerxpi)
- [Language (English Default / Portuguese Toggle)](#language-english-default--portuguese-toggle)
- [Common Usage Examples](#common-usage-examples)
- [Reference Documentation](#reference-documentation)
- [Logging and Troubleshooting](#logging-and-troubleshooting)
- [Stitch Loop Context](#stitch-loop-context)
- [Testing and Verification](#testing-and-verification)
- [How to Contribute](#how-to-contribute)
- [License](#license)

---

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
| Google Drive / Sync Folder (`zoterodb`) | `zotero_sync_webdav.py` and Obsidian | Collection-mirrored PDF folder hierarchy, Markdown notes, and backup. |

- **Bidirectional folder and collection sync**: Collection identity is tracked by Zotero collection key in `.zotero_folders.json` at the vault root. Renames/moves propagate in both directions; empty folders or empty collections are cleaned up with safeguards (mount check, 14-day ledger age cap, max 10 deletions per run, and `ZOTERO_FOLDER_SYNC_DRY_RUN=1` preview).
- **Data safety**: Duplicates and removed PDFs move to a hash-verified local quarantine (`~/.cache/zotero_sync_webdav/quarantine`, retained for 30 days), and removed Zotero items move to Zotero's built-in trash. The synchronizer only manages `.pdf` files and ignores `.md` notes and `.obsidian/`.

---

## Prerequisites

- **OS**: Linux with `systemd --user` (interactive `bootstrap` also supports macOS and Windows path defaults)
- **Python**: Python **3.12** (tested in CI on Python 3.12)
- **Required system tools**:
  - `pdftotext` (`poppler-utils`) — extracts PDF text previews for title inspection and repair
  - **Zotero Desktop** — required for local PDF import and automatic metadata recognition
- **Optional system tools**:
  - `rclone` — optional helper if you mount Google Drive or WebDAV via FUSE

On Debian/Ubuntu:

```bash
sudo apt update
sudo apt install python3 python3-pip poppler-utils
# Optional, if mounting Google Drive via rclone:
sudo apt install rclone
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

2. *(Optional)* If you use `rclone` to mount Google Drive, configure your remote with `rclone config`.

---

## Quick Start with Interactive `bootstrap`

Run the interactive setup wizard:

```bash
python3 zotero_sync_webdav.py bootstrap
# Re-run later to update settings while preserving unchanged fields:
python3 zotero_sync_webdav.py bootstrap --reconfigure
```

`bootstrap` walks through setup safely and idempotently:

1. **System dependencies**: checks required tools (`python3`, `pdftotext`, `zotero`) and reports optional `rclone` availability.
2. **Python dependencies**: checks `pyzotero`, `python-dotenv`, and `tqdm`.
3. **Sync target folder & optional mount unit**: if `ZOTERO_MOUNT_UNIT` is configured on a `systemd --user` host, checks whether that unit is active; also verifies that `ZOTERO_SYNC_TARGET_FOLDER` is accessible (or defers prompting to step 4 if not yet configured).
4. **Zotero configuration (`zotero_sync.env`)**: checks for an existing config file (`~/.config/zotero_sync_webdav/zotero_sync.env`, `./.env`, or `ZOTERO_ENV_FILE`). If none exists (or `--reconfigure` is passed), prompts for `ZOTERO_LIBRARY_ID`, `ZOTERO_API_KEY` (masked), `ZOTERO_SYNC_TARGET_FOLDER`, and optional `ZOTERO_MOUNT_UNIT`, validates credentials against the Zotero API, and writes `~/.config/zotero_sync_webdav/zotero_sync.env` with `0600` permissions.
5. **Zotero API verification**: validates connectivity and offers inline credential repair if an existing config fails authentication.
6. **Systemd autostart & plugin status**: installs `~/.local/bin/run_zotero_sync.sh`, `zotero-sync.service`, `zotero-sync.timer`, and `zotero-sync-watch.service` (or prints manual scheduling guidance if `systemd --user` is unavailable), and reports the live status of the Zotero Desktop recognizer plugin (`plugin-ping`).

Re-running `bootstrap` is safe: it skips already valid steps, preserves existing credentials, and reports only missing items. In non-interactive shells (`stdin` not a TTY), it prints exact commands to finish pending steps instead of blocking on prompts.

### Manual template-based setup (optional)

```bash
# 1. Create your credentials file (chmod 600)
mkdir -p ~/.config/zotero_sync_webdav
cp .env.example ~/.config/zotero_sync_webdav/zotero_sync.env
chmod 600 ~/.config/zotero_sync_webdav/zotero_sync.env
# Edit ~/.config/zotero_sync_webdav/zotero_sync.env with your Zotero ID, API key, and target folder

# 2. (Optional) If mounting Google Drive with rclone + systemd --user, copy and adapt the reference template:
mkdir -p ~/.config/systemd/user
cp templates/rclone-google-drive.service.example ~/.config/systemd/user/rclone-google-drive.service
systemctl --user daemon-reload
systemctl --user enable --now rclone-google-drive.service
# Then set ZOTERO_MOUNT_UNIT=rclone-google-drive.service in zotero_sync.env

# 3. Install Zotero Sync autostart units
python3 zotero_sync_webdav.py setup-autostart
```

Never commit real `.env` files or API keys.

---

## Zotero Desktop Plugin (`zotero-sync-recognizer.xpi`)

Importing new PDFs and triggering Zotero's native metadata recognition uses the bundled Zotero Desktop plugin `zotero-sync-recognizer.xpi`.

1. Open **Zotero Desktop** → **Tools → Plugins** (or **Tools → Add-ons**).
2. Click the gear icon (**⚙**) → **Install Plugin From File...** and select `zotero-sync-recognizer.xpi` from the repository root.
3. Restart Zotero Desktop and verify connectivity:

```bash
python3 zotero_sync_webdav.py plugin-ping
```

> **One-time upgrade note:** The plugin ID is `zotero-sync-recognizer@luascfl.github.io`. If you previously installed an older XPI, remove the old **Zotero Sync Recognizer** add-on in Zotero Desktop, reinstall `zotero-sync-recognizer.xpi` (or run `setup-autostart`), and restart Zotero.

If you edit files under `zotero_sync_recognizer/`, rebuild the `.xpi` and verify its checksum:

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

## Common Usage Examples

Running `python3 zotero_sync_webdav.py` with no subcommand executes `sync`. Mutating subcommands default to `--dry-run`; pass `--apply` to commit changes.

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

## Reference Documentation

For complete tables and operational details, see **[`docs/REFERENCE.md`](docs/REFERENCE.md)**:

- Full 19-subcommand CLI reference table and flags
- All runtime `ZOTERO_*` environment variables and `.env` precedence order
- Structured error code severities (`ZSW-AREA-NNN`) and JSONL event queries
- Read-only weekly Library Health GitHub Action setup (`.github/workflows/library-health.yml`)

---

## Logging and Troubleshooting

Daily logs live in `~/.cache/zotero_sync_webdav/logs/zotero_sync_today.log` alongside structured JSONL event logs (`events-YYYY-MM-DD.jsonl`). Inspect error codes (`ZSW-AREA-NNN`) and recent runs with:

```bash
python3 zotero_sync_webdav.py explain                     # list full error catalog (alias: explicar)
python3 zotero_sync_webdav.py explain ZSW-HASH-001        # probable cause & remediation
python3 zotero_sync_webdav.py events --run latest         # all events from latest run (alias: eventos --run ultimo)
python3 zotero_sync_webdav.py events --code ZSW-HASH-001 --days 7
```

- **Target folder or mount unavailable (`ZSW-SYS-002`)**: Verify `ZOTERO_SYNC_TARGET_FOLDER` is mounted and accessible; if using an optional systemd mount unit (`ZOTERO_MOUNT_UNIT`), inspect it with `systemctl --user status <unit>`.
- **Plugin ping fails (HTTP 401 or connection refused)**: Ensure Zotero Desktop is running with `zotero-sync-recognizer.xpi` enabled, restart Zotero so it reads `~/.config/zotero_sync_webdav/plugin_auth_token`, and re-run `plugin-ping`.
- **Missing Python dependencies or `pdftotext`**: Run `python3 -m pip install -r requirements.txt` and `sudo apt install poppler-utils`.

---

## Stitch Loop Context

Requires Node.js 20+ and `@google/stitch` (`npm install -g @google/stitch`). Enable Loop with `stitch enable loop`; configure the project workspace with `stitch config set workspace <workspace-id>`. The local `.stitch.json` binding is ignored by Git.

The uploader accepts a JSON payload on standard input, validates it with Stitch's dry-run mode first, and sends nothing unless `--send` is specified.

```bash
cat <<'JSON' | scripts/stitch-context.sh create
{"dataSource":"zotero_sync_webdav","description":"Factual description of the selected records","data":{"records":[]}}
JSON
```

To send after reviewing the preview, add `--send` after `create`. To refresh an existing context, use `scripts/stitch-context.sh edit <context-id> [--send]`. For local documents, use `stitch upload file <path> --dry-run` before uploading. Do not send credentials, API keys, access tokens, private PDFs, or identifiable library records. Choose the data stream and privacy scope before sending.

## Testing and Verification

Run the full offline verification suite (the same entrypoint executed by `.github/workflows/tests.yml` and `.githooks/pre-commit`):

```bash
./scripts/verify.sh
```

`scripts/verify.sh` runs `ruff` linting, shell syntax checks (`bash -n`), `py_compile`, `node --check` on the Zotero plugin bootstrap script, `sha256sum -c zotero-sync-recognizer.xpi.sha256`, and `python3 -m unittest discover -s tests` (isolated via `tests/test_000_isolation.py`, including documentation sync checks).

---

## How to Contribute

1. Fork the repository and create a feature branch from `main`.
2. Install runtime and development dependencies:
   ```bash
   python3 -m pip install -r requirements.txt -r requirements-dev.txt
   git config core.hooksPath .githooks
   ```
3. Make your changes and update tests and documentation (`README.md`, `README.pt-BR.md`, `docs/REFERENCE.md`, `.env.example`) as needed. Never commit real `.env` files, API keys, or personal paths.
4. If you modify `zotero_sync_recognizer/`, rebuild the plugin package with `python3 zotero_sync_webdav.py build-xpi`.
5. Run `./scripts/verify.sh` and confirm all checks pass before opening a Pull Request.

---

## License

This project is licensed under the MIT License — see [LICENSE](LICENSE) for details.
