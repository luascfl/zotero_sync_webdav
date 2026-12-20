#!/usr/bin/env bash
set -euo pipefail

cd "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if ! command -v ruff >/dev/null 2>&1; then
  echo "Error: ruff is required for verification. Install it with: python3 -m pip install -r requirements-dev.txt" >&2
  exit 1
fi

ruff check --select E4,E7,E9,F .
bash -n .githooks/pre-commit
bash -n scripts/verify.sh
python3 -c "import inspect, zotero_sync_webdav as z; assert 'upload_timeout' in inspect.signature(z.zotero.Zotero.__init__).parameters; z.resolve_pyzotero_upload_timeout()"
python3 -m py_compile zotero_sync_webdav.py zotero_storage_quota_audit.py bench_web_cache_selection.py
bash -n <(python3 -c "from pathlib import Path; import zotero_sync_webdav as z; print(z.render_launcher_script(Path(z.__file__).resolve(), 'python3'))")
bash -n run_sync_until_done.sh autoresearch.sh
node --check zotero_sync_recognizer/bootstrap.js
sha256sum -c zotero-sync-recognizer.xpi.sha256
python3 -m unittest discover -s tests
