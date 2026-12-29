#!/usr/bin/env bash
set -euo pipefail

SHELL_SCRIPTS=()

discover_shell_scripts() {
  SHELL_SCRIPTS=()
  local script

  if command -v git >/dev/null 2>&1 && git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    while IFS= read -r -d '' script; do
      if [[ -f "$script" ]]; then
        SHELL_SCRIPTS+=("$script")
      fi
    done < <(git ls-files -z -- '.githooks/pre-commit' '*.sh')
  else
    local had_nullglob=0
    if shopt -q nullglob; then
      had_nullglob=1
    fi
    shopt -s nullglob
    for script in .githooks/pre-commit *.sh scripts/*.sh; do
      if [[ -f "$script" ]]; then
        SHELL_SCRIPTS+=("$script")
      fi
    done
    if (( had_nullglob == 0 )); then
      shopt -u nullglob
    fi
  fi

  if (( ${#SHELL_SCRIPTS[@]} == 0 )); then
    echo "Error: no shell scripts found to syntax-check." >&2
    return 1
  fi
}

check_shell_scripts() {
  discover_shell_scripts
  local script
  for script in "${SHELL_SCRIPTS[@]}"; do
    bash -n "$script"
  done
}

main() {
  cd "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

  if ! command -v ruff >/dev/null 2>&1; then
    echo "Error: ruff is required for verification. Install it with: python3 -m pip install -r requirements-dev.txt" >&2
    exit 1
  fi

  ruff check --select E4,E7,E9,F .
  check_shell_scripts
  python3 -c "import inspect, zotero_sync_webdav as z; assert 'upload_timeout' in inspect.signature(z.zotero.Zotero.__init__).parameters; z.resolve_pyzotero_upload_timeout()"
  python3 -m py_compile zotero_sync_webdav.py zotero_storage_quota_audit.py bench_web_cache_selection.py
  bash -n <(python3 -c "from pathlib import Path; import zotero_sync_webdav as z; print(z.render_launcher_script(Path(z.__file__).resolve(), 'python3'))")
  node --check zotero_sync_recognizer/bootstrap.js
  sha256sum -c zotero-sync-recognizer.xpi.sha256
  python3 -m unittest discover -s tests
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
