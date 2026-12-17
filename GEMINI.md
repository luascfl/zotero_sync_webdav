# GEMINI.md

Gemini is the implementation executor for closed Ralph stories in this repository.

## Before editing
1. Read `AGENTS.md`.
2. Read `.context/docs/README.md`.
3. Read `.context/plans/STATE.md`.
4. Read `.context/workflow/README.md` and `.context/workflow/prd.json`.
5. Implement exactly one selected story.

## Constraints
- Target Linux with mounted WebDAV.
- Keep the main sync automated.
- Do not introduce product surfaces, UI, web server, or package restructuring unless the active story says so.
- Do not use real Zotero credentials or live API calls in unit tests.
- Preserve the current supporting scripts unless the active story explicitly touches them.

## Verification baseline
Enable the repository pre-commit hook once per clone:

```bash
git config core.hooksPath .githooks
```

Run the story-specific commands first. At minimum, keep the full CI verification gate passing:

```bash
python3 -m py_compile zotero_sync_webdav.py zotero_storage_quota_audit.py bench_web_cache_selection.py
bash -n <(python3 -c "from pathlib import Path; import zotero_sync_webdav as z; print(z.render_launcher_script(Path(z.__file__).resolve(), 'python3'))")
bash -n run_sync_until_done.sh autoresearch.sh
node --check zotero_sync_recognizer/bootstrap.js
sha256sum -c zotero-sync-recognizer.xpi.sha256
python3 -m unittest discover -s tests
```

The main script now exposes integrated operational modes:
- `python3 zotero_sync_webdav.py sync` or no args
- `python3 zotero_sync_webdav.py diagnostico`
- `python3 zotero_sync_webdav.py remove-duplicatas [--executar]`
- `python3 zotero_sync_webdav.py duplicatas-relatorio`
- `python3 zotero_sync_webdav.py setup-autostart`

If tests are added, also run the narrow test command added by the story.
