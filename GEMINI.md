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

Install dev/lint dependencies (Ruff) once per environment if not already available:

```bash
python3 -m pip install -r requirements-dev.txt
```

Run the story-specific commands first. At minimum, keep the full CI verification gate passing via the shared script used by `.github/workflows/tests.yml` and `.githooks/pre-commit`:

```bash
./scripts/verify.sh
```

The main script now exposes integrated operational modes:
- `python3 zotero_sync_webdav.py sync` or no args
- `python3 zotero_sync_webdav.py diagnose`
- `python3 zotero_sync_webdav.py remove-duplicates [--apply]`
- `python3 zotero_sync_webdav.py duplicates-report`
- `python3 zotero_sync_webdav.py repair-titles [--apply]`
- `python3 zotero_sync_webdav.py setup-autostart`

If tests are added, also run the narrow test command added by the story.
