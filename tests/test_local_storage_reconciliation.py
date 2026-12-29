import contextlib
import copy
import hashlib
import io
import os
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

import zotero_sync_webdav as zsync


def _make_attachment(key: str, filename: str, date_modified: str = "2026-01-01T00:00:00Z") -> dict:
    return {
        "key": key,
        "data": {
            "key": key,
            "itemType": "attachment",
            "contentType": "application/pdf",
            "filename": filename,
            "title": filename,
            "dateModified": date_modified,
        },
    }


def _make_filename_indexes(attachments: list[dict]) -> tuple[dict, dict]:
    exact = {}
    aggressive = {}
    for item in attachments:
        filename = item["data"]["filename"]
        info = {
            "original": filename,
            "key": item["key"],
            "dateModified": item["data"].get("dateModified"),
        }
        exact[zsync.normalize_filename(filename)] = info
        aggressive[zsync.normalize_aggressive(filename)] = info
    return exact, aggressive


@contextlib.contextmanager
def _patched_run_sync_env(
    drive_dir: Path,
    storage_dir: Path,
    attachments: list[dict],
    extra_patches: list | None = None,
):
    exact, aggressive = _make_filename_indexes(attachments)
    fake_zot = MagicMock()
    fake_zot.collections.return_value = []

    patches = [
        patch.object(zsync, "TARGET_FOLDER", str(drive_dir)),
        patch.object(zsync, "LOCAL_COPY_DIR", str(storage_dir)),
        patch.object(zsync, "ensure_single_instance", return_value=None),
        patch.object(zsync, "check_environment_requirements", return_value=None),
        patch.object(zsync, "connect_zotero_client", return_value=fake_zot),
        patch.object(zsync, "preflight_checks", return_value=None),
        patch.object(zsync, "publish_sync_status", return_value=None),
        patch.object(zsync, "send_sync_progress_notification", return_value=None),
        patch.object(zsync, "finalize_execution", return_value=None),
        patch.object(zsync, "web_cache_enabled", return_value=False),
        patch.object(zsync, "ensure_desktop_recognizer_available", return_value=False),
        patch.object(
            zsync,
            "collect_all_attachments",
            return_value=(attachments, dict(exact), dict(aggressive)),
        ),
        patch.object(zsync, "normalize_standalone_attachment_names", return_value=False),
        patch.object(zsync, "recognize_standalone_pdf_attachments", return_value=False),
        patch.object(zsync, "collect_all_bibliographic_items", return_value=[]),
        patch.object(zsync, "enforce_attachment_metadata_filenames", return_value=False),
        patch.object(zsync, "fetch_zotero_collections", return_value=[]),
        patch.object(zsync, "reconcile_collection_folder_renames", return_value=False),
        patch.object(zsync, "ensure_drive_content_collections", return_value=False),
        patch.object(zsync, "ensure_unified_vault_collection_directories", return_value=None),
        patch.object(zsync, "run_safe_bibliographic_duplicate_cleanup", return_value=False),
        patch.object(zsync, "clear_stale_review_duplicate_tags", return_value=None),
        patch.object(zsync, "prune_superseded_collections", return_value=False),
        patch.object(zsync, "write_folder_ledger_if_clean", return_value=None),
        patch.object(zsync, "materialize_zotero_attachments_to_drive", return_value=None),
        patch.object(zsync, "tqdm", side_effect=lambda it, **kw: it),
    ]
    if extra_patches:
        patches.extend(extra_patches)

    with contextlib.ExitStack() as stack:
        for p in patches:
            stack.enter_context(p)
        with contextlib.redirect_stdout(io.StringIO()):
            yield fake_zot


class LocalStorageReconciliationTests(unittest.TestCase):
    def test_indexes_only_storage_files_absent_from_api_index(self):
        with tempfile.TemporaryDirectory() as tmp:
            storage = Path(tmp)
            indexed = storage / "APIKNOWN1" / "indexed.pdf"
            pending = storage / "LOCALNEW1" / "pending.pdf"
            indexed.parent.mkdir()
            pending.parent.mkdir()
            indexed.write_bytes(b"already indexed")
            pending.write_bytes(b"awaiting API sync")

            with patch.object(zsync, "LOCAL_COPY_DIR", str(storage)):
                hashes = zsync.build_unindexed_local_storage_hashes({"APIKNOWN1": str(indexed)})

        self.assertEqual(hashes, {hashlib.sha256(b"awaiting API sync").hexdigest()})

    def test_returns_empty_set_when_storage_directory_is_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing_storage = str(Path(tmp) / "missing")
            with patch.object(zsync, "LOCAL_COPY_DIR", missing_storage):
                hashes = zsync.build_unindexed_local_storage_hashes({})

        self.assertEqual(hashes, set())

    def test_unindexed_scan_skips_already_indexed_folders_without_listing_or_realpath(self):
        with tempfile.TemporaryDirectory() as tmp:
            storage = Path(tmp)
            indexed = storage / "APIKNOWN1" / "indexed.pdf"
            indexed.parent.mkdir()
            indexed.write_bytes(b"already indexed")

            with (
                patch.object(zsync, "LOCAL_COPY_DIR", str(storage)),
                patch.object(zsync, "get_latest_pdf_path", wraps=zsync.get_latest_pdf_path) as mock_latest,
                patch.object(os.path, "realpath", wraps=os.path.realpath) as mock_realpath,
            ):
                hashes = zsync.build_unindexed_local_storage_hashes({"APIKNOWN1": str(indexed)})

        self.assertEqual(hashes, set())
        mock_latest.assert_not_called()
        mock_realpath.assert_not_called()

    def test_unindexed_scan_keeps_realpath_check_for_non_key_symlink_entries(self):
        with tempfile.TemporaryDirectory() as tmp:
            storage = Path(tmp)
            indexed = storage / "APIKNOWN1" / "indexed.pdf"
            indexed.parent.mkdir()
            indexed.write_bytes(b"already indexed")

            alias_dir = storage / "ALIAS_DIR"
            alias_dir.mkdir()
            alias_pdf = alias_dir / "linked.pdf"
            os.symlink(indexed, alias_pdf)

            with patch.object(zsync, "LOCAL_COPY_DIR", str(storage)):
                hashes = zsync.build_unindexed_local_storage_hashes({"APIKNOWN1": str(indexed)})

        self.assertEqual(hashes, set())

    def test_steady_state_caso1_skips_local_hash_index_construction_and_reuses_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            drive_dir = root / "drive"
            storage_dir = root / "storage"
            drive_dir.mkdir()
            storage_dir.mkdir()

            payload = b"%PDF-1.4 steady state content"
            (drive_dir / "Paper_A.pdf").write_bytes(payload)
            local_a = storage_dir / "KEYA" / "Paper_A.pdf"
            local_a.parent.mkdir()
            local_a.write_bytes(payload)

            attachments = [_make_attachment("KEYA", "Paper_A.pdf")]
            captured_key_to_path: dict[str, str] = {}

            def capture_materialize(*args, **kwargs):
                # key_to_path is the 10th positional arg (index 9)
                captured_key_to_path.update(args[9])

            with (
                patch.object(zsync, "build_local_storage_index", wraps=zsync.build_local_storage_index) as mock_build_idx,
                patch.object(
                    zsync,
                    "build_unindexed_local_storage_hashes",
                    wraps=zsync.build_unindexed_local_storage_hashes,
                ) as mock_build_unidx,
                patch.object(zsync, "get_latest_pdf_path", wraps=zsync.get_latest_pdf_path) as mock_latest,
                _patched_run_sync_env(
                    drive_dir,
                    storage_dir,
                    attachments,
                    extra_patches=[
                        patch.object(zsync, "materialize_zotero_attachments_to_drive", side_effect=capture_materialize),
                    ],
                ),
            ):
                zsync.run_sync_mode()

        mock_build_idx.assert_not_called()
        mock_build_unidx.assert_not_called()
        self.assertEqual(mock_latest.call_count, 0)
        self.assertEqual(captured_key_to_path.get("KEYA"), str(local_a))

    def test_early_exit_empty_drive_performs_zero_local_storage_scans(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            drive_dir = root / "drive"
            storage_dir = root / "storage"
            drive_dir.mkdir()
            storage_dir.mkdir()

            local_a = storage_dir / "KEYA" / "Paper_A.pdf"
            local_a.parent.mkdir()
            local_a.write_bytes(b"%PDF-1.4 local only")

            attachments = [_make_attachment("KEYA", "Paper_A.pdf")]

            with (
                patch.object(zsync, "build_local_storage_index", wraps=zsync.build_local_storage_index) as mock_build_idx,
                patch.object(
                    zsync,
                    "build_unindexed_local_storage_hashes",
                    wraps=zsync.build_unindexed_local_storage_hashes,
                ) as mock_build_unidx,
                _patched_run_sync_env(drive_dir, storage_dir, attachments),
            ):
                zsync.run_sync_mode()

        mock_build_idx.assert_not_called()
        mock_build_unidx.assert_not_called()

    def test_early_exit_failed_probe_performs_zero_local_storage_scans(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            drive_dir = root / "drive"
            storage_dir = root / "storage"
            drive_dir.mkdir()
            storage_dir.mkdir()

            (drive_dir / "Paper_A.pdf").write_bytes(b"%PDF-1.4 drive copy")
            local_a = storage_dir / "KEYA" / "Paper_A.pdf"
            local_a.parent.mkdir()
            local_a.write_bytes(b"%PDF-1.4 local copy")

            attachments = [_make_attachment("KEYA", "Paper_A.pdf")]

            with (
                patch.object(zsync, "build_local_storage_index", wraps=zsync.build_local_storage_index) as mock_build_idx,
                patch.object(
                    zsync,
                    "build_unindexed_local_storage_hashes",
                    wraps=zsync.build_unindexed_local_storage_hashes,
                ) as mock_build_unidx,
                _patched_run_sync_env(
                    drive_dir,
                    storage_dir,
                    attachments,
                    extra_patches=[patch.object(zsync, "probe_pdf_content_read", return_value=False)],
                ),
            ):
                with self.assertRaises(SystemExit) as raised:
                    zsync.run_sync_mode()
            self.assertEqual(raised.exception.code, 1)

        mock_build_idx.assert_not_called()
        mock_build_unidx.assert_not_called()

    def test_caso3_and_caso4_build_hash_indexes_lazily_once(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            drive_dir = root / "drive"
            storage_dir = root / "storage"
            drive_dir.mkdir()
            storage_dir.mkdir()

            # CASO 3: renamed Drive PDF with same hash as KEYA
            renamed_payload = b"%PDF-1.4 renamed document content"
            renamed_drive = drive_dir / "Renamed_Paper_A.pdf"
            renamed_drive.write_bytes(renamed_payload)
            local_a = storage_dir / "KEYA" / "Original_Paper_A.pdf"
            local_a.parent.mkdir()
            local_a.write_bytes(renamed_payload)
            # Make Drive file newer than Zotero dateModified (2026-01-01)
            os.utime(renamed_drive, (1800000000, 1800000000))

            # CASO 4: brand new Drive PDF not present in Zotero or local storage
            new_payload = b"%PDF-1.4 brand new document"
            (drive_dir / "Brand_New.pdf").write_bytes(new_payload)

            attachments = [_make_attachment("KEYA", "Original_Paper_A.pdf")]

            def fake_desktop_import(file_path, collection_key, parent_key=None, auto_recognize=False):
                new_dir = storage_dir / "KEYNEW"
                new_dir.mkdir(exist_ok=True)
                (new_dir / os.path.basename(file_path)).write_bytes(new_payload)
                return {
                    "attachmentKey": "KEYNEW",
                    "attachmentFilename": os.path.basename(file_path),
                    "parentKey": "",
                }

            with (
                patch.object(zsync, "build_local_storage_index", wraps=zsync.build_local_storage_index) as mock_build_idx,
                patch.object(
                    zsync,
                    "build_unindexed_local_storage_hashes",
                    wraps=zsync.build_unindexed_local_storage_hashes,
                ) as mock_build_unidx,
                patch.object(zsync, "rename_local_attachment", side_effect=lambda z, k, p, n, item=None: p) as mock_rename,
                patch.object(zsync, "import_attachment_via_desktop", side_effect=fake_desktop_import) as mock_import,
                _patched_run_sync_env(
                    drive_dir,
                    storage_dir,
                    attachments,
                    extra_patches=[
                        patch.object(zsync, "ensure_desktop_recognizer_available", return_value=True),
                    ],
                ),
            ):
                zsync.run_sync_mode()

        self.assertEqual(mock_build_idx.call_count, 1)
        self.assertEqual(mock_build_unidx.call_count, 1)
        mock_rename.assert_called_once()
        mock_import.assert_called_once()

    def test_caso2_and_caso5_update_key_to_path_without_eager_hash_index(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            drive_dir = root / "drive"
            storage_dir = root / "storage"
            drive_dir.mkdir()
            storage_dir.mkdir()

            # CASO 2: name matches, content differs -> Drive updates local copy
            (drive_dir / "Updated.pdf").write_bytes(b"%PDF-1.4 new version from drive")
            local_updated = storage_dir / "KEY2" / "Updated.pdf"
            local_updated.parent.mkdir()
            local_updated.write_bytes(b"%PDF-1.4 old local version")

            # CASO 5: name matches, local copy missing -> Drive recreates local copy
            missing_payload = b"%PDF-1.4 recreated local copy"
            (drive_dir / "MissingLocal.pdf").write_bytes(missing_payload)

            attachments = [
                _make_attachment("KEY2", "Updated.pdf"),
                _make_attachment("KEY5", "MissingLocal.pdf"),
            ]
            captured_key_to_path: dict[str, str] = {}

            def capture_materialize(*args, **kwargs):
                captured_key_to_path.update(args[9])

            with (
                patch.object(zsync, "build_local_storage_index", wraps=zsync.build_local_storage_index) as mock_build_idx,
                patch.object(
                    zsync,
                    "build_unindexed_local_storage_hashes",
                    wraps=zsync.build_unindexed_local_storage_hashes,
                ) as mock_build_unidx,
                _patched_run_sync_env(
                    drive_dir,
                    storage_dir,
                    attachments,
                    extra_patches=[
                        patch.object(zsync, "materialize_zotero_attachments_to_drive", side_effect=capture_materialize),
                    ],
                ),
            ):
                zsync.run_sync_mode()

            self.assertEqual(local_updated.read_bytes(), b"%PDF-1.4 new version from drive")
            recreated = storage_dir / "KEY5" / "MissingLocal.pdf"
            self.assertTrue(recreated.exists())
            self.assertEqual(recreated.read_bytes(), missing_payload)
            self.assertEqual(captured_key_to_path.get("KEY2"), str(local_updated))
            self.assertEqual(captured_key_to_path.get("KEY5"), str(recreated))

        mock_build_idx.assert_not_called()
        mock_build_unidx.assert_not_called()

    def test_unindexed_local_storage_hashes_ignores_stale_directories(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            storage_dir = Path(temp_dir) / "storage"
            fresh_dir = storage_dir / "FRESH001"
            stale_dir = storage_dir / "STALE001"
            fresh_dir.mkdir(parents=True)
            stale_dir.mkdir(parents=True)
            fresh_pdf = fresh_dir / "fresh.pdf"
            stale_pdf = stale_dir / "stale.pdf"
            fresh_pdf.write_bytes(b"%PDF-1.4 fresh import")
            stale_pdf.write_bytes(b"%PDF-1.4 old web cache")
            old_ts = zsync.time.time() - (48 * 3600)
            os.utime(stale_pdf, (old_ts, old_ts))

            with patch.object(zsync, "LOCAL_COPY_DIR", str(storage_dir)):
                hashes = zsync.build_unindexed_local_storage_hashes({})
                fresh_hash = zsync.compute_sha256(str(fresh_pdf))
                stale_hash = zsync.compute_sha256(str(stale_pdf))

            self.assertIn(fresh_hash, hashes)
            self.assertNotIn(stale_hash, hashes)

    def test_update_fallback_parent_title_from_drive_rename(self):
        updated = []

        class FakeZot:
            def update_item(self, payload):
                updated.append(dict(payload))

        bare_parent = {
            "key": "PARFB001",
            "version": 1,
            "data": {
                "key": "PARFB001",
                "version": 1,
                "itemType": "document",
                "title": "old_scan",
                "creators": [],
                "date": "",
            },
        }
        verified_parent = {
            "key": "PARVER01",
            "version": 1,
            "data": {
                "key": "PARVER01",
                "version": 1,
                "itemType": "book",
                "title": "Verified Book",
                "ISBN": "978-85-0000-001-1",
            },
        }
        fake_zot = FakeZot()
        self.assertTrue(
            zsync._update_fallback_parent_title_from_drive_rename(
                fake_zot,
                bare_parent,
                "Texto reorganizado da aula 3.pdf",
            )
        )
        self.assertEqual(bare_parent["data"]["title"], "Texto reorganizado da aula 3")
        self.assertEqual(len(updated), 1)
        self.assertFalse(
            zsync._update_fallback_parent_title_from_drive_rename(
                fake_zot,
                verified_parent,
                "Outro nome.pdf",
            )
        )
        self.assertFalse(
            zsync._update_fallback_parent_title_from_drive_rename(
                fake_zot,
                bare_parent,
                "scan001.pdf",
            )
        )

    def test_plan_drive_deleted_zotero_trash_guards(self):
        now = zsync.datetime(2026, 12, 22, 15, 0, 0, tzinfo=zsync.UTC)
        ledger = {
            "version": zsync.SYNCED_PDF_LEDGER_VERSION,
            "updated_at": "2026-12-22T12:00:00+00:00",
            "entries": {
                "ATTDEL01": {"relative_path": "col/1.pdf", "filename": "1.pdf", "parent_key": "PARDEL01", "hash": "h_del"},
                "ATTMOV01": {"relative_path": "col/moved.pdf", "filename": "moved.pdf", "parent_key": "PARMOV01", "hash": "h_mov"},
                "ATTNEW01": {"relative_path": "col/edited.pdf", "filename": "edited.pdf", "parent_key": "PARNEW01", "hash": "h_new"},
            },
        }
        attachments = [
            {"key": "ATTDEL01", "version": 1, "data": {"key": "ATTDEL01", "itemType": "attachment", "contentType": "application/pdf", "parentItem": "PARDEL01", "filename": "1.pdf", "dateModified": "2026-12-20T00:00:00Z"}},
            {"key": "ATTMOV01", "version": 1, "data": {"key": "ATTMOV01", "itemType": "attachment", "contentType": "application/pdf", "parentItem": "PARMOV01", "filename": "moved.pdf", "dateModified": "2026-12-20T00:00:00Z"}},
            {"key": "ATTNEW01", "version": 1, "data": {"key": "ATTNEW01", "itemType": "attachment", "contentType": "application/pdf", "parentItem": "PARNEW01", "filename": "edited.pdf", "dateModified": "2026-12-22T14:00:00Z"}},
            {"key": "ATTUNTRK", "version": 1, "data": {"key": "ATTUNTRK", "itemType": "attachment", "contentType": "application/pdf", "parentItem": "PARUNTRK", "filename": "brand_new.pdf", "dateModified": "2026-12-22T14:00:00Z"}},
        ]
        parents = {
            "PARDEL01": {"key": "PARDEL01", "version": 1, "data": {"title": "1", "dateModified": "2026-12-20T00:00:00Z"}},
            "PARMOV01": {"key": "PARMOV01", "version": 1, "data": {"title": "moved", "dateModified": "2026-12-20T00:00:00Z"}},
            "PARNEW01": {"key": "PARNEW01", "version": 1, "data": {"title": "edited", "dateModified": "2026-12-20T00:00:00Z"}},
        }

        # Present Drive has some other file + relocated hash h_mov
        cands, status = zsync.plan_drive_deleted_zotero_trash(
            ledger,
            attachments,
            parents,
            {"other.pdf": "/d/other.pdf"},
            {"other.pdf": "/d/other.pdf"},
            {"other.pdf": "/d/other.pdf"},
            {"other.pdf": "/d/other.pdf"},
            {"h_mov": [{"path": "/d/renamed.pdf"}]},
            now=now,
        )
        self.assertEqual(status, "ok")
        self.assertEqual([c["attachment_key"] for c in cands], ["ATTDEL01"])

        # Empty drive guard
        cands_empty, status_empty = zsync.plan_drive_deleted_zotero_trash(
            ledger, attachments, parents, {}, {}, {}, {}, {}, now=now,
        )
        self.assertEqual((cands_empty, status_empty), ([], "empty_drive"))

        # Stale ledger guard (> 14 days)
        stale_ledger = {**ledger, "updated_at": "2026-12-01T00:00:00+00:00"}
        cands_stale, status_stale = zsync.plan_drive_deleted_zotero_trash(
            stale_ledger, attachments, parents, {"other.pdf": "/d/other.pdf"}, {}, {}, {}, {}, now=now,
        )
        self.assertEqual((cands_stale, status_stale), ([], "stale_ledger"))

        # Safety cap guard returns blocked candidates so caller can hold re-materialization
        cands_cap, status_cap = zsync.plan_drive_deleted_zotero_trash(
            ledger,
            attachments,
            parents,
            {"other.pdf": "/d/other.pdf"},
            {},
            {},
            {},
            {},
            now=now,
            max_deletes=0,
        )
        self.assertEqual(status_cap, "safety_cap_exceeded")
        self.assertEqual([c["attachment_key"] for c in cands_cap], ["ATTDEL01", "ATTMOV01"])

        # Explicit one-run override allows planned Trash moves when safety cap would otherwise trigger
        cands_override, status_override = zsync.plan_drive_deleted_zotero_trash(
            ledger,
            attachments,
            parents,
            {"other.pdf": "/d/other.pdf"},
            {},
            {},
            {},
            {},
            now=now,
            max_deletes=0,
            allow_bulk_delete=True,
        )
        self.assertEqual(status_override, "ok")
        self.assertEqual([c["attachment_key"] for c in cands_override], ["ATTDEL01", "ATTMOV01"])

    def test_reconcile_drive_deleted_pdfs_trashes_empty_parent_and_keeps_parent_with_notes(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            ledger_path = str(Path(temp_dir) / "ledger.json")
            zsync.save_synced_pdf_ledger(
                {
                    "ATTEMP01": {"relative_path": "1.pdf", "filename": "1.pdf", "parent_key": "PAREMP01", "hash": "h1"},
                    "ATTNOT01": {"relative_path": "2.pdf", "filename": "2.pdf", "parent_key": "PARNOT01", "hash": "h2"},
                },
                path=ledger_path,
                updated_at="2026-12-22T12:00:00+00:00",
            )
            attachments = [
                {"key": "ATTEMP01", "version": 1, "data": {"key": "ATTEMP01", "itemType": "attachment", "contentType": "application/pdf", "parentItem": "PAREMP01", "filename": "1.pdf", "dateModified": "2026-12-20T00:00:00Z"}},
                {"key": "ATTNOT01", "version": 1, "data": {"key": "ATTNOT01", "itemType": "attachment", "contentType": "application/pdf", "parentItem": "PARNOT01", "filename": "2.pdf", "dateModified": "2026-12-20T00:00:00Z"}},
                {"key": "ATTKEEP1", "version": 1, "data": {"key": "ATTKEEP1", "itemType": "attachment", "contentType": "application/pdf", "parentItem": "PARKEEP1", "filename": "keep.pdf", "dateModified": "2026-12-20T00:00:00Z"}},
            ]
            parents = {
                "PAREMP01": {"key": "PAREMP01", "version": 1, "data": {"key": "PAREMP01", "title": "1", "dateModified": "2026-12-20T00:00:00Z"}},
                "PARNOT01": {"key": "PARNOT01", "version": 1, "data": {"key": "PARNOT01", "title": "2", "dateModified": "2026-12-20T00:00:00Z"}},
                "PARKEEP1": {"key": "PARKEEP1", "version": 1, "data": {"key": "PARKEEP1", "title": "keep", "dateModified": "2026-12-20T00:00:00Z"}},
            }
            fake_zot = unittest.mock.MagicMock()
            fake_zot.children.side_effect = lambda pkey: (
                [{"key": "ATTEMP01", "version": 1, "data": {"key": "ATTEMP01"}}]
                if pkey == "PAREMP01"
                else [
                    {"key": "ATTNOT01", "version": 1, "data": {"key": "ATTNOT01"}},
                    {"key": "NOTE0001", "version": 1, "data": {"key": "NOTE0001", "itemType": "note"}},
                ]
            )
            stats = {}
            with (
                patch.object(zsync, "move_item_to_zotero_trash", return_value=["ATTEMP01"]) as mock_trash_parent,
                patch.object(zsync, "patch_item_deleted_flag") as mock_patch_att,
                patch.object(zsync, "record_duplicate_action"),
            ):
                remaining, changed, blocked_keys = zsync.reconcile_drive_deleted_pdfs(
                    fake_zot,
                    attachments,
                    parents,
                    {"keep.pdf": "/d/keep.pdf"},
                    {"keep.pdf": "/d/keep.pdf"},
                    {"keep.pdf": "/d/keep.pdf"},
                    {"keep.pdf": "/d/keep.pdf"},
                    {},
                    stats,
                    ledger_path=ledger_path,
                    now=zsync.datetime(2026, 12, 22, 15, 0, 0, tzinfo=zsync.UTC),
                )

            self.assertTrue(changed)
            self.assertEqual(blocked_keys, set())
            self.assertEqual(stats["drive_deleted_trashed_zotero"], 2)
            self.assertEqual(stats["drive_deleted_blocked_safety_cap"], 0)
            self.assertEqual([a["key"] for a in remaining], ["ATTKEEP1"])
            mock_trash_parent.assert_called_once()
            self.assertEqual(mock_trash_parent.call_args.args[1], "PAREMP01")
            mock_patch_att.assert_called_once_with(fake_zot, "ATTNOT01", 1)
            self.assertNotIn("PAREMP01", parents)
            self.assertIn("PARNOT01", parents)

    def test_reconcile_drive_deleted_pdfs_safety_cap_emits_coded_event_and_returns_blocked_keys(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            ledger_path = str(root / "ledger.json")
            log_dir = root / "logs"
            zsync.save_synced_pdf_ledger(
                {
                    "ATTEMP01": {"relative_path": "1.pdf", "filename": "1.pdf", "parent_key": "PAREMP01", "hash": "h1"},
                    "ATTNOT01": {"relative_path": "2.pdf", "filename": "2.pdf", "parent_key": "PARNOT01", "hash": "h2"},
                },
                path=ledger_path,
                updated_at="2026-12-22T12:00:00+00:00",
            )
            attachments = [
                {"key": "ATTEMP01", "version": 1, "data": {"key": "ATTEMP01", "itemType": "attachment", "contentType": "application/pdf", "parentItem": "PAREMP01", "filename": "1.pdf", "dateModified": "2026-12-20T00:00:00Z"}},
                {"key": "ATTNOT01", "version": 1, "data": {"key": "ATTNOT01", "itemType": "attachment", "contentType": "application/pdf", "parentItem": "PARNOT01", "filename": "2.pdf", "dateModified": "2026-12-20T00:00:00Z"}},
                {"key": "ATTKEEP1", "version": 1, "data": {"key": "ATTKEEP1", "itemType": "attachment", "contentType": "application/pdf", "parentItem": "PARKEEP1", "filename": "keep.pdf", "dateModified": "2026-12-20T00:00:00Z"}},
            ]
            parents = {
                "PAREMP01": {"key": "PAREMP01", "version": 1, "data": {"key": "PAREMP01", "title": "1", "dateModified": "2026-12-20T00:00:00Z"}},
                "PARNOT01": {"key": "PARNOT01", "version": 1, "data": {"key": "PARNOT01", "title": "2", "dateModified": "2026-12-20T00:00:00Z"}},
                "PARKEEP1": {"key": "PARKEEP1", "version": 1, "data": {"key": "PARKEEP1", "title": "keep", "dateModified": "2026-12-20T00:00:00Z"}},
            }
            fake_zot = unittest.mock.MagicMock()
            fake_zot.children.side_effect = lambda pkey: [{"key": "ATTEMP01" if pkey == "PAREMP01" else "ATTNOT01"}]
            stats = {}
            zsync.RUN.reset()
            self.addCleanup(zsync.RUN.reset)
            with (
                patch.object(zsync, "LOG_DIR", str(log_dir)),
                patch.object(zsync, "move_item_to_zotero_trash") as mock_trash_parent,
                patch.object(zsync, "patch_item_deleted_flag") as mock_patch_att,
                self.assertLogs(level="WARNING") as captured,
            ):
                remaining, changed, blocked_keys = zsync.reconcile_drive_deleted_pdfs(
                    fake_zot,
                    attachments,
                    parents,
                    {"keep.pdf": "/d/keep.pdf"},
                    {"keep.pdf": "/d/keep.pdf"},
                    {"keep.pdf": "/d/keep.pdf"},
                    {"keep.pdf": "/d/keep.pdf"},
                    {},
                    stats,
                    ledger_path=ledger_path,
                    now=zsync.datetime(2026, 12, 22, 15, 0, 0, tzinfo=zsync.UTC),
                    max_deletes=1,
                )

                events_path = Path(zsync.events_file_path())
                self.assertTrue(events_path.is_file())
                event_rows = [
                    __import__("json").loads(line)
                    for line in events_path.read_text(encoding="utf-8").splitlines()
                ]

            self.assertFalse(changed)
            self.assertEqual(blocked_keys, {"ATTEMP01", "ATTNOT01"})
            self.assertEqual(len(remaining), len(attachments))
            self.assertEqual(stats["drive_deleted_blocked_safety_cap"], 2)
            self.assertEqual(stats["drive_deleted_trashed_zotero"], 0)
            self.assertEqual(stats["pending"], 1)
            self.assertTrue(any("[ZSW-DEL-001]" in line for line in captured.output))
            self.assertEqual(len(event_rows), 1)
            self.assertEqual(event_rows[0]["code"], "ZSW-DEL-001")
            self.assertEqual(event_rows[0]["severity"], "pending")
            self.assertEqual(event_rows[0]["blocked_count"], 2)
            mock_trash_parent.assert_not_called()
            mock_patch_att.assert_not_called()

            # Explicit one-run override lets the planned Trash moves proceed
            override_stats = {}
            with (
                patch.object(zsync, "move_item_to_zotero_trash", side_effect=[["ATTEMP01"], ["ATTNOT01"]]) as mock_override_trash,
                patch.object(zsync, "record_duplicate_action"),
            ):
                remaining_after, changed_after, blocked_after = zsync.reconcile_drive_deleted_pdfs(
                    fake_zot,
                    attachments,
                    parents,
                    {"keep.pdf": "/d/keep.pdf"},
                    {"keep.pdf": "/d/keep.pdf"},
                    {"keep.pdf": "/d/keep.pdf"},
                    {"keep.pdf": "/d/keep.pdf"},
                    {},
                    override_stats,
                    ledger_path=ledger_path,
                    now=zsync.datetime(2026, 12, 22, 15, 0, 0, tzinfo=zsync.UTC),
                    max_deletes=1,
                    allow_bulk_delete=True,
                )

            self.assertTrue(changed_after)
            self.assertEqual(blocked_after, set())
            self.assertEqual(override_stats["drive_deleted_trashed_zotero"], 2)
            self.assertEqual(override_stats["drive_deleted_blocked_safety_cap"], 0)
            self.assertEqual([a["key"] for a in remaining_after], ["ATTKEEP1"])
            self.assertEqual(mock_override_trash.call_count, 2)

    def test_write_synced_pdf_ledger_if_clean_preserves_ledger_when_safety_cap_blocked(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            drive_dir = root / "drive"
            drive_dir.mkdir()
            keep_pdf = drive_dir / "keep.pdf"
            keep_pdf.write_bytes(b"%PDF-1.4 keep")
            ledger_path = root / "synced_pdfs_ledger.json"
            zsync.save_synced_pdf_ledger(
                {
                    "ATTBLK01": {"relative_path": "deleted.pdf", "filename": "deleted.pdf", "parent_key": "PARBLK01", "hash": "h1"},
                    "ATTKEEP1": {"relative_path": "keep.pdf", "filename": "keep.pdf", "parent_key": "PARKEEP1", "hash": "h2"},
                },
                path=str(ledger_path),
                updated_at="2026-12-22T12:00:00+00:00",
            )
            before_text = ledger_path.read_text(encoding="utf-8")

            written = zsync.write_synced_pdf_ledger_if_clean(
                str(drive_dir),
                [_make_attachment("ATTKEEP1", "keep.pdf")],
                {},
                {},
                [str(keep_pdf)],
                {},
                {"errors": 0, "recoverable_hash_skips": 0, "drive_deleted_blocked_safety_cap": 1},
                path=str(ledger_path),
            )

            self.assertFalse(written)
            self.assertEqual(ledger_path.read_text(encoding="utf-8"), before_text)

    def test_run_sync_mode_excludes_safety_cap_blocked_keys_from_materialization(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            drive_dir = root / "drive"
            storage_dir = root / "storage"
            drive_dir.mkdir()
            storage_dir.mkdir()
            (drive_dir / "Keep.pdf").write_bytes(b"%PDF-1.4 keep")

            attachments = [
                _make_attachment("ATTKEEP1", "Keep.pdf"),
                _make_attachment("ATTBLK01", "Blocked.pdf"),
            ]
            materialized_keys: list[str] = []

            def fake_reconcile(*args, **kwargs):
                stats = args[8]
                stats["drive_deleted_blocked_safety_cap"] = 1
                return args[1], False, {"ATTBLK01"}

            def capture_materialize(*args, **kwargs):
                materialized_keys.extend(a["key"] for a in args[1])

            with (
                patch.object(zsync, "save_synced_pdf_ledger") as mock_save_ledger,
                _patched_run_sync_env(
                    drive_dir,
                    storage_dir,
                    attachments,
                    extra_patches=[
                        patch.object(zsync, "reconcile_drive_deleted_pdfs", side_effect=fake_reconcile),
                        patch.object(zsync, "materialize_zotero_attachments_to_drive", side_effect=capture_materialize),
                    ],
                ),
            ):
                zsync.run_sync_mode()

        self.assertEqual(materialized_keys, ["ATTKEEP1"])
        mock_save_ledger.assert_not_called()


class _BatchTrashFakeZotero:
    """Test double simulating Zotero API v3 POST /items and PATCH /items/{key} for trash writes."""

    def __init__(
        self,
        items: list[dict],
        *,
        conflict_keys_once: set[str] | None = None,
        fail_keys: set[str] | None = None,
        post_transport_error: Exception | None = None,
    ):
        self.endpoint = "https://api.zotero.org"
        self.library_type = "users"
        self.library_id = "999"
        self.items_by_key = {it["key"]: copy.deepcopy(it) for it in items}
        self.conflict_keys_once = set(conflict_keys_once or ())
        self.fail_keys = set(fail_keys or ())
        self.post_transport_error = post_transport_error

        self.children_calls: list[str] = []
        self.item_calls: list[str] = []
        self.post_calls: list[dict] = []
        self.patch_calls: list[dict] = []
        self.client = types.SimpleNamespace(post=self._post, patch=self._patch)

    def default_headers(self) -> dict[str, str]:
        return {"Authorization": "Bearer test-token"}

    def update_items(self, *args, **kwargs):
        raise AssertionError("zot.update_items must not be called for trash writes")

    def delete_item(self, *args, **kwargs):
        raise AssertionError("zot.delete_item must not be called for trash writes")

    def children(self, parent_key: str) -> list[dict]:
        self.children_calls.append(parent_key)
        return [
            copy.deepcopy(it)
            for it in self.items_by_key.values()
            if (it.get("data") or {}).get("parentItem") == parent_key
        ]

    def item(self, key: str) -> dict:
        self.item_calls.append(key)
        return copy.deepcopy(self.items_by_key[key])

    def _post(self, url: str, headers: dict | None = None, json: list[dict] | None = None):
        self.post_calls.append({"url": url, "headers": dict(headers or {}), "json": copy.deepcopy(json or [])})
        if self.post_transport_error is not None:
            raise self.post_transport_error

        payloads = json or []
        if len(payloads) > zsync.WEB_CACHE_BATCH_SIZE:
            raise AssertionError(f"Batch exceeded {zsync.WEB_CACHE_BATCH_SIZE}: {len(payloads)}")

        successful = {}
        unchanged = {}
        failed = {}
        for idx, payload in enumerate(payloads):
            idx_str = str(idx)
            bad_fields = set(payload) & zsync.ZOTERO_READONLY_UPDATE_FIELDS
            if bad_fields:
                raise AssertionError(f"Readonly fields present in POST /items payload: {sorted(bad_fields)}")
            if payload.get("deleted") != 1:
                raise AssertionError(f"Expected deleted=1 in trash payload for {payload.get('key')}")

            key = payload["key"]
            if key in self.fail_keys:
                failed[idx_str] = {"code": 400, "message": f"Rejected {key}"}
                continue
            if key in self.conflict_keys_once:
                self.conflict_keys_once.remove(key)
                stored = self.items_by_key[key]
                bumped = int(stored.get("version", 1)) + 3
                stored["version"] = bumped
                stored["data"]["version"] = bumped
                failed[idx_str] = {"code": 412, "message": "Item has been modified since specified version"}
                continue

            stored = self.items_by_key[key]
            new_ver = int(stored.get("version", 1)) + 1
            stored["version"] = new_ver
            stored["data"] = {**payload, "version": new_ver}
            successful[idx_str] = copy.deepcopy(stored)

        body = {"successful": successful, "unchanged": unchanged, "failed": failed}
        return types.SimpleNamespace(
            raise_for_status=lambda: None,
            json=lambda b=body: copy.deepcopy(b),
        )

    def _patch(self, url: str, headers: dict | None = None, json: dict | None = None):
        self.patch_calls.append({"url": url, "headers": dict(headers or {}), "json": copy.deepcopy(json or {})})
        key = url.rsplit("/", 1)[-1]
        if key in self.fail_keys:
            raise RuntimeError(f"PATCH rejected {key}")
        stored = self.items_by_key[key]
        sent_ver = int((headers or {}).get("If-Unmodified-Since-Version", "0"))
        if sent_ver != int(stored.get("version", 1)):
            raise RuntimeError(f"HTTP 412 Precondition Failed for {key}")
        new_ver = sent_ver + 1
        stored["version"] = new_ver
        stored["data"]["version"] = new_ver
        stored["data"]["deleted"] = 1
        return types.SimpleNamespace(raise_for_status=lambda: None)


class DriveDeleteBatchTrashTests(unittest.TestCase):
    def _seed_snapshot(self, zot: _BatchTrashFakeZotero, items: list[dict], mode: str = "full"):
        cache = zsync.get_library_cache(zot)
        cache.items = {it["key"]: copy.deepcopy(it) for it in items}
        cache.last_mode = mode
        cache._loaded = True
        return cache

    def test_reconcile_20_deleted_single_attachment_pdfs_uses_snapshot_and_2_post_batches(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            ledger_path = str(Path(temp_dir) / "ledger.json")
            ledger_entries = {}
            attachments = []
            parents = {}
            all_items = []
            drive_names = {}

            # Keep 500 PDFs on Drive so 20 deletions stay below the 5% safety ratio.
            for idx in range(500):
                ak = f"KEEP{idx:04d}"
                pk = f"PKP{idx:04d}"
                fn = f"keep_{idx:04d}.pdf"
                ledger_entries[ak] = {"relative_path": fn, "filename": fn, "parent_key": pk, "hash": f"hk{idx}"}
                drive_names[fn] = f"/d/{fn}"
                att = {
                    "key": ak,
                    "version": 1,
                    "data": {
                        "key": ak,
                        "version": 1,
                        "itemType": "attachment",
                        "contentType": "application/pdf",
                        "parentItem": pk,
                        "filename": fn,
                        "dateAdded": "2026-12-01T00:00:00Z",
                        "dateModified": "2026-12-20T00:00:00Z",
                        "lastRead": "2026-12-21T00:00:00Z",
                    },
                }
                par = {
                    "key": pk,
                    "version": 1,
                    "data": {
                        "key": pk,
                        "version": 1,
                        "itemType": "journalArticle",
                        "title": f"Keep {idx}",
                        "dateAdded": "2026-12-01T00:00:00Z",
                        "dateModified": "2026-12-20T00:00:00Z",
                    },
                }
                attachments.append(att)
                parents[pk] = par
                all_items.extend([att, par])

            deleted_att_keys = []
            deleted_par_keys = []
            for idx in range(20):
                ak = f"DELA{idx:04d}"
                pk = f"DELP{idx:04d}"
                fn = f"del_{idx:04d}.pdf"
                deleted_att_keys.append(ak)
                deleted_par_keys.append(pk)
                ledger_entries[ak] = {"relative_path": fn, "filename": fn, "parent_key": pk, "hash": f"hd{idx}"}
                att = {
                    "key": ak,
                    "version": 2,
                    "data": {
                        "key": ak,
                        "version": 2,
                        "itemType": "attachment",
                        "contentType": "application/pdf",
                        "parentItem": pk,
                        "filename": fn,
                        "dateAdded": "2026-12-01T00:00:00Z",
                        "dateModified": "2026-12-20T00:00:00Z",
                        "lastRead": "2026-12-21T00:00:00Z",
                    },
                }
                par = {
                    "key": pk,
                    "version": 3,
                    "data": {
                        "key": pk,
                        "version": 3,
                        "itemType": "journalArticle",
                        "title": f"Deleted {idx}",
                        "dateAdded": "2026-12-01T00:00:00Z",
                        "dateModified": "2026-12-20T00:00:00Z",
                    },
                }
                attachments.append(att)
                parents[pk] = par
                all_items.extend([att, par])

            zsync.save_synced_pdf_ledger(
                ledger_entries,
                path=ledger_path,
                updated_at="2026-12-22T12:00:00+00:00",
            )
            zot = _BatchTrashFakeZotero(all_items)
            self._seed_snapshot(zot, all_items, mode="full")
            stats = {"library_fetch_mode": "full"}
            audit_records = []

            with patch.object(zsync, "record_duplicate_action", side_effect=audit_records.append):
                remaining, changed, blocked_keys = zsync.reconcile_drive_deleted_pdfs(
                    zot,
                    attachments,
                    parents,
                    drive_names,
                    drive_names,
                    drive_names,
                    drive_names,
                    {},
                    stats,
                    ledger_path=ledger_path,
                    now=zsync.datetime(2026, 12, 22, 15, 0, 0, tzinfo=zsync.UTC),
                )

            self.assertTrue(changed)
            self.assertEqual(blocked_keys, set())
            self.assertEqual(zot.children_calls, [])
            self.assertEqual(zot.patch_calls, [])
            self.assertEqual(len(zot.post_calls), 2)
            self.assertEqual(zot.post_calls[0]["url"], "https://api.zotero.org/users/999/items")
            self.assertEqual(zot.post_calls[1]["url"], "https://api.zotero.org/users/999/items")
            self.assertEqual([p["key"] for p in zot.post_calls[0]["json"]], deleted_att_keys)
            self.assertEqual([p["key"] for p in zot.post_calls[1]["json"]], deleted_par_keys)
            self.assertEqual(stats["drive_deleted_trashed_zotero"], 20)
            self.assertEqual(stats.get("errors", 0), 0)
            self.assertEqual(len(remaining), 500)
            for pk in deleted_par_keys:
                self.assertNotIn(pk, parents)
            self.assertEqual(len(audit_records), 20)
            self.assertTrue(all(rec["action"] == "drive_delete_trash" for rec in audit_records))

    def test_phase1_completes_before_phase2_keeps_noted_parent_and_logs_partial_on_parent_failure(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            ledger_path = str(Path(temp_dir) / "ledger.json")
            zsync.save_synced_pdf_ledger(
                {
                    "ATTOK001": {"relative_path": "ok.pdf", "filename": "ok.pdf", "parent_key": "PAROK001", "hash": "h1"},
                    "ATTPRT01": {"relative_path": "partial.pdf", "filename": "partial.pdf", "parent_key": "PARPRT01", "hash": "h2"},
                    "ATTNOT01": {"relative_path": "noted.pdf", "filename": "noted.pdf", "parent_key": "PARNOT01", "hash": "h3"},
                    "ATTCHDFL": {"relative_path": "childfail.pdf", "filename": "childfail.pdf", "parent_key": "PARCHDFL", "hash": "h4"},
                },
                path=ledger_path,
                updated_at="2026-12-22T12:00:00+00:00",
            )
            attachments = [
                {"key": "ATTOK001", "version": 1, "data": {"key": "ATTOK001", "version": 1, "itemType": "attachment", "contentType": "application/pdf", "parentItem": "PAROK001", "filename": "ok.pdf", "dateModified": "2026-12-20T00:00:00Z"}},
                {"key": "ATTPRT01", "version": 1, "data": {"key": "ATTPRT01", "version": 1, "itemType": "attachment", "contentType": "application/pdf", "parentItem": "PARPRT01", "filename": "partial.pdf", "dateModified": "2026-12-20T00:00:00Z"}},
                {"key": "ATTNOT01", "version": 1, "data": {"key": "ATTNOT01", "version": 1, "itemType": "attachment", "contentType": "application/pdf", "parentItem": "PARNOT01", "filename": "noted.pdf", "dateModified": "2026-12-20T00:00:00Z"}},
                {"key": "ATTCHDFL", "version": 1, "data": {"key": "ATTCHDFL", "version": 1, "itemType": "attachment", "contentType": "application/pdf", "parentItem": "PARCHDFL", "filename": "childfail.pdf", "dateModified": "2026-12-20T00:00:00Z"}},
                {"key": "ATTKEEP1", "version": 1, "data": {"key": "ATTKEEP1", "version": 1, "itemType": "attachment", "contentType": "application/pdf", "parentItem": "PARKEEP1", "filename": "keep.pdf", "dateModified": "2026-12-20T00:00:00Z"}},
            ]
            parents = {
                "PAROK001": {"key": "PAROK001", "version": 2, "data": {"key": "PAROK001", "version": 2, "itemType": "journalArticle", "title": "OK Parent", "dateModified": "2026-12-20T00:00:00Z"}},
                "PARPRT01": {"key": "PARPRT01", "version": 2, "data": {"key": "PARPRT01", "version": 2, "itemType": "journalArticle", "title": "Partial Parent", "dateModified": "2026-12-20T00:00:00Z"}},
                "PARNOT01": {"key": "PARNOT01", "version": 2, "data": {"key": "PARNOT01", "version": 2, "itemType": "journalArticle", "title": "Noted Parent", "dateModified": "2026-12-20T00:00:00Z"}},
                "PARCHDFL": {"key": "PARCHDFL", "version": 2, "data": {"key": "PARCHDFL", "version": 2, "itemType": "journalArticle", "title": "Child Fail Parent", "dateModified": "2026-12-20T00:00:00Z"}},
                "PARKEEP1": {"key": "PARKEEP1", "version": 2, "data": {"key": "PARKEEP1", "version": 2, "itemType": "journalArticle", "title": "Keep Parent", "dateModified": "2026-12-20T00:00:00Z"}},
            }
            note = {"key": "NOTE0001", "version": 1, "data": {"key": "NOTE0001", "version": 1, "itemType": "note", "parentItem": "PARNOT01"}}
            all_items = list(attachments) + list(parents.values()) + [note]

            zot = _BatchTrashFakeZotero(all_items, fail_keys={"PARPRT01", "ATTCHDFL"})
            self._seed_snapshot(zot, all_items, mode="incremental")
            stats = {"library_fetch_mode": "incremental"}
            audit_records = []

            with patch.object(zsync, "record_duplicate_action", side_effect=audit_records.append):
                remaining, changed, blocked_keys = zsync.reconcile_drive_deleted_pdfs(
                    zot,
                    attachments,
                    parents,
                    {"keep.pdf": "/d/keep.pdf"},
                    {"keep.pdf": "/d/keep.pdf"},
                    {"keep.pdf": "/d/keep.pdf"},
                    {"keep.pdf": "/d/keep.pdf"},
                    {},
                    stats,
                    ledger_path=ledger_path,
                    now=zsync.datetime(2026, 12, 22, 15, 0, 0, tzinfo=zsync.UTC),
                )

            self.assertTrue(changed)
            self.assertEqual(blocked_keys, set())
            self.assertEqual(zot.children_calls, [])
            self.assertEqual(len(zot.post_calls), 2)
            # Phase 1 sends all 4 attachments; Phase 2 sends only empty parents whose children succeeded.
            phase1_keys = [p["key"] for p in zot.post_calls[0]["json"]]
            phase2_keys = [p["key"] for p in zot.post_calls[1]["json"]]
            self.assertEqual(set(phase1_keys), {"ATTOK001", "ATTPRT01", "ATTNOT01", "ATTCHDFL"})
            self.assertEqual(set(phase2_keys), {"PAROK001", "PARPRT01"})
            self.assertNotIn("PARNOT01", phase2_keys)
            self.assertNotIn("PARCHDFL", phase2_keys)

            self.assertNotIn("PAROK001", parents)
            self.assertIn("PARNOT01", parents)
            self.assertIn("PARPRT01", parents)
            self.assertIn("PARCHDFL", parents)
            self.assertEqual([a["key"] for a in remaining], ["ATTCHDFL", "ATTKEEP1"])
            self.assertEqual(stats["drive_deleted_trashed_zotero"], 2)
            self.assertEqual(stats["errors"], 2)

            by_action = {rec["action"]: rec for rec in audit_records}
            self.assertEqual(set(by_action), {"drive_delete_trash", "drive_delete_trash_partial", "drive_delete_trash_attachment"})
            self.assertEqual(by_action["drive_delete_trash"]["item_key"], "PAROK001")
            self.assertEqual(by_action["drive_delete_trash"]["children_trashed"], ["ATTOK001"])
            self.assertEqual(by_action["drive_delete_trash_partial"]["item_key"], "PARPRT01")
            self.assertEqual(by_action["drive_delete_trash_partial"]["children_trashed"], ["ATTPRT01"])
            self.assertEqual(by_action["drive_delete_trash_attachment"]["item_key"], "ATTNOT01")
            self.assertEqual(by_action["drive_delete_trash_attachment"]["parent_key"], "PARNOT01")

    def test_http_412_conflict_in_batch_reloads_item_and_retries_via_patch_without_blocking_others(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            ledger_path = str(Path(temp_dir) / "ledger.json")
            zsync.save_synced_pdf_ledger(
                {
                    "ATTCONF1": {"relative_path": "c1.pdf", "filename": "c1.pdf", "parent_key": "PARCONF1", "hash": "h1"},
                    "ATTOK002": {"relative_path": "c2.pdf", "filename": "c2.pdf", "parent_key": "PAROK002", "hash": "h2"},
                },
                path=ledger_path,
                updated_at="2026-12-22T12:00:00+00:00",
            )
            attachments = [
                {"key": "ATTCONF1", "version": 1, "data": {"key": "ATTCONF1", "version": 1, "itemType": "attachment", "contentType": "application/pdf", "parentItem": "PARCONF1", "filename": "c1.pdf", "dateModified": "2026-12-20T00:00:00Z"}},
                {"key": "ATTOK002", "version": 1, "data": {"key": "ATTOK002", "version": 1, "itemType": "attachment", "contentType": "application/pdf", "parentItem": "PAROK002", "filename": "c2.pdf", "dateModified": "2026-12-20T00:00:00Z"}},
                {"key": "ATTKEEP1", "version": 1, "data": {"key": "ATTKEEP1", "version": 1, "itemType": "attachment", "contentType": "application/pdf", "parentItem": "PARKEEP1", "filename": "keep.pdf", "dateModified": "2026-12-20T00:00:00Z"}},
            ]
            parents = {
                "PARCONF1": {"key": "PARCONF1", "version": 2, "data": {"key": "PARCONF1", "version": 2, "itemType": "journalArticle", "title": "Conflict Parent", "dateModified": "2026-12-20T00:00:00Z"}},
                "PAROK002": {"key": "PAROK002", "version": 2, "data": {"key": "PAROK002", "version": 2, "itemType": "journalArticle", "title": "Clean Parent", "dateModified": "2026-12-20T00:00:00Z"}},
                "PARKEEP1": {"key": "PARKEEP1", "version": 2, "data": {"key": "PARKEEP1", "version": 2, "itemType": "journalArticle", "title": "Keep Parent", "dateModified": "2026-12-20T00:00:00Z"}},
            }
            all_items = list(attachments) + list(parents.values())

            zot = _BatchTrashFakeZotero(all_items, conflict_keys_once={"ATTCONF1", "PARCONF1"})
            self._seed_snapshot(zot, all_items, mode="unchanged")
            stats = {"library_fetch_mode": "unchanged"}
            audit_records = []

            with (
                patch.object(zsync, "record_duplicate_action", side_effect=audit_records.append),
                patch.object(zsync, "patch_item_deleted_flag", wraps=zsync.patch_item_deleted_flag) as spy_patch,
            ):
                remaining, changed, blocked_keys = zsync.reconcile_drive_deleted_pdfs(
                    zot,
                    attachments,
                    parents,
                    {"keep.pdf": "/d/keep.pdf"},
                    {"keep.pdf": "/d/keep.pdf"},
                    {"keep.pdf": "/d/keep.pdf"},
                    {"keep.pdf": "/d/keep.pdf"},
                    {},
                    stats,
                    ledger_path=ledger_path,
                    now=zsync.datetime(2026, 12, 22, 15, 0, 0, tzinfo=zsync.UTC),
                )

            self.assertTrue(changed)
            self.assertEqual(blocked_keys, set())
            self.assertEqual(zot.item_calls, ["ATTCONF1", "PARCONF1"])
            self.assertEqual(spy_patch.call_count, 2)
            self.assertEqual(spy_patch.call_args_list[0].args[1:], ("ATTCONF1", 4))
            self.assertEqual(spy_patch.call_args_list[1].args[1:], ("PARCONF1", 5))
            self.assertEqual(stats["drive_deleted_trashed_zotero"], 2)
            self.assertEqual(stats.get("errors", 0), 0)
            self.assertEqual([a["key"] for a in remaining], ["ATTKEEP1"])
            self.assertNotIn("PARCONF1", parents)
            self.assertNotIn("PAROK002", parents)
            self.assertEqual(len(audit_records), 2)

    def test_cold_snapshot_falls_back_to_zot_children(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            ledger_path = str(Path(temp_dir) / "ledger.json")
            zsync.save_synced_pdf_ledger(
                {
                    "ATTCOLD1": {"relative_path": "cold.pdf", "filename": "cold.pdf", "parent_key": "PARCOLD1", "hash": "h1"},
                },
                path=ledger_path,
                updated_at="2026-12-22T12:00:00+00:00",
            )
            attachments = [
                {"key": "ATTCOLD1", "version": 1, "data": {"key": "ATTCOLD1", "version": 1, "itemType": "attachment", "contentType": "application/pdf", "parentItem": "PARCOLD1", "filename": "cold.pdf", "dateModified": "2026-12-20T00:00:00Z"}},
                {"key": "ATTKEEP1", "version": 1, "data": {"key": "ATTKEEP1", "version": 1, "itemType": "attachment", "contentType": "application/pdf", "parentItem": "PARKEEP1", "filename": "keep.pdf", "dateModified": "2026-12-20T00:00:00Z"}},
            ]
            parents = {
                "PARCOLD1": {"key": "PARCOLD1", "version": 2, "data": {"key": "PARCOLD1", "version": 2, "itemType": "journalArticle", "title": "Cold Parent", "dateModified": "2026-12-20T00:00:00Z"}},
                "PARKEEP1": {"key": "PARKEEP1", "version": 2, "data": {"key": "PARKEEP1", "version": 2, "itemType": "journalArticle", "title": "Keep Parent", "dateModified": "2026-12-20T00:00:00Z"}},
            }
            all_items = list(attachments) + list(parents.values())

            zot = _BatchTrashFakeZotero(all_items)
            # Cold snapshot: stats has no library_fetch_mode and cache is unloaded.
            stats = {}
            with patch.object(zsync, "record_duplicate_action"):
                remaining, changed, blocked_keys = zsync.reconcile_drive_deleted_pdfs(
                    zot,
                    attachments,
                    parents,
                    {"keep.pdf": "/d/keep.pdf"},
                    {"keep.pdf": "/d/keep.pdf"},
                    {"keep.pdf": "/d/keep.pdf"},
                    {"keep.pdf": "/d/keep.pdf"},
                    {},
                    stats,
                    ledger_path=ledger_path,
                    now=zsync.datetime(2026, 12, 22, 15, 0, 0, tzinfo=zsync.UTC),
                )

            self.assertTrue(changed)
            self.assertEqual(blocked_keys, set())
            self.assertEqual(zot.children_calls, ["PARCOLD1"])
            self.assertEqual(len(zot.post_calls), 2)
            self.assertEqual(stats["drive_deleted_trashed_zotero"], 1)
            self.assertEqual([a["key"] for a in remaining], ["ATTKEEP1"])

    def test_post_transport_error_falls_back_to_per_item_patch(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            ledger_path = str(Path(temp_dir) / "ledger.json")
            zsync.save_synced_pdf_ledger(
                {
                    "ATTFALL1": {"relative_path": "f1.pdf", "filename": "f1.pdf", "parent_key": "PARFALL1", "hash": "h1"},
                },
                path=ledger_path,
                updated_at="2026-12-22T12:00:00+00:00",
            )
            attachments = [
                {"key": "ATTFALL1", "version": 1, "data": {"key": "ATTFALL1", "version": 1, "itemType": "attachment", "contentType": "application/pdf", "parentItem": "PARFALL1", "filename": "f1.pdf", "dateModified": "2026-12-20T00:00:00Z"}},
                {"key": "ATTKEEP1", "version": 1, "data": {"key": "ATTKEEP1", "version": 1, "itemType": "attachment", "contentType": "application/pdf", "parentItem": "PARKEEP1", "filename": "keep.pdf", "dateModified": "2026-12-20T00:00:00Z"}},
            ]
            parents = {
                "PARFALL1": {"key": "PARFALL1", "version": 2, "data": {"key": "PARFALL1", "version": 2, "itemType": "journalArticle", "title": "Fallback Parent", "dateModified": "2026-12-20T00:00:00Z"}},
                "PARKEEP1": {"key": "PARKEEP1", "version": 2, "data": {"key": "PARKEEP1", "version": 2, "itemType": "journalArticle", "title": "Keep Parent", "dateModified": "2026-12-20T00:00:00Z"}},
            }
            all_items = list(attachments) + list(parents.values())

            zot = _BatchTrashFakeZotero(all_items, post_transport_error=ConnectionError("transient network error"))
            self._seed_snapshot(zot, all_items, mode="full")
            stats = {"library_fetch_mode": "full"}
            audit_records = []

            with patch.object(zsync, "record_duplicate_action", side_effect=audit_records.append):
                remaining, changed, blocked_keys = zsync.reconcile_drive_deleted_pdfs(
                    zot,
                    attachments,
                    parents,
                    {"keep.pdf": "/d/keep.pdf"},
                    {"keep.pdf": "/d/keep.pdf"},
                    {"keep.pdf": "/d/keep.pdf"},
                    {"keep.pdf": "/d/keep.pdf"},
                    {},
                    stats,
                    ledger_path=ledger_path,
                    now=zsync.datetime(2026, 12, 22, 15, 0, 0, tzinfo=zsync.UTC),
                )

            self.assertTrue(changed)
            self.assertEqual(blocked_keys, set())
            self.assertEqual(zot.children_calls, [])
            self.assertEqual(len(zot.patch_calls), 2)
            self.assertTrue(zot.patch_calls[0]["url"].endswith("/items/ATTFALL1"))
            self.assertTrue(zot.patch_calls[1]["url"].endswith("/items/PARFALL1"))
            self.assertEqual(stats["drive_deleted_trashed_zotero"], 1)
            self.assertEqual(stats.get("errors", 0), 0)
            self.assertNotIn("PARFALL1", parents)
            self.assertEqual([a["key"] for a in remaining], ["ATTKEEP1"])
            self.assertEqual(len(audit_records), 1)
            self.assertEqual(audit_records[0]["action"], "drive_delete_trash")

    def test_single_item_and_batch_paths_have_bookkeeping_audit_cache_and_log_parity(self):
        def _run_mode(use_batch: bool) -> dict:
            with tempfile.TemporaryDirectory() as temp_dir:
                ledger_path = str(Path(temp_dir) / "ledger.json")
                zsync.save_synced_pdf_ledger(
                    {
                        "ATTOK001": {"relative_path": "ok.pdf", "filename": "ok.pdf", "parent_key": "PAROK001", "hash": "h1"},
                        "ATTNOT01": {"relative_path": "noted.pdf", "filename": "noted.pdf", "parent_key": "PARNOT01", "hash": "h2"},
                        "ATTPRT01": {"relative_path": "partial.pdf", "filename": "partial.pdf", "parent_key": "PARPRT01", "hash": "h3"},
                        "ATTFAIL1": {"relative_path": "attfail.pdf", "filename": "attfail.pdf", "parent_key": "PARFAIL1", "hash": "h4"},
                        "ATTCHDFL": {"relative_path": "childfail.pdf", "filename": "childfail.pdf", "parent_key": "PARCHDFL", "hash": "h5"},
                    },
                    path=ledger_path,
                    updated_at="2026-12-22T12:00:00+00:00",
                )
                attachments = [
                    {"key": "ATTOK001", "version": 1, "data": {"key": "ATTOK001", "version": 1, "itemType": "attachment", "contentType": "application/pdf", "parentItem": "PAROK001", "filename": "ok.pdf", "dateModified": "2026-12-20T00:00:00Z"}},
                    {"key": "ATTNOT01", "version": 1, "data": {"key": "ATTNOT01", "version": 1, "itemType": "attachment", "contentType": "application/pdf", "parentItem": "PARNOT01", "filename": "noted.pdf", "dateModified": "2026-12-20T00:00:00Z"}},
                    {"key": "ATTPRT01", "version": 1, "data": {"key": "ATTPRT01", "version": 1, "itemType": "attachment", "contentType": "application/pdf", "parentItem": "PARPRT01", "filename": "partial.pdf", "dateModified": "2026-12-20T00:00:00Z"}},
                    {"key": "ATTFAIL1", "version": 1, "data": {"key": "ATTFAIL1", "version": 1, "itemType": "attachment", "contentType": "application/pdf", "parentItem": "PARFAIL1", "filename": "attfail.pdf", "dateModified": "2026-12-20T00:00:00Z"}},
                    {"key": "ATTCHDFL", "version": 1, "data": {"key": "ATTCHDFL", "version": 1, "itemType": "attachment", "contentType": "application/pdf", "parentItem": "PARCHDFL", "filename": "childfail.pdf", "dateModified": "2026-12-20T00:00:00Z"}},
                    {"key": "ATTKEEP1", "version": 1, "data": {"key": "ATTKEEP1", "version": 1, "itemType": "attachment", "contentType": "application/pdf", "parentItem": "PARKEEP1", "filename": "keep.pdf", "dateModified": "2026-12-20T00:00:00Z"}},
                ]
                parents = {
                    "PAROK001": {"key": "PAROK001", "version": 2, "data": {"key": "PAROK001", "version": 2, "itemType": "journalArticle", "title": "OK Parent", "dateModified": "2026-12-20T00:00:00Z"}},
                    "PARNOT01": {"key": "PARNOT01", "version": 2, "data": {"key": "PARNOT01", "version": 2, "itemType": "journalArticle", "title": "Noted Parent", "dateModified": "2026-12-20T00:00:00Z"}},
                    "PARPRT01": {"key": "PARPRT01", "version": 2, "data": {"key": "PARPRT01", "version": 2, "itemType": "journalArticle", "title": "Partial Parent", "dateModified": "2026-12-20T00:00:00Z"}},
                    "PARFAIL1": {"key": "PARFAIL1", "version": 2, "data": {"key": "PARFAIL1", "version": 2, "itemType": "journalArticle", "title": "Fail Attachment Parent", "dateModified": "2026-12-20T00:00:00Z"}},
                    "PARCHDFL": {"key": "PARCHDFL", "version": 2, "data": {"key": "PARCHDFL", "version": 2, "itemType": "journalArticle", "title": "Child Fail Parent", "dateModified": "2026-12-20T00:00:00Z"}},
                    "PARKEEP1": {"key": "PARKEEP1", "version": 2, "data": {"key": "PARKEEP1", "version": 2, "itemType": "journalArticle", "title": "Keep Parent", "dateModified": "2026-12-20T00:00:00Z"}},
                }
                notes = [
                    {"key": "NOTE0001", "version": 1, "data": {"key": "NOTE0001", "version": 1, "itemType": "note", "parentItem": "PARNOT01"}},
                    {"key": "NOTE0002", "version": 1, "data": {"key": "NOTE0002", "version": 1, "itemType": "note", "parentItem": "PARFAIL1"}},
                ]
                all_items = list(attachments) + list(parents.values()) + notes
                zot = _BatchTrashFakeZotero(all_items, fail_keys={"PARPRT01", "ATTFAIL1", "ATTCHDFL"})
                self._seed_snapshot(zot, all_items, mode="full")
                stats = {"library_fetch_mode": "full"}
                audit_records = []

                with (
                    patch.object(zsync, "_supports_batch_trash_post", return_value=use_batch),
                    patch.object(zsync, "record_duplicate_action", side_effect=audit_records.append),
                    self.assertLogs(level="INFO") as log_ctx,
                ):
                    remaining, changed, blocked_keys = zsync.reconcile_drive_deleted_pdfs(
                        zot,
                        attachments,
                        parents,
                        {"keep.pdf": "/d/keep.pdf"},
                        {"keep.pdf": "/d/keep.pdf"},
                        {"keep.pdf": "/d/keep.pdf"},
                        {"keep.pdf": "/d/keep.pdf"},
                        {},
                        stats,
                        ledger_path=ledger_path,
                        now=zsync.datetime(2026, 12, 22, 15, 0, 0, tzinfo=zsync.UTC),
                    )

                drive_del_logs = [msg for msg in log_ctx.output if "[DRIVE-DEL]" in msg]
                return {
                    "changed": changed,
                    "blocked_keys": blocked_keys,
                    "remaining_keys": [a["key"] for a in remaining],
                    "parent_keys": set(parents.keys()),
                    "stats": {
                        "drive_deleted_trashed_zotero": stats["drive_deleted_trashed_zotero"],
                        "errors": stats.get("errors", 0),
                    },
                    "audit_by_action": {rec["action"]: rec for rec in audit_records},
                    "audit_count": len(audit_records),
                    "info_logs": sorted(msg for msg in drive_del_logs if msg.startswith("INFO:")),
                    "warning_prefixes": sorted(
                        msg.split(": ", 1)[0]
                        for msg in drive_del_logs
                        if msg.startswith("WARNING:")
                    ),
                }

        single = _run_mode(use_batch=False)
        batch = _run_mode(use_batch=True)

        self.assertTrue(single["changed"])
        self.assertTrue(batch["changed"])
        self.assertEqual(single["blocked_keys"], set())
        self.assertEqual(batch["blocked_keys"], set())

        self.assertEqual(single["stats"], {"drive_deleted_trashed_zotero": 2, "errors": 3})
        self.assertEqual(batch["stats"], single["stats"])

        # Empty parent PAROK001 is evicted; noted, failed, and kept parents remain cached.
        expected_parents = {"PARNOT01", "PARPRT01", "PARFAIL1", "PARCHDFL", "PARKEEP1"}
        self.assertEqual(single["parent_keys"], expected_parents)
        self.assertEqual(batch["parent_keys"], expected_parents)

        # Audit payloads match across both paths with no duplicate entries for empty parents.
        self.assertEqual(single["audit_count"], 3)
        self.assertEqual(batch["audit_count"], 3)
        self.assertEqual(single["audit_by_action"], batch["audit_by_action"])

        # [DRIVE-DEL] INFO and WARNING log lines match across both paths.
        self.assertEqual(
            single["info_logs"],
            [
                "INFO:root:[DRIVE-DEL] 'noted.pdf' (ATTNOT01) deleted on drive -> attachment moved to Zotero trash.",
                "INFO:root:[DRIVE-DEL] 'ok.pdf' deleted on drive -> parent PAROK001 and attachment(s) moved to Zotero trash.",
            ],
        )
        self.assertEqual(batch["info_logs"], single["info_logs"])

        expected_warning_prefixes = sorted(
            [
                "WARNING:root:[DRIVE-DEL] Failed to move 'partial.pdf' (ATTPRT01) to trash",
                "WARNING:root:[DRIVE-DEL] Failed to move 'attfail.pdf' (ATTFAIL1) to trash",
                "WARNING:root:[DRIVE-DEL] Failed to move 'childfail.pdf' (ATTCHDFL) to trash",
            ]
        )
        self.assertEqual(single["warning_prefixes"], expected_warning_prefixes)
        self.assertEqual(batch["warning_prefixes"], expected_warning_prefixes)


if __name__ == "__main__":
    unittest.main()
