import contextlib
import hashlib
import io
import os
import tempfile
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


if __name__ == "__main__":
    unittest.main()
