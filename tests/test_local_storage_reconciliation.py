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
        patch.object(zsync, "configure_pyzotero_upload_transport", return_value=None),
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
        patch.object(zsync, "build_drive_pdf_index", return_value=({}, {}, {}, {}, {})),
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
        self.assertEqual(mock_latest.call_count, 1)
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


if __name__ == "__main__":
    unittest.main()
