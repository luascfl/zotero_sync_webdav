"""Tests for US-012: one drive scan per sync run, never a stale one."""
from contextlib import ExitStack
import os
import shutil
import tempfile
import unittest
from unittest.mock import patch

import zotero_sync_webdav as zsync


class DriveScanTests(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)

    def write(self, relative, content=b"x"):
        path = os.path.join(self.root, relative)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as handle:
            handle.write(content)
        return path

    def test_repeated_reads_walk_the_drive_once(self):
        self.write("A/one.pdf")
        scan = zsync.DriveScan(self.root, {})
        with patch.object(zsync, "collect_all_pdfs", wraps=zsync.collect_all_pdfs) as walk:
            first = scan.paths()
            second = scan.paths()
            third = scan.paths()
        self.assertEqual(walk.call_count, 1)
        self.assertEqual(scan.scans, 1)
        self.assertIs(first, second)
        self.assertIs(second, third)

    def test_invalidate_forces_a_fresh_walk_that_no_longer_lists_a_removed_file(self):
        keep = self.write("A/keep.pdf")
        gone = self.write("A/gone.pdf")
        scan = zsync.DriveScan(self.root, {})
        self.assertCountEqual(scan.paths(), [keep, gone])

        os.remove(gone)
        scan.invalidate()

        self.assertEqual(scan.paths(), [keep])
        self.assertEqual(scan.scans, 2)

    def test_replace_installs_a_processed_list_without_another_walk(self):
        a = self.write("A/a.pdf")
        scan = zsync.DriveScan(self.root, {})
        scan.paths()
        renamed = os.path.join(self.root, "A", "b.pdf")
        os.rename(a, renamed)

        scan.replace([renamed])

        self.assertEqual(scan.paths(), [renamed])
        self.assertEqual(scan.scans, 1)

    def test_name_path_indexes_use_the_given_scan_instead_of_walking(self):
        path = self.write("Col/Doc.pdf")
        with patch.object(zsync, "collect_all_pdfs", side_effect=AssertionError("não deve varrer")):
            name, aggressive, rel, rel_aggressive = zsync.build_drive_name_path_indexes(self.root, [path])
        self.assertEqual(name[zsync.normalize_filename("Doc.pdf")], path)
        self.assertEqual(rel[zsync.normalize_relative_path_key("Col/Doc.pdf")], path)

    def test_name_path_indexes_still_walk_when_no_scan_is_given(self):
        path = self.write("Col/Doc.pdf")
        name, *_ = zsync.build_drive_name_path_indexes(self.root)
        self.assertEqual(name[zsync.normalize_filename("Doc.pdf")], path)

    def test_build_drive_hash_index_reuses_paths_and_tracks_recoverable_skips(self):
        ok_path = self.write("Col/ok.pdf", b"%PDF-1.4 ok")
        skip_path = self.write("Col/skip.pdf", b"%PDF-1.4 skip")
        stats = {"recoverable_hash_skips": 0}

        def fake_hash(path):
            return "hash-ok" if path == ok_path else None

        with patch.object(zsync, "collect_all_pdfs", side_effect=AssertionError("não deve varrer")), \
             patch.object(zsync, "compute_sha256", side_effect=fake_hash), \
             self.assertLogs(level="WARNING") as logs:
            hash_index = zsync.build_drive_hash_index(self.root, [ok_path, skip_path], stats)

        self.assertEqual(stats["recoverable_hash_skips"], 1)
        self.assertTrue(any("Hash skip recuperável durante índice final" in msg for msg in logs.output))
        self.assertEqual(list(hash_index.keys()), ["hash-ok"])
        entry = hash_index["hash-ok"][0]
        self.assertEqual(entry["path"], ok_path)
        self.assertEqual(entry["filename"], "ok.pdf")
        self.assertEqual(entry["relative_path"], "Col/ok.pdf")
        self.assertIsInstance(entry["mtime"], float)
        self.assertGreater(entry["mtime"], 0.0)


class LazyMaterializationHashIndexTests(unittest.TestCase):
    def setUp(self):
        self.drive_root = tempfile.mkdtemp()
        self.local_root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.drive_root, ignore_errors=True)
        self.addCleanup(shutil.rmtree, self.local_root, ignore_errors=True)

    def write(self, root, relative, content=b"%PDF-1.4 content"):
        path = os.path.join(root, relative)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as handle:
            handle.write(content)
        return path

    def _make_attachment(self, key, filename):
        return {
            "key": key,
            "data": {
                "key": key,
                "itemType": "attachment",
                "contentType": "application/pdf",
                "filename": filename,
                "title": filename,
            },
        }

    def test_materialize_skips_lazy_hash_builder_when_all_paths_exist(self):
        drive_pdf = self.write(self.drive_root, "Alpha.pdf", b"%PDF-1.4 alpha")
        attachments = [self._make_attachment("ATT1", "Alpha.pdf")]
        (
            drive_name_index,
            drive_aggressive_index,
            drive_path_index,
            drive_path_aggressive_index,
        ) = zsync.build_drive_name_path_indexes(self.drive_root, [drive_pdf])
        lazy_calls = 0

        def lazy_builder():
            nonlocal lazy_calls
            lazy_calls += 1
            return {}

        stats = {"downloaded_zotero": 0, "local_copies": 0, "errors": 0, "materialized_drive": 0}
        with patch.object(zsync, "TARGET_FOLDER", self.drive_root), \
             patch.object(zsync, "LOCAL_COPY_DIR", self.local_root), \
             patch.object(zsync, "compute_sha256", side_effect=AssertionError("não deve calcular hash")):
            zsync.materialize_zotero_attachments_to_drive(
                zot=None,
                attachments=attachments,
                parent_items_by_key={},
                collection_by_key={},
                drive_name_index=drive_name_index,
                drive_aggressive_index=drive_aggressive_index,
                drive_path_index=drive_path_index,
                drive_path_aggressive_index=drive_path_aggressive_index,
                drive_hash_index=lazy_builder,
                key_to_path={},
                stats=stats,
                tie_conflicts=[],
            )

        self.assertEqual(lazy_calls, 0)
        self.assertEqual(stats["materialized_drive"], 0)
        self.assertEqual(stats["errors"], 0)

    def test_materialize_invokes_lazy_hash_builder_once_for_multiple_missing_attachments(self):
        local_a = self.write(self.local_root, "ATT1/One.pdf", b"%PDF-1.4 one")
        local_b = self.write(self.local_root, "ATT2/Two.pdf", b"%PDF-1.4 two")
        attachments = [
            self._make_attachment("ATT1", "One.pdf"),
            self._make_attachment("ATT2", "Two.pdf"),
        ]
        built_index = {}
        lazy_calls = 0

        def lazy_builder():
            nonlocal lazy_calls
            lazy_calls += 1
            return built_index

        stats = {"downloaded_zotero": 0, "local_copies": 0, "errors": 0, "materialized_drive": 0}
        drive_name_index = {}
        drive_aggressive_index = {}
        drive_path_index = {}
        drive_path_aggressive_index = {}

        with patch.object(zsync, "TARGET_FOLDER", self.drive_root), \
             patch.object(zsync, "LOCAL_COPY_DIR", self.local_root), \
             patch.object(zsync, "HASH_CACHE", {}):
            zsync.materialize_zotero_attachments_to_drive(
                zot=None,
                attachments=attachments,
                parent_items_by_key={},
                collection_by_key={},
                drive_name_index=drive_name_index,
                drive_aggressive_index=drive_aggressive_index,
                drive_path_index=drive_path_index,
                drive_path_aggressive_index=drive_path_aggressive_index,
                drive_hash_index=lazy_builder,
                key_to_path={"ATT1": local_a, "ATT2": local_b},
                stats=stats,
                tie_conflicts=[],
            )

        self.assertEqual(lazy_calls, 1)
        self.assertEqual(stats["materialized_drive"], 2)
        self.assertEqual(stats["errors"], 0)
        self.assertTrue(os.path.exists(os.path.join(self.drive_root, "One.pdf")))
        self.assertTrue(os.path.exists(os.path.join(self.drive_root, "Two.pdf")))
        self.assertEqual(len(built_index), 2)
        self.assertIn(zsync.normalize_filename("One.pdf"), drive_name_index)
        self.assertIn(zsync.normalize_filename("Two.pdf"), drive_name_index)


class RunSyncModeDriveScanInvalidationTests(unittest.TestCase):
    def setUp(self):
        self.drive_root = tempfile.mkdtemp()
        self.local_root = tempfile.mkdtemp()
        self.quarantine_root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.drive_root, ignore_errors=True)
        self.addCleanup(shutil.rmtree, self.local_root, ignore_errors=True)
        self.addCleanup(shutil.rmtree, self.quarantine_root, ignore_errors=True)

    def write(self, root, relative, content=b"%PDF-1.4 content", mtime=None):
        path = os.path.join(root, relative)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as handle:
            handle.write(content)
        if mtime is not None:
            os.utime(path, (mtime, mtime))
        return path

    def _run_sync_with_mocks(self, attachments, existing_filenames, parents=None, collections=None):
        parents = parents or []
        collections = collections or []
        existing_agg = {
            zsync.normalize_aggressive(info["original"]): info
            for info in existing_filenames.values()
        }
        captured = {}

        def fake_materialize(
            zot,
            all_attachments,
            parent_items_by_key,
            collection_by_key,
            drive_name_index,
            drive_aggressive_index,
            drive_path_index,
            drive_path_aggressive_index,
            drive_hash_index,
            key_to_path,
            stats,
            tie_conflicts,
        ):
            captured["drive_name_index"] = dict(drive_name_index)
            captured["drive_path_index"] = dict(drive_path_index)
            captured["drive_hash_index_callable"] = callable(drive_hash_index)

        fake_zot = unittest.mock.MagicMock()

        with ExitStack() as stack:
            for cm in [
                patch.object(zsync, "TARGET_FOLDER", self.drive_root),
                patch.object(zsync, "LOCAL_COPY_DIR", self.local_root),
                patch.object(zsync, "QUARANTINE_DIR", self.quarantine_root),
                patch.object(zsync, "HASH_CACHE", {}),
                patch.object(zsync, "ensure_single_instance"),
                patch.object(zsync, "configure_pyzotero_upload_transport"),
                patch.object(zsync, "purge_quarantine"),
                patch.object(zsync, "purge_old_logs"),
                patch.object(zsync, "preflight_checks", return_value=[]),
                patch.object(zsync, "publish_sync_status"),
                patch.object(zsync, "preprocess_drive_duplicate_folders"),
                patch.object(zsync, "check_environment_requirements"),
                patch.object(zsync, "connect_zotero_client", return_value=fake_zot),
                patch.object(
                    zsync,
                    "collect_all_attachments",
                    return_value=(attachments, dict(existing_filenames), dict(existing_agg)),
                ),
                patch.object(zsync, "normalize_standalone_attachment_names", return_value=False),
                patch.object(zsync, "recognize_standalone_pdf_attachments", return_value=False),
                patch.object(zsync, "collect_all_bibliographic_items", return_value=parents),
                patch.object(zsync, "enforce_attachment_metadata_filenames", return_value=False),
                patch.object(zsync, "fetch_zotero_collections", return_value=collections),
                patch.object(zsync, "reconcile_collection_folder_renames", return_value=False),
                patch.object(zsync, "ensure_drive_content_collections", return_value=False),
                patch.object(zsync, "ensure_unified_vault_collection_directories"),
                patch.object(zsync, "reconcile_drive_collection_paths"),
                patch.object(zsync, "ensure_desktop_recognizer_available", return_value=False),
                patch.object(zsync, "probe_pdf_content_read", return_value=True),
                patch.object(zsync, "run_safe_bibliographic_duplicate_cleanup", return_value=False),
                patch.object(zsync, "clear_stale_review_duplicate_tags"),
                patch.object(zsync, "prune_superseded_collections", return_value=False),
                patch.object(zsync, "web_cache_enabled", return_value=False),
                patch.object(zsync, "finalize_execution"),
                patch.object(zsync, "rename_local_attachment", side_effect=lambda zot, key, path, name: path),
                patch.object(zsync, "materialize_zotero_attachments_to_drive", side_effect=fake_materialize),
            ]:
                stack.enter_context(cm)
            walk_spy = stack.enter_context(
                patch.object(zsync, "collect_all_pdfs", wraps=zsync.collect_all_pdfs)
            )
            zsync.run_sync_mode()
            captured["walk_calls"] = walk_spy.call_count

        return captured

    def test_relocate_drive_file_invalidates_drive_scan_before_reconciliation(self):
        content = b"%PDF-1.4 relocate me"
        old_drive = self.write(self.drive_root, "Paper.pdf", content)
        self.write(self.local_root, "ATT1/Paper.pdf", content)
        collections = [{"key": "COL1", "data": {"key": "COL1", "name": "TargetCol", "parentCollection": False}}]
        parents = [{"key": "PAR1", "data": {"key": "PAR1", "itemType": "journalArticle", "title": "Paper", "collections": ["COL1"]}}]
        attachments = [{
            "key": "ATT1",
            "data": {
                "key": "ATT1",
                "parentItem": "PAR1",
                "itemType": "attachment",
                "contentType": "application/pdf",
                "filename": "Paper.pdf",
                "title": "Paper.pdf",
            },
        }]
        existing = {
            zsync.normalize_filename("Paper.pdf"): {
                "original": "Paper.pdf",
                "key": "ATT1",
                "dateModified": "2026-01-01T00:00:00Z",
            }
        }

        captured = self._run_sync_with_mocks(attachments, existing, parents=parents, collections=collections)
        expected_new = os.path.join(self.drive_root, "TargetCol", "Paper.pdf")
        self.assertFalse(os.path.exists(old_drive))
        self.assertTrue(os.path.exists(expected_new))
        self.assertEqual(captured["walk_calls"], 2)
        self.assertTrue(captured["drive_hash_index_callable"])
        self.assertEqual(
            captured["drive_path_index"].get(zsync.normalize_relative_path_key("TargetCol/Paper.pdf")),
            expected_new,
        )
        self.assertNotIn(zsync.normalize_relative_path_key("Paper.pdf"), captured["drive_path_index"])

    def test_enforce_drive_canonical_name_invalidates_drive_scan_before_reconciliation(self):
        content = b"%PDF-1.4 canonical rename"
        old_drive = self.write(self.drive_root, "OldName.pdf", content, mtime=1700000000)
        self.write(self.local_root, "ATT1/CanonicalName.pdf", content, mtime=1700000500)
        attachments = [{
            "key": "ATT1",
            "data": {
                "key": "ATT1",
                "itemType": "attachment",
                "contentType": "application/pdf",
                "filename": "CanonicalName.pdf",
                "title": "CanonicalName.pdf",
                "dateModified": "2026-01-02T00:00:00Z",
            },
        }]
        existing = {
            zsync.normalize_filename("CanonicalName.pdf"): {
                "original": "CanonicalName.pdf",
                "key": "ATT1",
                "dateModified": "2026-01-02T00:00:00Z",
            }
        }

        captured = self._run_sync_with_mocks(attachments, existing)
        expected_new = os.path.join(self.drive_root, "CanonicalName.pdf")
        self.assertFalse(os.path.exists(old_drive))
        self.assertTrue(os.path.exists(expected_new))
        self.assertEqual(captured["walk_calls"], 2)
        self.assertEqual(
            captured["drive_path_index"].get(zsync.normalize_relative_path_key("CanonicalName.pdf")),
            expected_new,
        )
        self.assertNotIn(zsync.normalize_relative_path_key("OldName.pdf"), captured["drive_path_index"])

    def test_delete_redundant_webdav_duplicate_invalidates_drive_scan_before_reconciliation(self):
        content = b"%PDF-1.4 redundant duplicate"
        newer_drive = self.write(self.drive_root, "NewerDriveName.pdf", content, mtime=1800000000)
        redundant_old = self.write(self.drive_root, "OlderZoteroName.pdf", content, mtime=1700000000)
        self.write(self.local_root, "ATT1/OlderZoteroName.pdf", content, mtime=1700000000)
        attachments = [{
            "key": "ATT1",
            "data": {
                "key": "ATT1",
                "itemType": "attachment",
                "contentType": "application/pdf",
                "filename": "OlderZoteroName.pdf",
                "title": "OlderZoteroName.pdf",
                "dateModified": "2020-01-01T00:00:00Z",
            },
        }]
        existing = {
            zsync.normalize_filename("OlderZoteroName.pdf"): {
                "original": "OlderZoteroName.pdf",
                "key": "ATT1",
                "dateModified": "2020-01-01T00:00:00Z",
            }
        }

        captured = self._run_sync_with_mocks(attachments, existing)
        self.assertTrue(os.path.exists(newer_drive))
        self.assertFalse(os.path.exists(redundant_old))
        self.assertEqual(captured["walk_calls"], 2)
        self.assertEqual(
            captured["drive_path_index"].get(zsync.normalize_relative_path_key("NewerDriveName.pdf")),
            newer_drive,
        )
        self.assertNotIn(zsync.normalize_relative_path_key("OlderZoteroName.pdf"), captured["drive_path_index"])

    def test_steady_state_sync_reuses_drive_scan_without_extra_walk(self):
        content = b"%PDF-1.4 already synced"
        drive_pdf = self.write(self.drive_root, "Synced.pdf", content)
        self.write(self.local_root, "ATT1/Synced.pdf", content)
        attachments = [{
            "key": "ATT1",
            "data": {
                "key": "ATT1",
                "itemType": "attachment",
                "contentType": "application/pdf",
                "filename": "Synced.pdf",
                "title": "Synced.pdf",
                "dateModified": "2026-01-01T00:00:00Z",
            },
        }]
        existing = {
            zsync.normalize_filename("Synced.pdf"): {
                "original": "Synced.pdf",
                "key": "ATT1",
                "dateModified": "2026-01-01T00:00:00Z",
            }
        }

        captured = self._run_sync_with_mocks(attachments, existing)
        self.assertEqual(captured["walk_calls"], 1)
        self.assertTrue(captured["drive_hash_index_callable"])
        self.assertEqual(
            captured["drive_path_index"].get(zsync.normalize_relative_path_key("Synced.pdf")),
            drive_pdf,
        )


if __name__ == "__main__":
    unittest.main()
