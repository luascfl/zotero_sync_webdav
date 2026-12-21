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

    def test_revision_increments_monotonically_on_fresh_scan_replace_and_invalidate(self):
        a = self.write("A/a.pdf")
        scan = zsync.DriveScan(self.root, {})
        self.assertEqual(scan.revision, 0)

        # Fresh scan increments revision; cached reads do not.
        self.assertEqual(scan.paths(), [a])
        self.assertEqual(scan.revision, 1)
        self.assertEqual(scan.paths(), [a])
        self.assertEqual(scan.revision, 1)

        # replace() increments revision.
        scan.replace([a])
        self.assertEqual(scan.revision, 2)
        self.assertEqual(scan.paths(), [a])
        self.assertEqual(scan.revision, 2)

        # invalidate() increments revision, and subsequent fresh scan increments again.
        scan.invalidate()
        self.assertEqual(scan.revision, 3)
        self.assertEqual(scan.paths(), [a])
        self.assertEqual(scan.revision, 4)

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

    def test_build_drive_name_path_indexes_preserves_first_seen_key_collisions(self):
        first = self.write("ColA/Same_Name.pdf", b"first")
        second = self.write("ColB/Same Name.pdf", b"second")
        third = self.write("ColB/Same_Name.pdf", b"third")
        ordered_paths = [first, second, third]

        with patch.object(zsync, "collect_all_pdfs", side_effect=AssertionError("não deve varrer")):
            name, aggressive, rel, rel_aggressive = zsync.build_drive_name_path_indexes(
                self.root,
                ordered_paths,
            )

        self.assertEqual(name[zsync.normalize_filename("Same_Name.pdf")], first)
        self.assertEqual(aggressive[zsync.normalize_aggressive("Same_Name.pdf")], first)
        self.assertEqual(rel[zsync.normalize_relative_path_key("ColA/Same_Name.pdf")], first)
        self.assertEqual(rel[zsync.normalize_relative_path_key("ColB/Same Name.pdf")], second)
        self.assertEqual(
            rel_aggressive[zsync.normalize_relative_path_aggressive_key("ColB/Same Name.pdf")],
            second,
        )

    def test_build_drive_hash_index_handles_none_stats_and_getmtime_oserror(self):
        skipped = self.write("Col/Skipped.pdf", b"bad")
        kept = self.write("Col/Kept.pdf", b"good")
        real_compute_sha256 = zsync.compute_sha256

        def fake_hash(path):
            return "" if path == skipped else real_compute_sha256(path)

        with (
            patch.object(zsync, "compute_sha256", side_effect=fake_hash),
            patch.object(os.path, "getmtime", side_effect=OSError("stat failed")),
        ):
            hashes = zsync.build_drive_hash_index(self.root, [skipped, kept], stats=None)

        kept_hash = real_compute_sha256(kept)
        self.assertEqual(list(hashes.keys()), [kept_hash])
        self.assertEqual(hashes[kept_hash][0]["path"], kept)
        self.assertEqual(hashes[kept_hash][0]["filename"], "Kept.pdf")
        self.assertEqual(hashes[kept_hash][0]["relative_path"], "Col/Kept.pdf")
        self.assertEqual(hashes[kept_hash][0]["mtime"], 0.0)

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

    def test_build_drive_hash_index_reuses_drivescan_stats_with_zero_stat_and_getmtime(self):
        self.write("Col/First.pdf", b"%PDF-1.4 first")
        self.write("Col/Second.pdf", b"%PDF-1.4 second")
        stats = {"folder_total_pdfs": 0, "folder_checked_pdfs": 0, "recoverable_hash_skips": 0}
        scan = zsync.DriveScan(self.root, stats)
        paths = scan.paths()

        warm_cache = {}
        expected_hashes = {}
        for path in paths:
            cached_stat = scan.stat_for(path)
            self.assertIsNotNone(cached_stat)
            digest = zsync.compute_sha256(path, cache=warm_cache, stat_result=cached_stat)
            self.assertIsNotNone(digest)
            expected_hashes[path] = digest

        with patch.object(zsync, "HASH_CACHE", warm_cache), \
             patch.object(os, "stat", side_effect=AssertionError("não deve chamar os.stat")), \
             patch.object(os.path, "getmtime", side_effect=AssertionError("não deve chamar getmtime")):
            hash_index = zsync.build_drive_hash_index(
                self.root,
                paths,
                stats,
                stat_lookup=scan.stat_for,
            )

        self.assertEqual(stats["recoverable_hash_skips"], 0)
        for path in paths:
            digest = expected_hashes[path]
            self.assertIn(digest, hash_index)
            entry = hash_index[digest][0]
            self.assertEqual(entry["path"], path)
            self.assertEqual(entry["mtime"], scan.stat_for(path).st_mtime)

    def test_build_drive_hash_index_falls_back_when_stat_lookup_returns_none(self):
        pdf_path = self.write("Col/Fallback.pdf", b"%PDF-1.4 fallback")
        stats = {"recoverable_hash_skips": 0}
        with patch.object(zsync, "HASH_CACHE", {}):
            hash_index = zsync.build_drive_hash_index(
                self.root,
                [pdf_path],
                stats,
                stat_lookup=lambda _p: None,
            )
        self.assertEqual(len(hash_index), 1)
        entry = next(iter(hash_index.values()))[0]
        self.assertEqual(entry["path"], pdf_path)
        self.assertAlmostEqual(entry["mtime"], os.path.getmtime(pdf_path), places=3)

    def test_preprocess_drive_copy_variants_skips_exists_when_trusted(self):
        p1 = self.write("A/doc1.pdf")
        p2 = self.write("B/doc2.pdf")
        stats = {
            "renamed_webdav": 0,
            "pruned_drive_duplicates": 0,
        }
        with patch.object(zsync.os.path, "exists", wraps=os.path.exists) as mock_exists:
            result = zsync.preprocess_drive_copy_variants([p1, p2], stats, trust_existing=True)
        self.assertEqual(result, [p1, p2])
        self.assertEqual(mock_exists.call_count, 0)

        # Copy variants are still checked and normalized when trust_existing=True
        copy_pdf = self.write("A/Cópia de doc3.pdf", b"copy")
        with patch.object(zsync, "TARGET_FOLDER", self.root):
            result_copy = zsync.preprocess_drive_copy_variants([p1, copy_pdf], stats, trust_existing=True)
        self.assertEqual(result_copy, [p1, os.path.join(self.root, "A", "doc3.pdf")])
        self.assertEqual(stats["preprocessed_drive_copy_variants"], 1)

        # Default trust_existing=False still filters missing paths
        missing = os.path.join(self.root, "A", "missing.pdf")
        result_untrusted = zsync.preprocess_drive_copy_variants([p1, missing], stats)
        self.assertEqual(result_untrusted, [p1])

    def test_ensure_drive_content_collections_uses_drive_scan_without_rewalking(self):
        class FakeZotero:
            def __init__(self):
                self.calls = []
                self.next_id = 0

            def create_collection(self, payload):
                successful = {}
                for idx, entry in enumerate(payload):
                    self.next_id += 1
                    key = f"COL{self.next_id}"
                    self.calls.append((entry["name"], entry.get("parentCollection") or None))
                    successful[str(idx)] = {"key": key}
                return {"successful": successful}

        root_pdf = self.write("root_level.pdf")
        hidden_pdf = self.write(".obsidian/secret.pdf")
        nested_hidden_pdf = self.write("Area/.hidden/secret.pdf")
        col_b_pdf = self.write("Beta/b.pdf")
        col_a_pdf = self.write("alpha/a.pdf")
        nested_pdf = self.write("alpha/Sub/c.pdf")

        scan = zsync.DriveScan(self.root, {})
        scan.replace([root_pdf, hidden_pdf, nested_hidden_pdf, col_b_pdf, col_a_pdf, nested_pdf])

        zot = FakeZotero()
        collection_by_key = {}
        collection_path_to_key = {}
        stats = {}
        with (
            patch.object(zsync.os, "walk", side_effect=AssertionError("should not walk")),
            patch.object(
                zsync,
                "collect_nonempty_directory_paths",
                side_effect=AssertionError("should not call collect_nonempty_directory_paths"),
            ),
        ):
            changed = zsync.ensure_drive_content_collections(
                zot,
                self.root,
                collection_by_key,
                collection_path_to_key,
                stats,
                drive_scan=scan,
            )

        self.assertTrue(changed)
        self.assertEqual(
            zot.calls,
            [("alpha", None), ("Beta", None), ("Sub", "COL1")],
        )
        self.assertEqual(stats["created_zotero_collections_from_drive"], 3)

    def test_reconcile_rename_invalidation_triggers_one_shared_fresh_scan(self):
        import json

        class FakeZotero:
            def __init__(self):
                self.created = []

            def create_collection(self, payload):
                self.created.append(payload[0]["name"])
                return {"successful": {"0": {"key": "NEWCOL"}}}

        self.write("Antiga/a.pdf", b"pdf")
        with open(os.path.join(self.root, ".zotero_folders.json"), "w", encoding="utf-8") as handle:
            json.dump({"K1": "Antiga"}, handle)

        collections = [
            {
                "key": "K1",
                "version": 1,
                "data": {"key": "K1", "version": 1, "name": "Nova", "parentCollection": False},
            }
        ]
        stats = {}
        scan = zsync.DriveScan(self.root, stats)
        zsync.preprocess_drive_duplicate_folders(self.root, stats, drive_scan=scan)
        self.assertEqual(scan.scans, 0)

        audit_log = os.path.join(self.root, ".audit.jsonl")
        with (
            patch.object(zsync, "DUPLICATE_ACTIONS_LOG", audit_log),
            patch.object(zsync, "collect_all_pdfs", wraps=zsync.collect_all_pdfs) as mock_collect,
        ):
            zsync.reconcile_collection_folder_renames(
                FakeZotero(), collections, [], {}, self.root, stats, drive_scan=scan,
            )
            by_key, _children, path_to_key = zsync.build_collection_path_model(collections)
            zsync.ensure_drive_content_collections(
                FakeZotero(), self.root, by_key, path_to_key, stats, drive_scan=scan,
            )
            name_idx, *_ = zsync.build_drive_name_path_indexes(self.root, scan.paths())

        self.assertEqual(mock_collect.call_count, 1)
        self.assertEqual(scan.scans, 1)
        self.assertEqual(
            name_idx[zsync.normalize_filename("a.pdf")],
            os.path.join(self.root, "Nova", "a.pdf"),
        )

    def test_synthetic_preloop_benchmark_single_walk_and_zero_exists(self):
        # 20 collections x 5 PDFs = 100 PDFs
        collections = []
        for col_idx in range(20):
            col_name = f"Collection_{col_idx:02d}"
            collections.append(
                {
                    "key": f"K{col_idx:02d}",
                    "version": 1,
                    "data": {
                        "key": f"K{col_idx:02d}",
                        "version": 1,
                        "name": col_name,
                        "parentCollection": False,
                    },
                }
            )
            for pdf_idx in range(5):
                self.write(f"{col_name}/doc_{col_idx:02d}_{pdf_idx:02d}.pdf", b"pdf")

        # 52 hidden directories (.obsidian + 25 subdirs, .git + 25 subdirs) + trash
        for idx in range(25):
            os.makedirs(os.path.join(self.root, ".obsidian", f"plugin_{idx:02d}"), exist_ok=True)
            os.makedirs(os.path.join(self.root, ".git", f"obj_{idx:02d}"), exist_ok=True)
        os.makedirs(os.path.join(self.root, "trash", "old"), exist_ok=True)

        walk_calls = 0
        visited_roots = []
        real_walk = os.walk

        def tracking_walk(top, *args, **kwargs):
            nonlocal walk_calls
            walk_calls += 1
            for root, dirnames, filenames in real_walk(top, *args, **kwargs):
                visited_roots.append(root)
                yield root, dirnames, filenames

        stats = {}
        scan = zsync.DriveScan(self.root, stats)
        by_key, _children, path_to_key = zsync.build_collection_path_model(collections)

        with patch.object(zsync.os, "walk", side_effect=tracking_walk):
            zsync.preprocess_drive_duplicate_folders(self.root, stats, drive_scan=scan)
            with patch.object(zsync.os.path, "exists", wraps=os.path.exists) as mock_exists:
                scan.replace(
                    zsync.preprocess_drive_copy_variants(scan.paths(), stats, trust_existing=True)
                )
            zsync.ensure_drive_content_collections(
                None, self.root, by_key, path_to_key, stats, drive_scan=scan,
            )
            zsync.build_drive_name_path_indexes(self.root, scan.paths())

        hidden_visits = [
            path
            for path in visited_roots
            if ".obsidian" in path or ".git" in path or "trash" in path
        ]
        self.assertEqual(walk_calls, 1)
        self.assertEqual(len(visited_roots), 21)
        self.assertEqual(len(hidden_visits), 0)
        self.assertEqual(mock_exists.call_count, 0)
        self.assertEqual(len(scan.paths()), 100)
        self.assertEqual(stats["folder_total_pdfs"], 100)
        self.assertEqual(stats["folder_checked_pdfs"], 100)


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

    def test_materialize_steady_state_zero_resolve_stat_lstat_and_deduped_canonical_names(self):
        parent_items = {
            "PAR00001": {
                "key": "PAR00001",
                "data": {
                    "key": "PAR00001",
                    "title": "Shared Parent Study",
                    "creators": [{"lastName": "Silva", "creatorType": "author"}],
                    "date": "2024",
                    "collections": ["COL00001"],
                },
            },
            "PAR00002": {
                "key": "PAR00002",
                "data": {
                    "key": "PAR00002",
                    "title": "Second Study",
                    "creators": [{"lastName": "Costa", "creatorType": "author"}],
                    "date": "2023",
                    "collections": ["COL00001"],
                },
            },
        }
        collection_by_key = {
            "COL00001": {
                "key": "COL00001",
                "relative_path": "Area/Topic",
                "relative_parts": ["Area", "Topic"],
            }
        }
        canon_1 = zsync.canonical_parent_pdf_filename(parent_items["PAR00001"])
        canon_2 = zsync.canonical_parent_pdf_filename(parent_items["PAR00002"])
        p1 = self.write(self.drive_root, f"Area/Topic/{canon_1}", b"%PDF-1.4 one")
        p2 = self.write(self.drive_root, f"Area/Topic/{canon_2}", b"%PDF-1.4 two")

        attachments = [
            {
                "key": "ATT00001",
                "data": {"key": "ATT00001", "parentItem": "PAR00001", "filename": canon_1, "contentType": "application/pdf"},
            },
            {
                "key": "ATT00002",
                "data": {"key": "ATT00002", "parentItem": "PAR00001", "filename": canon_1, "contentType": "application/pdf"},
            },
            {
                "key": "ATT00003",
                "data": {"key": "ATT00003", "parentItem": "PAR00002", "filename": canon_2, "contentType": "application/pdf"},
            },
        ]
        (
            drive_name_index,
            drive_aggressive_index,
            drive_path_index,
            drive_path_aggressive_index,
        ) = zsync.build_drive_name_path_indexes(self.drive_root, [p1, p2])

        stats = {"downloaded_zotero": 0, "local_copies": 0, "errors": 0, "materialized_drive": 0}
        with patch.object(zsync, "TARGET_FOLDER", self.drive_root), \
             patch.object(zsync, "LOCAL_COPY_DIR", self.local_root), \
             patch.object(zsync, "resolve_confined_path", side_effect=AssertionError("não deve resolver caminho")) as mock_resolve, \
             patch.object(os, "stat", side_effect=AssertionError("não deve chamar os.stat")), \
             patch.object(os, "lstat", side_effect=AssertionError("não deve chamar os.lstat")), \
             patch.object(
                 zsync,
                 "canonical_parent_pdf_filename",
                 wraps=zsync.canonical_parent_pdf_filename,
             ) as canon_spy:
            zsync.materialize_zotero_attachments_to_drive(
                zot=None,
                attachments=attachments,
                parent_items_by_key=parent_items,
                collection_by_key=collection_by_key,
                drive_name_index=drive_name_index,
                drive_aggressive_index=drive_aggressive_index,
                drive_path_index=drive_path_index,
                drive_path_aggressive_index=drive_path_aggressive_index,
                drive_hash_index=lambda: (_ for _ in ()).throw(AssertionError("não deve calcular hash")),
                key_to_path={},
                stats=stats,
                tie_conflicts=[],
            )

        self.assertEqual(mock_resolve.call_count, 0)
        self.assertEqual(canon_spy.call_count, 2)
        self.assertEqual(stats["materialized_drive"], 0)
        self.assertEqual(stats["errors"], 0)

    def test_materialize_passes_preresolved_target_root_and_protects_shared_hash_names(self):
        shared_bytes = b"%PDF-1.4 shared-content"
        parent_items = {
            "PAR00001": {
                "key": "PAR00001",
                "data": {
                    "key": "PAR00001",
                    "title": "Protected Alpha",
                    "creators": [{"lastName": "Alves", "creatorType": "author"}],
                    "date": "2024",
                },
            },
            "PAR00002": {
                "key": "PAR00002",
                "data": {
                    "key": "PAR00002",
                    "title": "Distinct Beta",
                    "creators": [{"lastName": "Brito", "creatorType": "author"}],
                    "date": "2025",
                },
            },
        }
        alpha_name = zsync.canonical_parent_pdf_filename(parent_items["PAR00001"])
        beta_name = zsync.canonical_parent_pdf_filename(parent_items["PAR00002"])
        drive_alpha = self.write(self.drive_root, alpha_name, shared_bytes)
        local_beta = self.write(self.local_root, f"ATT00002/{beta_name}", shared_bytes)

        attachments = [
            {
                "key": "ATT00001",
                "data": {"key": "ATT00001", "parentItem": "PAR00001", "filename": alpha_name, "contentType": "application/pdf"},
            },
            {
                "key": "ATT00002",
                "data": {"key": "ATT00002", "parentItem": "PAR00002", "filename": beta_name, "contentType": "application/pdf"},
            },
        ]
        (
            drive_name_index,
            drive_aggressive_index,
            drive_path_index,
            drive_path_aggressive_index,
        ) = zsync.build_drive_name_path_indexes(self.drive_root, [drive_alpha])

        stats = {
            "downloaded_zotero": 0,
            "local_copies": 0,
            "errors": 0,
            "materialized_drive": 0,
            "canonical_attachment_names": 0,
            "renamed_local": 0,
            "mtime_ties": 0,
        }
        with patch.object(zsync, "TARGET_FOLDER", self.drive_root), \
             patch.object(zsync, "LOCAL_COPY_DIR", self.local_root), \
             patch.object(zsync, "HASH_CACHE", {}), \
             patch.object(
                 zsync,
                 "resolve_confined_path",
                 wraps=zsync.resolve_confined_path,
             ) as resolve_spy, \
             patch.object(
                 zsync,
                 "canonical_parent_pdf_filename",
                 wraps=zsync.canonical_parent_pdf_filename,
             ) as canon_spy:
            zsync.materialize_zotero_attachments_to_drive(
                zot=None,
                attachments=attachments,
                parent_items_by_key=parent_items,
                collection_by_key={},
                drive_name_index=drive_name_index,
                drive_aggressive_index=drive_aggressive_index,
                drive_path_index=drive_path_index,
                drive_path_aggressive_index=drive_path_aggressive_index,
                drive_hash_index=lambda: zsync.build_drive_hash_index(self.drive_root, [drive_alpha], stats),
                key_to_path={"ATT00002": local_beta},
                stats=stats,
                tie_conflicts=[],
            )

        # ATT00001 was already in drive_path_index; only ATT00002 missed and resolved.
        drive_resolve_calls = [
            call for call in resolve_spy.call_args_list if call.args and call.args[0] == self.drive_root
        ]
        self.assertEqual(len(drive_resolve_calls), 1)
        self.assertIsNotNone(drive_resolve_calls[0].kwargs.get("resolved_base_root"))
        # Each unique parent item computed at most once even though protected_canonical_names ran lazily.
        self.assertEqual(canon_spy.call_count, 2)
        self.assertEqual(stats["materialized_drive"], 1)
        self.assertEqual(stats["errors"], 0)
        self.assertTrue(os.path.exists(drive_alpha))
        self.assertTrue(os.path.exists(os.path.join(self.drive_root, beta_name)))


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
            captured["materialize_index_objs"] = (
                drive_name_index,
                drive_aggressive_index,
                drive_path_index,
                drive_path_aggressive_index,
            )

        fake_zot = unittest.mock.MagicMock()

        with ExitStack() as stack:
            for cm in [
                patch.object(zsync, "TARGET_FOLDER", self.drive_root),
                patch.object(zsync, "LOCAL_COPY_DIR", self.local_root),
                patch.object(zsync, "QUARANTINE_DIR", self.quarantine_root),
                patch.object(zsync, "HASH_CACHE", {}),
                patch.object(zsync, "ensure_single_instance"),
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
                patch.object(zsync, "ensure_desktop_recognizer_available", return_value=False),
                patch.object(zsync, "probe_pdf_content_read", return_value=True),
                patch.object(zsync, "run_safe_bibliographic_duplicate_cleanup", return_value=False),
                patch.object(zsync, "clear_stale_review_duplicate_tags"),
                patch.object(zsync, "prune_superseded_collections", return_value=False),
                patch.object(zsync, "web_cache_enabled", return_value=False),
                patch.object(zsync, "finalize_execution"),
                patch.object(zsync, "rename_local_attachment", side_effect=lambda zot, key, path, name, item=None: path),
                patch.object(zsync, "materialize_zotero_attachments_to_drive", side_effect=fake_materialize),
            ]:
                stack.enter_context(cm)
            walk_spy = stack.enter_context(
                patch.object(zsync, "collect_all_pdfs", wraps=zsync.collect_all_pdfs)
            )
            build_index_results = []
            real_build_indexes = zsync.build_drive_name_path_indexes

            def tracking_build_indexes(*args, **kwargs):
                res = real_build_indexes(*args, **kwargs)
                build_index_results.append(res)
                return res

            build_index_spy = stack.enter_context(
                patch.object(zsync, "build_drive_name_path_indexes", side_effect=tracking_build_indexes)
            )
            ambiguous_spy = stack.enter_context(
                patch.object(zsync, "find_ambiguous_drive_names", wraps=zsync.find_ambiguous_drive_names)
            )
            reconcile_spy = stack.enter_context(
                patch.object(zsync, "reconcile_drive_collection_paths")
            )
            zsync.run_sync_mode()
            captured["walk_calls"] = walk_spy.call_count
            captured["build_index_calls"] = build_index_spy.call_count
            captured["build_index_results"] = build_index_results
            captured["ambiguous_calls"] = ambiguous_spy.call_count
            captured["reconcile_calls"] = reconcile_spy.call_count
            captured["reconcile_ambiguous_args"] = [
                call.args[9] for call in reconcile_spy.call_args_list
            ]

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
        self.assertEqual(captured["build_index_calls"], 2)
        self.assertEqual(captured["ambiguous_calls"], 2)
        self.assertEqual(captured["reconcile_calls"], 2)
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
        self.assertEqual(captured["build_index_calls"], 2)
        self.assertEqual(captured["ambiguous_calls"], 2)
        self.assertEqual(captured["reconcile_calls"], 2)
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
        self.assertEqual(captured["build_index_calls"], 2)
        self.assertEqual(captured["ambiguous_calls"], 2)
        self.assertEqual(captured["reconcile_calls"], 2)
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
        self.assertEqual(captured["build_index_calls"], 1)
        self.assertEqual(captured["ambiguous_calls"], 1)
        self.assertEqual(captured["reconcile_calls"], 1)
        self.assertTrue(captured["drive_hash_index_callable"])
        for pass1_dict, mat_dict in zip(
            captured["build_index_results"][0],
            captured["materialize_index_objs"],
        ):
            self.assertIs(pass1_dict, mat_dict)
        self.assertEqual(
            captured["drive_path_index"].get(zsync.normalize_relative_path_key("Synced.pdf")),
            drive_pdf,
        )

    def test_pass1_collection_update_without_subsequent_mutations_skips_pass2(self):
        content = b"%PDF-1.4 pass1 update only"
        self.write(self.drive_root, "Synced.pdf", content)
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
        existing_agg = {
            zsync.normalize_aggressive("Synced.pdf"): existing[zsync.normalize_filename("Synced.pdf")]
        }
        reconcile_calls = 0

        def fake_reconcile(*args, **kwargs):
            nonlocal reconcile_calls
            reconcile_calls += 1
            stats = args[8]
            stats["drive_authoritative_collection_updates"] += 1

        fake_zot = unittest.mock.MagicMock()
        with ExitStack() as stack:
            for cm in [
                patch.object(zsync, "TARGET_FOLDER", self.drive_root),
                patch.object(zsync, "LOCAL_COPY_DIR", self.local_root),
                patch.object(zsync, "QUARANTINE_DIR", self.quarantine_root),
                patch.object(zsync, "HASH_CACHE", {}),
                patch.object(zsync, "ensure_single_instance"),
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
                    return_value=(attachments, dict(existing), dict(existing_agg)),
                ),
                patch.object(zsync, "normalize_standalone_attachment_names", return_value=False),
                patch.object(zsync, "recognize_standalone_pdf_attachments", return_value=False),
                patch.object(zsync, "collect_all_bibliographic_items", return_value=[]),
                patch.object(zsync, "enforce_attachment_metadata_filenames", return_value=False),
                patch.object(zsync, "fetch_zotero_collections", return_value=[]),
                patch.object(zsync, "reconcile_collection_folder_renames", return_value=False),
                patch.object(zsync, "ensure_drive_content_collections", return_value=False),
                patch.object(zsync, "ensure_unified_vault_collection_directories"),
                patch.object(zsync, "reconcile_drive_collection_paths", side_effect=fake_reconcile),
                patch.object(zsync, "ensure_desktop_recognizer_available", return_value=False),
                patch.object(zsync, "probe_pdf_content_read", return_value=True),
                patch.object(zsync, "run_safe_bibliographic_duplicate_cleanup", return_value=False),
                patch.object(zsync, "clear_stale_review_duplicate_tags"),
                patch.object(zsync, "prune_superseded_collections", return_value=False),
                patch.object(zsync, "web_cache_enabled", return_value=False),
                patch.object(zsync, "finalize_execution"),
                patch.object(zsync, "materialize_zotero_attachments_to_drive"),
            ]:
                stack.enter_context(cm)
            build_spy = stack.enter_context(
                patch.object(zsync, "build_drive_name_path_indexes", wraps=zsync.build_drive_name_path_indexes)
            )
            zsync.run_sync_mode()

        self.assertEqual(build_spy.call_count, 1)
        self.assertEqual(reconcile_calls, 1)

    def test_drive_invalidation_rebuilds_indexes_and_refreshes_ambiguous_names_for_pass2(self):
        content = b"%PDF-1.4 resolve ambiguity"
        self.write(self.drive_root, "Paper.pdf", content)
        self.write(self.drive_root, "TargetCol/Paper.pdf", content)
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
        self.assertEqual(captured["walk_calls"], 2)
        self.assertEqual(captured["build_index_calls"], 2)
        self.assertEqual(captured["ambiguous_calls"], 2)
        self.assertEqual(captured["reconcile_calls"], 2)
        self.assertIn(zsync.normalize_aggressive("Paper.pdf"), captured["reconcile_ambiguous_args"][0])
        self.assertEqual(captured["reconcile_ambiguous_args"][1], set())

    def test_drive_scan_stat_for_populates_and_clears_on_invalidate_and_replace(self):
        pdf_a = self.write(self.drive_root, "A/doc_a.pdf", b"%PDF-1.4 a")
        pdf_b = self.write(self.drive_root, "B/doc_b.pdf", b"%PDF-1.4 b")
        scan = zsync.DriveScan(self.drive_root, {})

        paths = scan.paths()
        self.assertCountEqual(paths, [pdf_a, pdf_b])
        stat_a = scan.stat_for(pdf_a)
        self.assertIsInstance(stat_a, os.stat_result)
        self.assertEqual(stat_a.st_size, len(b"%PDF-1.4 a"))
        self.assertIsNone(scan.stat_for(os.path.join(self.drive_root, "missing.pdf")))

        # replace() without stat_map clears cached stats
        scan.replace([pdf_a])
        self.assertIsNone(scan.stat_for(pdf_a))

        # replace() with stat_map installs the provided stats
        fresh_stat = os.stat(pdf_a)
        scan.replace([pdf_a], stat_map={pdf_a: fresh_stat})
        self.assertIs(scan.stat_for(pdf_a), fresh_stat)

        # invalidate() clears cached paths and stats
        scan.invalidate()
        self.assertIsNone(scan.stat_for(pdf_a))

    def test_drive_scan_stat_for_returns_none_when_collect_all_pdfs_is_mocked(self):
        pdf_a = self.write(self.drive_root, "Mocked.pdf", b"%PDF-1.4 mocked")
        scan = zsync.DriveScan(self.drive_root, {})
        with patch.object(zsync, "collect_all_pdfs", return_value=[pdf_a]):
            self.assertEqual(scan.paths(), [pdf_a])
        self.assertIsNone(scan.stat_for(pdf_a))

        # compute_sha256 falls back to os.stat when stat_result is None
        cache = {}
        with patch.object(zsync.os, "stat", wraps=os.stat) as mock_stat:
            digest = zsync.compute_sha256(pdf_a, cache=cache, stat_result=scan.stat_for(pdf_a))
        self.assertTrue(digest)
        self.assertGreaterEqual(mock_stat.call_count, 1)

    def test_compute_sha256_skips_os_stat_when_stat_result_is_provided(self):
        pdf_a = self.write(self.drive_root, "StatReuse.pdf", b"%PDF-1.4 stat reuse")
        st = os.stat(pdf_a)
        cache = {}

        # Cache miss with stat_result: reads file without calling os.stat
        with patch.object(zsync.os, "stat", side_effect=AssertionError("os.stat should not be called")):
            first_hash = zsync.compute_sha256(pdf_a, cache=cache, stat_result=st)
        self.assertTrue(first_hash)

        # Warm cache hit with stat_result: returns cached hash without os.stat or open
        with (
            patch.object(zsync.os, "stat", side_effect=AssertionError("os.stat should not be called")),
            patch("builtins.open", side_effect=AssertionError("open should not be called on cache hit")),
        ):
            second_hash = zsync.compute_sha256(pdf_a, cache=cache, stat_result=st)
        self.assertEqual(second_hash, first_hash)

    def test_caso1_fallback_when_local_pdf_has_different_name_than_expected(self):
        content = b"%PDF-1.4 renamed local"
        drive_pdf = self.write(self.drive_root, "ExpectedName.pdf", content)
        local_renamed = self.write(self.local_root, "ATT1/DifferentLocalName.pdf", content)
        attachments = [{
            "key": "ATT1",
            "data": {
                "key": "ATT1",
                "itemType": "attachment",
                "contentType": "application/pdf",
                "filename": "ExpectedName.pdf",
                "title": "ExpectedName.pdf",
                "dateModified": "2026-01-01T00:00:00Z",
            },
        }]
        existing = {
            zsync.normalize_filename("ExpectedName.pdf"): {
                "original": "ExpectedName.pdf",
                "key": "ATT1",
                "dateModified": "2026-01-01T00:00:00Z",
            }
        }

        captured_stats = {}
        orig_finalize = zsync.finalize_execution

        def _capture_finalize(stats, *args, **kwargs):
            captured_stats.update(stats)
            return None

        with (
            patch.object(zsync, "get_latest_pdf_path", wraps=zsync.get_latest_pdf_path) as mock_latest,
            patch.object(zsync, "finalize_execution", side_effect=_capture_finalize),
        ):
            _ = orig_finalize
            captured = self._run_sync_with_mocks(attachments, existing)

        self.assertEqual(mock_latest.call_count, 1)
        self.assertEqual(captured["walk_calls"], 1)
        self.assertEqual(
            captured["drive_path_index"].get(zsync.normalize_relative_path_key("ExpectedName.pdf")),
            drive_pdf,
        )
        self.assertTrue(os.path.exists(local_renamed))

    def test_caso1_warm_cache_per_pdf_metadata_syscalls_and_drive_stat_reuse(self):
        num_pdfs = 10
        attachments = []
        existing = {}
        warm_cache = {}
        drive_paths = set()

        for idx in range(num_pdfs):
            key = f"ATT{idx:04d}"
            filename = f"Aligned_{idx:04d}.pdf"
            content = f"%PDF-1.4 aligned {idx}".encode("utf-8")
            drive_pdf = self.write(self.drive_root, filename, content)
            local_pdf = self.write(self.local_root, f"{key}/{filename}", content)
            drive_paths.add(os.path.abspath(drive_pdf))
            zsync.compute_sha256(drive_pdf, cache=warm_cache)
            zsync.compute_sha256(local_pdf, cache=warm_cache)
            attachments.append({
                "key": key,
                "data": {
                    "key": key,
                    "itemType": "attachment",
                    "contentType": "application/pdf",
                    "filename": filename,
                    "title": filename,
                    "dateModified": "2026-01-01T00:00:00Z",
                },
            })
            existing[zsync.normalize_filename(filename)] = {
                "original": filename,
                "key": key,
                "dateModified": "2026-01-01T00:00:00Z",
            }

        existing_agg = {
            zsync.normalize_aggressive(info["original"]): info
            for info in existing.values()
        }
        drive_stat_calls = 0
        local_lstat_calls = 0
        real_stat = os.stat
        real_lstat = os.lstat
        resolved_local_root = os.path.realpath(self.local_root)
        captured_stats = {}

        def counting_stat(path, *args, **kwargs):
            nonlocal drive_stat_calls
            if isinstance(path, (str, os.PathLike)) and os.path.abspath(os.fspath(path)) in drive_paths:
                drive_stat_calls += 1
            return real_stat(path, *args, **kwargs)

        def counting_lstat(path, *args, **kwargs):
            nonlocal local_lstat_calls
            if isinstance(path, (str, os.PathLike)):
                p = os.fspath(path)
                if p.startswith(resolved_local_root + os.sep):
                    local_lstat_calls += 1
            return real_lstat(path, *args, **kwargs)

        def capture_finalize(stats, *args, **kwargs):
            captured_stats.update(stats)
            return None

        fake_zot = unittest.mock.MagicMock()
        with ExitStack() as stack:
            for cm in [
                patch.object(zsync, "TARGET_FOLDER", self.drive_root),
                patch.object(zsync, "LOCAL_COPY_DIR", self.local_root),
                patch.object(zsync, "QUARANTINE_DIR", self.quarantine_root),
                patch.object(zsync, "HASH_CACHE", warm_cache),
                patch.object(zsync, "ensure_single_instance"),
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
                    return_value=(attachments, dict(existing), dict(existing_agg)),
                ),
                patch.object(zsync, "normalize_standalone_attachment_names", return_value=False),
                patch.object(zsync, "recognize_standalone_pdf_attachments", return_value=False),
                patch.object(zsync, "collect_all_bibliographic_items", return_value=[]),
                patch.object(zsync, "enforce_attachment_metadata_filenames", return_value=False),
                patch.object(zsync, "fetch_zotero_collections", return_value=[]),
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
                patch.object(zsync, "finalize_execution", side_effect=capture_finalize),
                patch.object(zsync, "materialize_zotero_attachments_to_drive"),
            ]:
                stack.enter_context(cm)
            mock_latest = stack.enter_context(
                patch.object(zsync, "get_latest_pdf_path", wraps=zsync.get_latest_pdf_path)
            )
            stack.enter_context(patch.object(os, "stat", side_effect=counting_stat))
            stack.enter_context(patch.object(os, "lstat", side_effect=counting_lstat))
            zsync.run_sync_mode()

        # All PDFs matched in CASO 1
        self.assertEqual(captured_stats.get("hash_matches"), num_pdfs)
        self.assertEqual(captured_stats.get("local_copies"), 0)
        # Zero fallback scans via get_latest_pdf_path
        self.assertEqual(mock_latest.call_count, 0)
        # Exactly 1 Drive os.stat per PDF (during collect_all_pdfs), 0 duplicate Drive stats in compute_sha256
        self.assertEqual(drive_stat_calls, num_pdfs)
        # Exactly 2 local os.lstat calls per PDF (key_dir + expected_filename)
        self.assertEqual(local_lstat_calls, 2 * num_pdfs)


if __name__ == "__main__":
    unittest.main()
