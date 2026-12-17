"""Tests for US-012: one drive scan per sync run, never a stale one."""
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

    def test_build_drive_pdf_index_matches_name_path_indexes_and_walks_once(self):
        first = self.write("ColA/Paper (2024).pdf", b"content-a")
        second = self.write("ColB/Other-Doc.pdf", b"content-b")

        with patch.object(zsync, "collect_all_pdfs", wraps=zsync.collect_all_pdfs) as walk:
            name, aggressive, rel, rel_aggressive, hashes = zsync.build_drive_pdf_index(self.root)

        self.assertEqual(walk.call_count, 1)
        expected = zsync.build_drive_name_path_indexes(self.root)
        self.assertEqual((name, aggressive, rel, rel_aggressive), expected)

        hash_first = zsync.compute_sha256(first)
        hash_second = zsync.compute_sha256(second)
        self.assertEqual(len(hashes[hash_first]), 1)
        self.assertEqual(hashes[hash_first][0]["path"], first)
        self.assertEqual(hashes[hash_first][0]["filename"], "Paper (2024).pdf")
        self.assertEqual(hashes[hash_first][0]["relative_path"], "ColA/Paper (2024).pdf")
        self.assertEqual(hashes[hash_second][0]["path"], second)

    def test_build_drive_pdf_index_walks_once_for_empty_directory(self):
        with patch.object(zsync, "collect_all_pdfs", wraps=zsync.collect_all_pdfs) as walk:
            result = zsync.build_drive_pdf_index(self.root)

        self.assertEqual(walk.call_count, 1)
        self.assertEqual(result, ({}, {}, {}, {}, {}))

    def test_build_drive_pdf_index_preserves_first_seen_key_collisions(self):
        first = self.write("ColA/Same_Name.pdf", b"first")
        second = self.write("ColB/Same Name.pdf", b"second")
        ordered_paths = [first, second]

        with patch.object(zsync, "collect_all_pdfs", return_value=ordered_paths) as walk:
            name, aggressive, rel, rel_aggressive, hashes = zsync.build_drive_pdf_index(self.root)

        self.assertEqual(walk.call_count, 1)
        expected = zsync.build_drive_name_path_indexes(self.root, ordered_paths)
        self.assertEqual((name, aggressive, rel, rel_aggressive), expected)
        self.assertEqual(aggressive[zsync.normalize_aggressive("Same_Name.pdf")], first)
        self.assertEqual(len(hashes), 2)

    def test_build_drive_pdf_index_keeps_name_path_entries_on_recoverable_hash_skip(self):
        skipped = self.write("Col/Unreadable.pdf", b"bad")
        kept = self.write("Col/Readable.pdf", b"good")
        stats = {"recoverable_hash_skips": 0}
        real_compute_sha256 = zsync.compute_sha256

        def fake_hash(path):
            return "" if path == skipped else real_compute_sha256(path)

        with patch.object(zsync, "compute_sha256", side_effect=fake_hash):
            name, aggressive, rel, rel_aggressive, hashes = zsync.build_drive_pdf_index(self.root, stats)

        self.assertEqual(stats["recoverable_hash_skips"], 1)
        self.assertEqual(name[zsync.normalize_filename("Unreadable.pdf")], skipped)
        self.assertEqual(aggressive[zsync.normalize_aggressive("Unreadable.pdf")], skipped)
        self.assertEqual(rel[zsync.normalize_relative_path_key("Col/Unreadable.pdf")], skipped)
        self.assertEqual(rel_aggressive[zsync.normalize_relative_path_aggressive_key("Col/Unreadable.pdf")], skipped)
        self.assertEqual(len(hashes), 1)
        kept_entries = next(iter(hashes.values()))
        self.assertEqual([entry["path"] for entry in kept_entries], [kept])

    def test_build_drive_pdf_index_handles_none_stats_and_getmtime_oserror(self):
        skipped = self.write("Col/Skipped.pdf", b"bad")
        kept = self.write("Col/Kept.pdf", b"good")
        real_compute_sha256 = zsync.compute_sha256

        def fake_hash(path):
            return "" if path == skipped else real_compute_sha256(path)

        with (
            patch.object(zsync, "collect_all_pdfs", return_value=[skipped, kept]),
            patch.object(zsync, "compute_sha256", side_effect=fake_hash),
            patch.object(os.path, "getmtime", side_effect=OSError("stat failed")),
        ):
            name, aggressive, rel, rel_aggressive, hashes = zsync.build_drive_pdf_index(self.root, stats=None)

        self.assertIn(zsync.normalize_filename("Skipped.pdf"), name)
        self.assertIn(zsync.normalize_aggressive("Skipped.pdf"), aggressive)
        self.assertIn(zsync.normalize_relative_path_key("Col/Skipped.pdf"), rel)
        self.assertIn(zsync.normalize_relative_path_aggressive_key("Col/Skipped.pdf"), rel_aggressive)
        kept_hash = real_compute_sha256(kept)
        self.assertEqual(hashes[kept_hash][0]["path"], kept)
        self.assertEqual(hashes[kept_hash][0]["mtime"], 0.0)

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
                self.next_id += 1
                key = f"COL{self.next_id}"
                entry = payload[0]
                self.calls.append((entry["name"], entry.get("parentCollection") or None))
                return {"successful": {"0": {"key": key}}}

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


if __name__ == "__main__":
    unittest.main()
