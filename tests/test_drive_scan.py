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


if __name__ == "__main__":
    unittest.main()
