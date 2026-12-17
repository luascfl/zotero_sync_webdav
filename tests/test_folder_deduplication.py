import unittest
from unittest.mock import patch
import tempfile
import os
import shutil

import zotero_sync_webdav as zsync
from zotero_sync_webdav import preprocess_drive_duplicate_folders

class TestFolderDeduplication(unittest.TestCase):
    def setUp(self):
        self.test_dir = tempfile.mkdtemp()
        self.cache_dir = tempfile.mkdtemp()
        for name, value in (
            ("QUARANTINE_DIR", os.path.join(self.cache_dir, "quarantine")),
            ("DUPLICATE_ACTIONS_LOG", os.path.join(self.cache_dir, "actions.jsonl")),
        ):
            patcher = patch.object(zsync, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def tearDown(self):
        shutil.rmtree(self.test_dir)
        shutil.rmtree(self.cache_dir)
        
    def test_deduplicate_identical_pdfs(self):
        # Create identical folders
        dir1 = os.path.join(self.test_dir, "PS0018 - Psicologia")
        dir2 = os.path.join(self.test_dir, "Psicologia")
        os.makedirs(dir1)
        os.makedirs(dir2)
        
        # Add identical PDFs
        pdf1 = os.path.join(dir1, "test.pdf")
        pdf2 = os.path.join(dir2, "test.pdf")
        with open(pdf1, 'wb') as f:
            f.write(b"content")
        with open(pdf2, 'wb') as f:
            f.write(b"content")
        
        # Add state file marking dir1 as canonical
        state_file = os.path.join(self.test_dir, ".zotero_folders.json")
        import json
        with open(state_file, 'w') as f:
            json.dump({"KEY1": "PS0018 - Psicologia"}, f)
            
        stats = {}
        preprocess_drive_duplicate_folders(self.test_dir, stats)
        
        # dir2 should be removed, test.pdf should still be in dir1
        self.assertTrue(os.path.exists(dir1))
        self.assertFalse(os.path.exists(dir2))
        self.assertTrue(os.path.exists(pdf1))
        self.assertEqual(stats.get('pruned_drive_duplicates', 0), 1)
        # the removed copy is recoverable from quarantine, not lost
        quarantined = [f for _, _, files in os.walk(os.path.join(self.cache_dir, "quarantine")) for f in files]
        self.assertEqual(len(quarantined), 1)
        self.assertTrue(quarantined[0].endswith("_test.pdf"))

    def test_skips_hidden_and_auxiliary_directories_without_descending(self):
        for rel in (
            ".obsidian/plugins/a/deep",
            ".git/objects/pack",
            "trash/old/nested",
            "__pycache__/sub",
            "Colecao A",
        ):
            os.makedirs(os.path.join(self.test_dir, rel), exist_ok=True)
        with open(os.path.join(self.test_dir, "Colecao A", "doc.pdf"), "wb") as f:
            f.write(b"pdf")

        visited_roots = []
        real_walk = os.walk

        def tracking_walk(top, *args, **kwargs):
            for root, dirnames, filenames in real_walk(top, *args, **kwargs):
                visited_roots.append(root)
                yield root, dirnames, filenames

        stats = {}
        scan = zsync.DriveScan(self.test_dir, stats)
        with patch.object(zsync.os, "walk", side_effect=tracking_walk):
            preprocess_drive_duplicate_folders(self.test_dir, stats, drive_scan=scan)

        self.assertEqual(len(visited_roots), 2)
        for visited in visited_roots:
            self.assertNotIn(".obsidian", visited)
            self.assertNotIn(".git", visited)
            self.assertNotIn("trash", visited)
            self.assertNotIn("__pycache__", visited)

    def test_seeds_drive_scan_with_mtime_sorted_pdfs_and_stats_without_extra_walk(self):
        col_a = os.path.join(self.test_dir, "Colecao A")
        col_b = os.path.join(self.test_dir, "Colecao B")
        os.makedirs(col_a)
        os.makedirs(col_b)
        older = os.path.join(col_a, "older.pdf")
        newer = os.path.join(col_b, "newer.pdf")
        with open(older, "wb") as f:
            f.write(b"old")
        with open(newer, "wb") as f:
            f.write(b"new")
        os.utime(older, (1000, 1000))
        os.utime(newer, (2000, 2000))

        stats = {}
        scan = zsync.DriveScan(self.test_dir, stats)
        with (
            patch.object(zsync.os, "walk", wraps=os.walk) as mock_walk,
            patch.object(zsync.os, "listdir", wraps=os.listdir) as mock_listdir,
            patch.object(zsync, "collect_all_pdfs", side_effect=AssertionError("should not re-walk")),
        ):
            preprocess_drive_duplicate_folders(self.test_dir, stats, drive_scan=scan)
            paths = scan.paths()

        self.assertEqual(mock_walk.call_count, 1)
        self.assertEqual(mock_listdir.call_count, 0)
        self.assertEqual(paths, [newer, older])
        self.assertEqual(stats["folder_total_pdfs"], 2)
        self.assertEqual(stats["folder_checked_pdfs"], 2)

    def test_invalidates_drive_scan_when_duplicate_folders_merge(self):
        import json

        dir1 = os.path.join(self.test_dir, "PS0018 - Psicologia")
        dir2 = os.path.join(self.test_dir, "Psicologia")
        os.makedirs(dir1)
        os.makedirs(dir2)
        pdf1 = os.path.join(dir1, "existing.pdf")
        pdf2 = os.path.join(dir2, "moved.pdf")
        with open(pdf1, "wb") as f:
            f.write(b"one")
        with open(pdf2, "wb") as f:
            f.write(b"two")
        with open(os.path.join(self.test_dir, ".zotero_folders.json"), "w") as f:
            json.dump({"KEY1": "PS0018 - Psicologia"}, f)

        stats = {}
        scan = zsync.DriveScan(self.test_dir, stats)
        preprocess_drive_duplicate_folders(self.test_dir, stats, drive_scan=scan)

        self.assertFalse(os.path.exists(dir2))
        post_merge_paths = scan.paths()
        self.assertEqual(scan.scans, 1)
        self.assertCountEqual(
            post_merge_paths,
            [pdf1, os.path.join(dir1, "moved.pdf")],
        )

if __name__ == '__main__':
    unittest.main()
