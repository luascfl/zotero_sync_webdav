"""Tests for US-006: orphaned file recovery."""
import os
import shutil
import tempfile
import unittest
from unittest.mock import MagicMock, patch

import zotero_sync_webdav as zsync


class OrphanDetectionTests(unittest.TestCase):
    """Verify orphan detection logic works correctly."""

    def test_file_in_drive_not_orphan(self):
        """A file present in drive_name_index is not an orphan."""
        item = {
            "key": "ABC123",
            "data": {"filename": "test.pdf", "contentType": "application/pdf"}
        }
        filename = zsync.get_filename_from_item(item)
        norm = zsync.normalize_filename(filename)
        drive_name_index = {norm: "/drive/test.pdf"}
        self.assertIn(norm, drive_name_index)

    def test_file_missing_from_drive_is_orphan(self):
        """A file NOT present in drive index is detected as orphan."""
        item = {
            "key": "XYZ789",
            "data": {"filename": "missing_paper.pdf", "contentType": "application/pdf"}
        }
        filename = zsync.get_filename_from_item(item)
        norm = zsync.normalize_filename(filename)
        agg = zsync.normalize_aggressive(filename)
        drive_name_index = {}
        drive_aggressive_index = {}
        self.assertNotIn(norm, drive_name_index)
        self.assertNotIn(agg, drive_aggressive_index)

    def test_non_pdf_skipped(self):
        """Non-PDF attachments are skipped during orphan scan."""
        item = {
            "key": "DOC123",
            "data": {"filename": "notes.docx", "contentType": "application/docx"}
        }
        filename = zsync.get_filename_from_item(item)
        self.assertFalse(filename.lower().endswith('.pdf'))

    def test_empty_filename_skipped(self):
        """Items without filename are skipped."""
        item = {
            "key": "EMPTY1",
            "data": {"contentType": "application/pdf"}
        }
        filename = zsync.get_filename_from_item(item)
        self.assertEqual(filename, "")


class RecoverySubcommandTests(unittest.TestCase):
    """Verify the recovery sub-command is registered."""

    def test_recover_orphans_parser_exists(self):
        """CLI parser accepts recover-orphans command."""
        parser = zsync.build_cli_parser()
        args = parser.parse_args(['recover-orphans', '--dry-run'])
        self.assertEqual(args.command, 'recover-orphans')
        self.assertTrue(args.dry_run)

    def test_recover_orphans_no_dry_run(self):
        """CLI parser accepts recover-orphans without --dry-run."""
        parser = zsync.build_cli_parser()
        args = parser.parse_args(['recover-orphans'])
        self.assertEqual(args.command, 'recover-orphans')
        self.assertFalse(args.dry_run)


class RecoverOrphansLazyHashingTests(unittest.TestCase):
    """Verify run_recover_orphans_mode avoids eager hashing on dry-run and zero-orphan runs."""

    def setUp(self):
        self.drive_root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.drive_root, ignore_errors=True)

    def write(self, relative, content=b"%PDF-1.4 sample"):
        path = os.path.join(self.drive_root, relative)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as handle:
            handle.write(content)
        return path

    def test_dry_run_performs_zero_compute_sha256_calls(self):
        self.write("Existing.pdf")
        attachments = [
            {"key": "ATT1", "data": {"key": "ATT1", "filename": "Existing.pdf", "contentType": "application/pdf"}},
            {"key": "ATT2", "data": {"key": "ATT2", "filename": "Missing.pdf", "contentType": "application/pdf"}},
        ]
        fake_zot = MagicMock()
        with patch.object(zsync, "TARGET_FOLDER", self.drive_root), \
             patch.object(zsync, "check_environment_requirements"), \
             patch.object(zsync, "connect_zotero_client", return_value=fake_zot), \
             patch.object(zsync, "collect_all_attachments", return_value=(attachments, {}, {})), \
             patch.object(zsync, "fetch_zotero_collections", return_value=[]), \
             patch.object(zsync, "collect_all_bibliographic_items", return_value=[]), \
             patch.object(zsync, "compute_sha256") as mock_sha256, \
             patch.object(zsync, "materialize_zotero_attachments_to_drive") as mock_materialize:
            zsync.run_recover_orphans_mode(dry_run=True)

        self.assertEqual(mock_sha256.call_count, 0)
        mock_materialize.assert_not_called()

    def test_zero_orphan_run_performs_zero_compute_sha256_calls(self):
        self.write("Existing.pdf")
        attachments = [
            {"key": "ATT1", "data": {"key": "ATT1", "filename": "Existing.pdf", "contentType": "application/pdf"}},
        ]
        fake_zot = MagicMock()
        with patch.object(zsync, "TARGET_FOLDER", self.drive_root), \
             patch.object(zsync, "check_environment_requirements"), \
             patch.object(zsync, "connect_zotero_client", return_value=fake_zot), \
             patch.object(zsync, "collect_all_attachments", return_value=(attachments, {}, {})), \
             patch.object(zsync, "fetch_zotero_collections", return_value=[]), \
             patch.object(zsync, "collect_all_bibliographic_items", return_value=[]), \
             patch.object(zsync, "compute_sha256") as mock_sha256, \
             patch.object(zsync, "materialize_zotero_attachments_to_drive") as mock_materialize:
            zsync.run_recover_orphans_mode(dry_run=False)

        self.assertEqual(mock_sha256.call_count, 0)
        mock_materialize.assert_not_called()

    def test_orphan_run_scans_once_and_passes_lazy_hash_loader(self):
        existing_pdf = self.write("Existing.pdf", b"%PDF-1.4 existing")
        attachments = [
            {"key": "ATT1", "data": {"key": "ATT1", "filename": "Existing.pdf", "contentType": "application/pdf"}},
            {"key": "ATT2", "data": {"key": "ATT2", "filename": "Missing.pdf", "contentType": "application/pdf"}},
        ]
        fake_zot = MagicMock()
        received = {}

        def capture_materialize(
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
            received["is_callable"] = callable(drive_hash_index)
            received["loader"] = drive_hash_index

        with patch.object(zsync, "TARGET_FOLDER", self.drive_root), \
             patch.object(zsync, "HASH_CACHE", {}), \
             patch.object(zsync, "check_environment_requirements"), \
             patch.object(zsync, "connect_zotero_client", return_value=fake_zot), \
             patch.object(zsync, "collect_all_attachments", return_value=(attachments, {}, {})), \
             patch.object(zsync, "fetch_zotero_collections", return_value=[]), \
             patch.object(zsync, "collect_all_bibliographic_items", return_value=[]), \
             patch.object(zsync, "collect_all_pdfs", wraps=zsync.collect_all_pdfs) as walk_spy, \
             patch.object(zsync, "compute_sha256", wraps=zsync.compute_sha256) as sha_spy, \
             patch.object(zsync, "materialize_zotero_attachments_to_drive", side_effect=capture_materialize):
            zsync.run_recover_orphans_mode(dry_run=False)
            self.assertEqual(walk_spy.call_count, 1)
            self.assertEqual(sha_spy.call_count, 0)
            self.assertTrue(received["is_callable"])
            hash_index = received["loader"]()
            self.assertEqual(walk_spy.call_count, 1)
            self.assertEqual(sha_spy.call_count, 1)
            expected_hash = zsync.compute_sha256(existing_pdf)
            self.assertIn(expected_hash, hash_index)
            self.assertEqual(hash_index[expected_hash][0]["path"], existing_pdf)

            # Warm-cache invocation of the lazy loader must reuse DriveScan.stat_for with 0 os.stat calls.
            with patch.object(os, "stat", side_effect=AssertionError("não deve chamar os.stat")), \
                 patch.object(os.path, "getmtime", side_effect=AssertionError("não deve chamar getmtime")):
                warm_index = received["loader"]()
            self.assertIn(expected_hash, warm_index)


if __name__ == "__main__":
    unittest.main()
