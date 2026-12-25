"""Regression tests for diagnostic reporting around missing target folders."""

import io
import os
import tempfile
import unittest
from contextlib import redirect_stdout

import zotero_sync_webdav as zsync


class DiagnosticReportTests(unittest.TestCase):
    """Verify diagnostic output stays truthful when folder scanning fails."""

    def test_missing_target_folder_is_reported_as_failure(self):
        """A missing folder must surface a scan failure instead of a false success."""
        with tempfile.TemporaryDirectory() as temp_dir:
            missing_folder = os.path.join(temp_dir, "missing-target-folder")

            missing_result = zsync.find_missing_drive_pdfs_in_zotero([], missing_folder)

            self.assertFalse(missing_result["scan_ok"])
            self.assertEqual(missing_result["missing"], [])
            self.assertEqual(missing_result["errors"], [f"Folder not found: {missing_folder}"])

            report_output = io.StringIO()
            with redirect_stdout(report_output):
                zsync.print_diagnostic_report([], missing_result)

            report = report_output.getvalue()
            self.assertIn(f"Folder not found: {missing_folder}", report)
            self.assertIn(
                "❌ Could not verify the Drive folder. The report above does not confirm reconciliation with Zotero.",
                report,
            )
            self.assertNotIn("✅ All PDFs in the folder are already in Zotero.", report)


if __name__ == "__main__":
    unittest.main()
