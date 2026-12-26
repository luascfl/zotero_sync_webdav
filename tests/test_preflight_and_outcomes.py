"""Tests for US-003: preflight checks and US-004: truthful run outcomes."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import zotero_sync_webdav as zsync


class PreflightChecksTests(unittest.TestCase):
    """Verify preflight_checks catches missing prerequisites."""

    def _with_config(self, lib_id="1", api_key="dummy", target="", local_dir=None):
        """Helper to set config globals for testing."""
        self._orig = (
            zsync.LIBRARY_ID, zsync.API_KEY, zsync.TARGET_FOLDER_RAW,
            zsync.TARGET_FOLDER, zsync.LOCAL_COPY_DIR, zsync._config_loaded,
        )
        zsync.LIBRARY_ID = lib_id
        zsync.API_KEY = api_key
        zsync.TARGET_FOLDER_RAW = target
        zsync.TARGET_FOLDER = target
        zsync._config_loaded = True
        if local_dir is not None:
            zsync.LOCAL_COPY_DIR = local_dir

    def _restore(self):
        (zsync.LIBRARY_ID, zsync.API_KEY, zsync.TARGET_FOLDER_RAW,
         zsync.TARGET_FOLDER, zsync.LOCAL_COPY_DIR, zsync._config_loaded) = self._orig

    def test_preflight_pass(self):
        """All checks pass with valid dirs."""
        with tempfile.TemporaryDirectory() as td:
            target = os.path.join(td, "drive")
            local = os.path.join(td, "storage")
            os.makedirs(target)
            os.makedirs(local)
            self._with_config(target=target, local_dir=local)
            try:
                errors = zsync.preflight_checks()
                self.assertEqual(errors, [])
            finally:
                self._restore()

    def test_preflight_missing_env(self):
        """Missing env vars caught."""
        self._with_config(lib_id="", api_key="", target="")
        try:
            errors = zsync.preflight_checks()
            self.assertTrue(len(errors) > 0)
            self.assertTrue(any("ZOTERO_LIBRARY_ID" in e for e in errors))
        finally:
            self._restore()

    def test_preflight_missing_target_folder(self):
        """Non-existent target folder caught."""
        self._with_config(target="/tmp/does-not-exist-xyz-preflight-test")
        try:
            errors = zsync.preflight_checks()
            self.assertTrue(any("not found" in e or "not a directory" in e for e in errors))
        finally:
            self._restore()

    def test_preflight_empty_target_folder(self):
        """Empty target folder caught."""
        self._with_config(target="")
        # TARGET_FOLDER_RAW is empty, so check_env should catch it
        try:
            errors = zsync.preflight_checks()
            self.assertTrue(len(errors) > 0)
        finally:
            self._restore()

    def test_preflight_creates_missing_local_dir(self):
        """Missing local storage dir is auto-created."""
        with tempfile.TemporaryDirectory() as td:
            target = os.path.join(td, "drive")
            local = os.path.join(td, "new_storage")
            os.makedirs(target)
            self._with_config(target=target, local_dir=local)
            try:
                errors = zsync.preflight_checks()
                self.assertEqual(errors, [])
                self.assertTrue(os.path.isdir(local))
            finally:
                self._restore()


class RunOutcomeTests(unittest.TestCase):
    """Verify main returns proper exit codes."""

    def test_zero_errors_no_exit(self):
        """Stats with zero errors should not trigger sys.exit."""
        stats = {"errors": 0, "added": 5, "skipped": 10}
        # The exit check is: if stats.get('errors', 0) > 0: sys.exit(1)
        # We just verify the condition
        self.assertFalse(stats.get("errors", 0) > 0)

    def test_nonzero_errors_triggers_exit(self):
        """Stats with errors > 0 should trigger exit."""
        stats = {"errors": 3, "added": 5}
        self.assertTrue(stats.get("errors", 0) > 0)

    def test_finalize_execution_does_not_crash(self):
        """finalize_execution with empty stats doesn't raise."""
        zsync.finalize_execution({}, None)

    def test_finalize_execution_with_summary(self):
        """finalize_execution with summary text doesn't raise."""
        zsync.finalize_execution({"errors": 0}, "test summary")

    def test_check_environment_requirements_raises_correctly(self):
        """Missing config raises RuntimeError with proper message."""
        orig = (zsync.LIBRARY_ID, zsync.API_KEY, zsync.TARGET_FOLDER_RAW, zsync._config_loaded)
        try:
            zsync.LIBRARY_ID = "12345"
            zsync.API_KEY = ""
            zsync.TARGET_FOLDER_RAW = "/tmp"
            zsync._config_loaded = True
            with self.assertRaises(RuntimeError) as ctx:
                zsync.check_environment_requirements()
            msg = str(ctx.exception)
            self.assertIn("ZOTERO_API_KEY", msg)
        finally:
            zsync.LIBRARY_ID, zsync.API_KEY, zsync.TARGET_FOLDER_RAW, zsync._config_loaded = orig


class RunSyncModeFailureContractTests(unittest.TestCase):
    """Verify every fatal abort path and unexpected exception in run_sync_mode fails explicitly."""

    def _run_sync_and_capture(
        self,
        target_folder: str,
        patches: dict,
        notification_policy: dict | None = None,
    ):
        with tempfile.TemporaryDirectory() as temp_dir:
            status_file = Path(temp_dir) / "sync_status.json"
            base_patches = {
                "TARGET_FOLDER": target_folder,
                "SYNC_STATUS_FILE": str(status_file),
                "LOG_FILE_PATH": None,
                "ensure_single_instance": lambda: None,
                "purge_quarantine": lambda: None,
                "purge_old_logs": lambda: None,
                "preflight_checks": lambda: [],
                "preprocess_drive_duplicate_folders": lambda *_a, **_kw: None,
                "preprocess_drive_copy_variants": lambda paths, _stats, **_kw: paths,
                "check_environment_requirements": lambda: None,
                "connect_zotero_client": lambda: object(),
                "collect_all_attachments": lambda _zot, _stats, **_kw: ([], {}, {}),
                "normalize_standalone_attachment_names": lambda *_a, **_kw: False,
                "recognize_standalone_pdf_attachments": lambda *_a, **_kw: False,
                "collect_all_bibliographic_items": lambda _zot, _stats, **_kw: [],
                "build_bibliographic_parent_index": lambda _items: {},
                "build_item_by_key": lambda _items: {},
                "enforce_attachment_metadata_filenames": lambda *_a, **_kw: False,
                "fetch_zotero_collections": lambda _zot, **_kw: [],
                "reconcile_collection_folder_renames": lambda *_a, **_kw: False,
                "build_collection_path_model": lambda _cols: ({}, {}, {}),
                "ensure_drive_content_collections": lambda *_a, **_kw: False,
                "ensure_unified_vault_collection_directories": lambda *_a, **_kw: None,
                "build_expected_attachment_path_indexes": lambda *_a, **_kw: ({}, {}),
                "build_local_storage_index": lambda _names: ({}, {}),
                "build_unindexed_local_storage_hashes": lambda _k2p: {},
                "build_drive_name_path_indexes": lambda *_a, **_kw: ({}, {}, {}, {}),
                "find_ambiguous_drive_names": lambda *_a, **_kw: set(),
                "reconcile_drive_collection_paths": lambda *_a, **_kw: None,
                "ensure_desktop_recognizer_available": lambda _stats: False,
                "update_pending_import_queue_files": lambda _pending: None,
            }
            base_patches.update(patches)

            stack = []
            try:
                for name, value in base_patches.items():
                    p = patch.object(zsync, name, value)
                    p.start()
                    stack.append(p)
                with patch.object(zsync, "send_desktop_notification") as mock_notify:
                    with self.assertRaises(SystemExit) as raised:
                        zsync.run_sync_mode(notification_policy=notification_policy)
            finally:
                for p in reversed(stack):
                    p.stop()

            snapshot = json.loads(status_file.read_text(encoding="utf-8"))
            return raised.exception.code, snapshot, mock_notify

    def test_preflight_failure_publishes_status_logs_zsw_sys_002_and_emits_critical_toast(self):
        pf_errors = [
            "Pasta alvo não encontrada: /mnt/unmounted-drive",
            "ZOTERO_API_KEY ausente",
        ]
        with tempfile.TemporaryDirectory() as drive_dir:
            log_file = Path(drive_dir) / "zotero_sync_today.log"
            with (
                patch.object(zsync, "log_event") as mock_log_event,
                patch.object(zsync, "send_desktop_notification_action", return_value=False),
            ):
                code, snapshot, mock_notify = self._run_sync_and_capture(
                    drive_dir,
                    {
                        "preflight_checks": lambda: pf_errors,
                        "LOG_FILE_PATH": str(log_file),
                    },
                )
            log_text = log_file.read_text(encoding="utf-8")

        self._assert_explicit_failure(code, snapshot, mock_notify, "Prerequisites unavailable")
        self.assertEqual(snapshot["counts"]["errors"], 2)
        self.assertEqual(snapshot["lastError"], pf_errors[0])
        self.assertIn("Preflight failed", log_text)
        self.assertIn(pf_errors[0], log_text)
        self.assertEqual(mock_log_event.call_count, 2)
        for err, call_obj in zip(pf_errors, mock_log_event.call_args_list):
            self.assertEqual(call_obj.args[:3], ("ZSW-SYS-002", "%s", err))
            self.assertEqual(call_obj.kwargs, {"subject": err, "in_stats": True})

    def test_preflight_failure_still_alerts_under_silent_watcher_policy(self):
        pf_errors = ["Pasta alvo não encontrada: /mnt/unmounted-drive"]
        with tempfile.TemporaryDirectory() as drive_dir:
            code, snapshot, mock_notify = self._run_sync_and_capture(
                drive_dir,
                {"preflight_checks": lambda: pf_errors},
                notification_policy={
                    "announce_start": False,
                    "progress": False,
                    "completion": False,
                },
            )
        self._assert_explicit_failure(code, snapshot, mock_notify, "Prerequisites unavailable")
        self.assertEqual(snapshot["lastError"], pf_errors[0])

    def _assert_explicit_failure(self, exit_code, snapshot, mock_notify, expected_stage_substr):
        self.assertEqual(exit_code, 1)
        self.assertEqual(snapshot["schemaVersion"], 1)
        self.assertEqual(snapshot["state"], "failed")
        self.assertIn(expected_stage_substr, snapshot["stage"])
        self.assertGreaterEqual(snapshot["counts"]["errors"], 1)
        self.assertTrue(snapshot.get("lastError"))
        mock_notify.assert_called_once()
        args, kwargs = mock_notify.call_args
        self.assertEqual(args[0], zsync.FAILURE_NOTIFICATION_SUMMARY)
        self.assertIn(snapshot["lastError"], args[1])
        self.assertEqual(kwargs.get("urgency"), "critical")

    def test_abort_1_zotero_api_connect_failure(self):
        with tempfile.TemporaryDirectory() as drive_dir:
            def _boom():
                raise RuntimeError("401 unauthorized")

            code, snapshot, mock_notify = self._run_sync_and_capture(
                drive_dir, {"connect_zotero_client": _boom}
            )
        self._assert_explicit_failure(code, snapshot, mock_notify, "Zotero API")

    def test_abort_2_collect_attachments_failure(self):
        with tempfile.TemporaryDirectory() as drive_dir:
            def _boom(*_a, **_kw):
                raise RuntimeError("503 service unavailable")

            code, snapshot, mock_notify = self._run_sync_and_capture(
                drive_dir, {"collect_all_attachments": _boom}
            )
        self._assert_explicit_failure(code, snapshot, mock_notify, "attachments")
        self.assertEqual(snapshot["stageKey"], "stage.collect_attachments_failed")

    def test_abort_3_collect_bibliographic_items_failure(self):
        with tempfile.TemporaryDirectory() as drive_dir:
            def _boom(*_a, **_kw):
                raise RuntimeError("timeout bibliographic")

            code, snapshot, mock_notify = self._run_sync_and_capture(
                drive_dir, {"collect_all_bibliographic_items": _boom}
            )
        self._assert_explicit_failure(code, snapshot, mock_notify, "bibliographic")
        self.assertEqual(snapshot["stageKey"], "stage.collect_bibliographic_failed")

    def test_abort_4_missing_target_folder_after_connect(self):
        with tempfile.TemporaryDirectory() as parent_dir:
            missing_dir = os.path.join(parent_dir, "unmounted_drive")
            code, snapshot, mock_notify = self._run_sync_and_capture(missing_dir, {})
        self._assert_explicit_failure(code, snapshot, mock_notify, "Target folder")

    def test_abort_5_mount_probe_failure(self):
        with tempfile.TemporaryDirectory() as drive_dir:
            pdf_path = Path(drive_dir) / "sample.pdf"
            pdf_path.write_bytes(b"%PDF-1.4 sample")
            code, snapshot, mock_notify = self._run_sync_and_capture(
                drive_dir,
                {"probe_pdf_content_read": lambda _path: False},
            )
        self._assert_explicit_failure(code, snapshot, mock_notify, "mount")

    def test_abort_6_folder_processing_loop_crash(self):
        with tempfile.TemporaryDirectory() as drive_dir:
            pdf_path = Path(drive_dir) / "sample.pdf"
            pdf_path.write_bytes(b"%PDF-1.4 sample")

            def _boom(_path):
                raise OSError("I/O error on FUSE mount")

            code, snapshot, mock_notify = self._run_sync_and_capture(
                drive_dir,
                {"probe_pdf_content_read": _boom},
            )
        self._assert_explicit_failure(code, snapshot, mock_notify, "process folder files")
        self.assertEqual(snapshot["stageKey"], "stage.process_folder_failed")

    def test_unhandled_unexpected_exception_in_sync_body(self):
        with tempfile.TemporaryDirectory() as drive_dir:
            def _boom(_zot, **_kwargs):
                raise ValueError("unexpected schema boom")

            code, snapshot, mock_notify = self._run_sync_and_capture(
                drive_dir,
                {"fetch_zotero_collections": _boom},
            )
        self._assert_explicit_failure(code, snapshot, mock_notify, "Unexpected")
        self.assertEqual(snapshot["stageKey"], "stage.unexpected_error")

    def test_sync_abort_error_and_derive_sync_outcome_contract(self):
        abort = zsync.SyncAbortError("falha de rede", stage="Rede")
        outcome = abort.to_outcome()
        self.assertEqual(outcome.terminal_state, "failed")
        self.assertEqual(outcome.exit_code, 1)
        self.assertEqual(outcome.stage, "Rede")
        self.assertEqual(outcome.error_message, "falha de rede")
        self.assertEqual(outcome.notification_urgency, "critical")

        ok_outcome = zsync.derive_sync_outcome({"errors": 0})
        self.assertEqual(ok_outcome.terminal_state, "completed")
        self.assertEqual(ok_outcome.exit_code, 0)
        self.assertEqual(ok_outcome.notification_urgency, "normal")

        err_outcome = zsync.derive_sync_outcome({"errors": 2, "last_error": "arquivo corrompido"})
        self.assertEqual(err_outcome.terminal_state, "failed")
        self.assertEqual(err_outcome.exit_code, 1)
        self.assertEqual(err_outcome.error_message, "arquivo corrompido")
        self.assertEqual(err_outcome.notification_urgency, "critical")


if __name__ == "__main__":
    unittest.main()
