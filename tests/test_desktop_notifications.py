import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import call, patch

import zotero_sync_webdav as zsync


class DesktopNotificationTests(unittest.TestCase):
    """Verify desktop notifications choose the correct backend."""

    def test_falls_back_to_gdbus_when_notify_send_is_unavailable(self):
        summary = "Sync complete"
        body = "2 new PDFs ready"

        with patch.object(zsync.shutil, "which", side_effect=[None, "/usr/bin/gdbus"]) as mock_which:
            with patch.object(
                zsync.subprocess,
                "run",
                return_value=SimpleNamespace(returncode=0),
            ) as mock_run:
                sent = zsync.send_desktop_notification(summary, body, icon="zotero")

        self.assertTrue(sent)
        mock_which.assert_any_call("notify-send")
        mock_which.assert_any_call("gdbus")
        self.assertEqual(mock_which.call_count, 2)
        mock_run.assert_called_once_with(
            [
                "gdbus",
                "call",
                "--session",
                "--dest",
                "org.freedesktop.Notifications",
                "--object-path",
                "/org/freedesktop/Notifications",
                "--method",
                "org.freedesktop.Notifications.Notify",
                "Zotero Sync",
                "0",
                "zotero",
                summary,
                body,
                "[]",
                "{}",
                "5000",
            ],
            check=False,
        )

    def test_successful_notify_send_does_not_fall_back_to_gdbus(self):
        summary = "Sync complete"
        body = "2 new PDFs ready"

        with patch.object(zsync.shutil, "which", side_effect=["/usr/bin/notify-send"]) as mock_which:
            with patch.object(
                zsync.subprocess,
                "run",
                return_value=SimpleNamespace(returncode=0),
            ) as mock_run:
                sent = zsync.send_desktop_notification(summary, body, icon="zotero")

        self.assertTrue(sent)
        mock_which.assert_called_once_with("notify-send")
        mock_run.assert_called_once_with(
            ["notify-send", "-a", "Zotero Sync", "-i", "zotero", summary, body],
            check=False,
        )

    def test_completion_notification_runs_log_opener_after_popup_action(self):
        log_path = "/tmp/zotero_sync_test/.cache/zotero_sync_webdav/logs/zotero_sync_today.log"
        stats = {"added": 3, "skipped": 1, "errors": 0}

        with patch.object(
            zsync.shutil, "which", return_value="/usr/bin/dunstify"
        ) as mock_which:
            with patch.object(zsync.subprocess, "Popen") as mock_popen:
                with patch.object(zsync, "send_desktop_notification") as mock_notify:
                    zsync.send_completion_notification(stats, log_path)

        mock_which.assert_called_once_with("dunstify")
        mock_notify.assert_not_called()
        command = mock_popen.call_args.args[0]
        self.assertEqual(command[:3], ["/bin/sh", "-c", command[2]])
        self.assertEqual(command[4:9], [
            "/usr/bin/dunstify",
            "Zotero Sync",
            "text-x-log",
            "open-log",
            "Open log",
        ])
        self.assertEqual(command[-2:], ["xdg-open", log_path])
        self.assertIn("Click to open today's log.", command[10])

    def test_pending_queue_body_uses_singular_and_plural_wording(self):
        cases = [
            (
                "singular",
                1,
                "1 new PDF is queued. Open Zotero to sync it.",
            ),
            (
                "plural",
                2,
                "2 new PDFs are queued. Open Zotero to sync them.",
            ),
        ]

        for name, pending_count, expected in cases:
            with self.subTest(name=name):
                self.assertEqual(
                    zsync.build_pending_queue_notification_body(pending_count),
                    expected,
                )

    def test_first_open_sync_progress_notification_wording(self):
        progress_body = zsync.build_first_open_sync_notification_body()
        stage_body = "Etapa: Coletando anexos do Zotero."

        self.assertEqual(zsync.SYNC_PROGRESS_NOTIFICATION_SUMMARY, "Sync in progress")
        self.assertEqual(
            progress_body,
            "Open Zotero detected. Initial sync started.",
        )
        self.assertNotEqual(
            zsync.SYNC_PROGRESS_NOTIFICATION_SUMMARY,
            zsync.PENDING_QUEUE_NOTIFICATION_SUMMARY,
        )
        self.assertNotEqual(
            zsync.SYNC_PROGRESS_NOTIFICATION_SUMMARY,
            zsync.COMPLETION_NOTIFICATION_SUMMARY,
        )

        with patch.object(zsync, "send_desktop_notification") as mock_notify:
            zsync.send_sync_progress_notification(stage_body)

        mock_notify.assert_called_once_with(
            "Sync in progress",
            "Etapa: Coletando anexos do Zotero.",
            icon="zotero",
        )

    def test_finalize_execution_skips_completion_alert_when_notifications_are_disabled(self):
        stats = {
            "pending_desktop_imports": ["alpha.pdf"],
            "added": 1,
            "skipped": 2,
            "errors": 0,
        }

        with tempfile.TemporaryDirectory() as temp_dir:
            log_dir = Path(temp_dir) / "logs"
            log_path = log_dir / "zotero_sync_today.log"
            pending_log = log_dir / zsync.PENDING_IMPORTS_LOG_FILE_NAME
            pending_date = log_dir / ".last_pending_imports_log_date"
            status_file = Path(temp_dir) / "sync_status.json"
            log_dir.mkdir(parents=True, exist_ok=True)

            with (
                patch.object(zsync, "LOG_DIR", str(log_dir)),
                patch.object(zsync, "PENDING_IMPORTS_LOG_DATE_FILE", str(pending_date)),
                patch.object(zsync, "LOG_FILE_PATH", str(log_path)),
                patch.object(zsync, "SYNC_STATUS_FILE", str(status_file)),
                patch.object(zsync, "send_desktop_notification") as mock_notify,
                patch.object(zsync, "send_desktop_notification_action") as mock_action,
            ):
                zsync.finalize_execution(
                    stats,
                    "Resumo da sync",
                    notify_completion=False,
                )

            self.assertTrue(pending_log.is_file())
            self.assertIn("- alpha.pdf", pending_log.read_text(encoding="utf-8"))
            log_text = log_path.read_text(encoding="utf-8")
            self.assertIn("Resumo da sync", log_text)
            self.assertIn("--- Execution finished:", log_text)
            snapshot = json.loads(status_file.read_text(encoding="utf-8"))
            self.assertEqual(snapshot["state"], "completed")
            self.assertEqual(snapshot["counts"]["pendingImports"], 1)

        mock_notify.assert_not_called()
        mock_action.assert_not_called()

    def test_has_noteworthy_sync_activity_classifies_idle_and_active_runs(self):
        idle_stats = {
            "added": 0,
            "skipped": 42,
            "processed": 42,
            "errors": 0,
            "updated_content": 0,
            "renamed_webdav": 0,
            "renamed_local": 0,
            "downloaded_zotero": 0,
            "materialized_drive": 0,
            "pending": 0,
            "pending_desktop_imports": [],
            "review_tags_applied": 0,
            "blocked_duplicate_risk": 0,
            "auto_duplicate_cleanup_skipped": 0,
        }
        self.assertFalse(zsync.has_noteworthy_sync_activity(idle_stats))

        active_cases = [
            ("added", {"added": 1}),
            ("updated_content", {"updated_content": 1}),
            ("renamed_webdav", {"renamed_webdav": 1}),
            ("renamed_local", {"renamed_local": 1}),
            ("downloaded_zotero", {"downloaded_zotero": 1}),
            ("materialized_drive", {"materialized_drive": 1}),
            ("pending_desktop_imports", {"pending_desktop_imports": ["new.pdf"]}),
            ("pending", {"pending": 1}),
            ("review_tags_applied", {"review_tags_applied": 1}),
            ("blocked_duplicate_risk", {"blocked_duplicate_risk": 1}),
            ("auto_duplicate_cleanup_skipped", {"auto_duplicate_cleanup_skipped": 1}),
            ("errors", {"errors": 1}),
        ]
        for name, override in active_cases:
            with self.subTest(case=name):
                stats = dict(idle_stats)
                stats.update(override)
                self.assertTrue(zsync.has_noteworthy_sync_activity(stats))

        failed_outcome = zsync.SyncOutcome(
            terminal_state="failed",
            exit_code=1,
            stage="Falha",
            error_message="boom",
            notification_urgency="critical",
        )
        self.assertTrue(
            zsync.has_noteworthy_sync_activity(idle_stats, outcome=failed_outcome)
        )

    def test_finalize_execution_suppresses_toast_on_idle_run_but_writes_log_and_status(self):
        stats = {
            "added": 0,
            "skipped": 15,
            "processed": 15,
            "errors": 0,
            "pending_desktop_imports": [],
        }

        with tempfile.TemporaryDirectory() as temp_dir:
            log_dir = Path(temp_dir) / "logs"
            log_path = log_dir / "zotero_sync_today.log"
            pending_date = log_dir / ".last_pending_imports_log_date"
            status_file = Path(temp_dir) / "sync_status.json"
            log_dir.mkdir(parents=True, exist_ok=True)

            with (
                patch.object(zsync, "LOG_DIR", str(log_dir)),
                patch.object(zsync, "PENDING_IMPORTS_LOG_DATE_FILE", str(pending_date)),
                patch.object(zsync, "LOG_FILE_PATH", str(log_path)),
                patch.object(zsync, "SYNC_STATUS_FILE", str(status_file)),
                patch.object(zsync, "send_desktop_notification") as mock_notify,
                patch.object(zsync, "send_desktop_notification_action") as mock_action,
            ):
                outcome = zsync.finalize_execution(
                    stats,
                    "Resumo ocioso",
                    notify_completion=True,
                )

            self.assertEqual(outcome.terminal_state, "completed")
            self.assertIn("Resumo ocioso", log_path.read_text(encoding="utf-8"))
            snapshot = json.loads(status_file.read_text(encoding="utf-8"))
            self.assertEqual(snapshot["state"], "completed")
            self.assertEqual(snapshot["counts"]["existing"], 15)

        mock_notify.assert_not_called()
        mock_action.assert_not_called()

    def test_finalize_execution_sends_toast_on_idle_run_when_notify_when_idle_is_enabled(self):
        stats = {"added": 0, "skipped": 5, "errors": 0}

        with tempfile.TemporaryDirectory() as temp_dir:
            log_dir = Path(temp_dir) / "logs"
            pending_date = log_dir / ".last_pending_imports_log_date"
            status_file = Path(temp_dir) / "sync_status.json"

            with (
                patch.object(zsync, "LOG_DIR", str(log_dir)),
                patch.object(zsync, "PENDING_IMPORTS_LOG_DATE_FILE", str(pending_date)),
                patch.object(zsync, "LOG_FILE_PATH", None),
                patch.object(zsync, "SYNC_STATUS_FILE", str(status_file)),
                patch.object(zsync, "send_desktop_notification") as mock_notify,
            ):
                zsync.finalize_execution(
                    stats,
                    "Resumo ocioso",
                    notify_completion=True,
                    notify_when_idle=True,
                )

        mock_notify.assert_called_once_with(
            zsync.COMPLETION_NOTIFICATION_SUMMARY,
            "Added: 0 • Existing: 5",
            icon="text-x-log",
            desktop_hint=None,
            urgency="normal",
        )

    def test_finalize_execution_with_pending_desktop_imports_emits_single_consolidated_toast(self):
        stats = {
            "added": 0,
            "skipped": 4,
            "errors": 0,
            "pending_desktop_imports": ["alpha.pdf", "beta.pdf"],
        }

        with tempfile.TemporaryDirectory() as temp_dir:
            log_dir = Path(temp_dir) / "logs"
            pending_log = log_dir / zsync.PENDING_IMPORTS_LOG_FILE_NAME
            pending_date = log_dir / ".last_pending_imports_log_date"
            status_file = Path(temp_dir) / "sync_status.json"

            with (
                patch.object(zsync, "LOG_DIR", str(log_dir)),
                patch.object(zsync, "PENDING_IMPORTS_LOG_DATE_FILE", str(pending_date)),
                patch.object(zsync, "LOG_FILE_PATH", None),
                patch.object(zsync, "SYNC_STATUS_FILE", str(status_file)),
                patch.object(zsync, "send_desktop_notification") as mock_notify,
                patch.object(zsync, "send_desktop_notification_action") as mock_action,
            ):
                zsync.finalize_execution(stats, "Resumo com fila", notify_completion=True)

            self.assertTrue(pending_log.is_file())
            pending_text = pending_log.read_text(encoding="utf-8")
            self.assertIn("- alpha.pdf", pending_text)
            self.assertIn("- beta.pdf", pending_text)

        mock_action.assert_not_called()
        mock_notify.assert_called_once_with(
            zsync.COMPLETION_NOTIFICATION_SUMMARY,
            (
                "Added: 0 • Existing: 4 • Queue: 2\n"
                "2 new PDFs are queued. Open Zotero to sync them."
            ),
            icon="text-x-log",
            desktop_hint=None,
            urgency="normal",
        )

    def test_build_completion_notification_body_includes_pending_queue_guidance(self):
        singular = zsync.build_completion_notification_body(
            {"added": 1, "skipped": 2, "errors": 0, "pending_desktop_imports": ["a.pdf"]},
            "/tmp/today.log",
        )
        self.assertIn("Queue: 1", singular)
        self.assertIn("1 new PDF is queued. Open Zotero to sync it.", singular)
        self.assertIn("Click to open today's log.", singular)

        plural = zsync.build_completion_notification_body(
            {"added": 0, "skipped": 2, "errors": 0, "pending_desktop_imports": ["a.pdf", "b.pdf"]},
            None,
        )
        self.assertIn("Queue: 2", plural)
        self.assertIn("2 new PDFs are queued. Open Zotero to sync them.", plural)

    def test_build_completion_notification_body_includes_no_ocr_review_and_drive_shortcuts(self):
        without_shortcuts = zsync.build_completion_notification_body(
            {"added": 1, "skipped": 2, "errors": 0, "no_ocr_pdfs": 3},
            None,
        )
        self.assertIn("PDFs without OCR: 3.", without_shortcuts)
        self.assertIn("Review no-OCR", without_shortcuts)
        self.assertIn(zsync.NO_OCR_TAG, without_shortcuts)
        self.assertNotIn("Drive's 'OCR'", without_shortcuts)

        one_shortcut = zsync.build_completion_notification_body(
            {"added": 0, "skipped": 2, "errors": 0, "no_ocr_pdfs": 1, "no_ocr_shortcuts_total": 1},
            None,
        )
        self.assertIn("1 shortcut available in Drive's 'OCR' folder.", one_shortcut)

        many_shortcuts = zsync.build_completion_notification_body(
            {"added": 0, "skipped": 2, "errors": 0, "no_ocr_pdfs": 4, "no_ocr_shortcuts_total": 4},
            "/tmp/today.log",
        )
        self.assertIn("PDFs without OCR: 4.", many_shortcuts)
        self.assertIn("4 shortcuts available in Drive's 'OCR' folder.", many_shortcuts)
        self.assertIn("Click to open today's log.", many_shortcuts)

        try:
            zsync.i18n.set_lang("pt")
            pt_body = zsync.build_completion_notification_body(
                {"added": 0, "skipped": 2, "errors": 0, "no_ocr_pdfs": 4, "no_ocr_shortcuts_total": 4},
                "/tmp/today.log",
            )
        finally:
            zsync.i18n.set_lang(None)
        self.assertIn("PDFs sem OCR: 4.", pt_body)
        self.assertIn("Revisar sem OCR", pt_body)
        self.assertIn("4 atalhos disponíveis na pasta 'OCR' do Drive.", pt_body)

    def test_run_open_zotero_sync_loop_only_notifies_on_first_loop_when_zotero_starts_open(self):
        with patch.object(
            zsync,
            "is_zotero_running",
            side_effect=[True, True, True, False],
        ) as mock_is_running:
            with patch.object(zsync, "run_sync_mode") as mock_run_sync_mode:
                with patch("time.sleep") as mock_sleep:
                    zsync.run_open_zotero_sync_loop(7)

        mock_run_sync_mode.assert_has_calls(
            [
                call(
                    notification_policy={
                        "announce_start": True,
                        "progress": True,
                        "completion": True,
                    }
                ),
                call(
                    notification_policy={
                        "announce_start": False,
                        "progress": False,
                        "completion": False,
                    }
                ),
            ]
        )
        self.assertEqual(mock_run_sync_mode.call_count, 2)
        self.assertEqual(mock_is_running.call_count, 4)
        mock_sleep.assert_called_once_with(7)

    def test_send_completion_notification_uses_sync_concluido_summary(self):
        stats = {"added": 3, "skipped": 1, "errors": 0}

        self.assertEqual(zsync.COMPLETION_NOTIFICATION_SUMMARY, "Sync completed")
        self.assertEqual(zsync.FAILURE_NOTIFICATION_SUMMARY, "Sync failed")
        self.assertNotEqual(
            zsync.COMPLETION_NOTIFICATION_SUMMARY,
            zsync.PENDING_QUEUE_NOTIFICATION_SUMMARY,
        )
        self.assertNotEqual(
            zsync.FAILURE_NOTIFICATION_SUMMARY,
            zsync.COMPLETION_NOTIFICATION_SUMMARY,
        )

        with patch.object(zsync, "send_desktop_notification") as mock_notify:
            zsync.send_completion_notification(stats, None)

        mock_notify.assert_called_once_with(
            "Sync completed",
            "Added: 3 • Existing: 1",
            icon="text-x-log",
            desktop_hint=None,
            urgency="normal",
        )

    def test_send_completion_notification_uses_failure_summary_and_critical_urgency_on_errors(self):
        stats = {
            "added": 3,
            "skipped": 1,
            "errors": 2,
            "last_error": "Mount WebDAV indisponível",
        }

        with patch.object(zsync, "send_desktop_notification") as mock_notify:
            zsync.send_completion_notification(stats, None)

        mock_notify.assert_called_once_with(
            zsync.FAILURE_NOTIFICATION_SUMMARY,
            "Added: 3 • Existing: 1 • Errors: 2\nError: Mount WebDAV indisponível",
            icon="text-x-log",
            desktop_hint=None,
            urgency="critical",
        )

    def test_send_completion_notification_uses_critical_action_for_failed_outcome_with_log(self):
        log_path = "/tmp/zotero_sync_today.log"
        stats = {"added": 0, "skipped": 0, "errors": 1, "last_error": "API timeout"}
        outcome = zsync.SyncOutcome(
            terminal_state="failed",
            exit_code=1,
            stage="Falha ao conectar à Zotero API",
            error_message="API timeout",
            notification_urgency="critical",
        )

        with patch.object(zsync.shutil, "which", return_value="/usr/bin/dunstify"):
            with patch.object(zsync.subprocess, "Popen") as mock_popen:
                with patch.object(zsync, "send_desktop_notification") as mock_notify:
                    zsync.send_completion_notification(stats, log_path, outcome=outcome)

        mock_notify.assert_not_called()
        command = mock_popen.call_args.args[0]
        self.assertEqual(command[9], zsync.FAILURE_NOTIFICATION_SUMMARY)
        self.assertIn("Error: API timeout", command[10])
        self.assertIn("Click to open today's log.", command[10])
        self.assertEqual(command[11], "critical")
        self.assertEqual(command[-2:], ["xdg-open", log_path])

    def test_send_desktop_notification_passes_urgency_to_notify_send_and_gdbus(self):
        with patch.object(zsync.shutil, "which", side_effect=["/usr/bin/notify-send"]):
            with patch.object(
                zsync.subprocess,
                "run",
                return_value=SimpleNamespace(returncode=0),
            ) as mock_run:
                sent = zsync.send_desktop_notification(
                    "Sync falhou",
                    "Erro: falha crítica",
                    icon="text-x-log",
                    urgency="critical",
                )

        self.assertTrue(sent)
        mock_run.assert_called_once_with(
            [
                "notify-send",
                "-a",
                "Zotero Sync",
                "-i",
                "text-x-log",
                "-u",
                "critical",
                "Sync falhou",
                "Erro: falha crítica",
            ],
            check=False,
        )

        for level, expected_byte in (("low", 0), ("normal", 1), ("critical", 2)):
            with self.subTest(urgency=level):
                with patch.object(zsync.shutil, "which", side_effect=[None, "/usr/bin/gdbus"]):
                    with patch.object(
                        zsync.subprocess,
                        "run",
                        return_value=SimpleNamespace(returncode=0),
                    ) as mock_run:
                        sent = zsync.send_desktop_notification(
                            "Sync falhou",
                            "Erro: falha crítica",
                            icon="text-x-log",
                            urgency=level,
                        )
                self.assertTrue(sent)
                self.assertEqual(
                    mock_run.call_args.args[0][15],
                    f"{{'urgency': <byte {expected_byte}>}}",
                )

    def test_completion_notification_includes_drive_deleted_trash_count_and_recovery_note(self):
        singular_body = zsync.build_completion_notification_body(
            {"added": 0, "skipped": 10, "errors": 0, "drive_deleted_trashed_zotero": 1},
            "/tmp/today.log",
        )
        self.assertIn("Trash: 1", singular_body)
        self.assertIn("Moved to Zotero Trash: 1 item (recoverable in Zotero Trash).", singular_body)

        plural_body = zsync.build_completion_notification_body(
            {"added": 0, "skipped": 10, "errors": 0, "drive_deleted_trashed_zotero": 3},
            "/tmp/today.log",
        )
        self.assertIn("Trash: 3", plural_body)
        self.assertIn("Moved to Zotero Trash: 3 items (recoverable in Zotero Trash).", plural_body)

    def test_completion_notification_includes_safety_cap_blocked_guidance(self):
        body = zsync.build_completion_notification_body(
            {
                "added": 0,
                "skipped": 50,
                "errors": 0,
                "pending": 1,
                "drive_deleted_blocked_safety_cap": 25,
            },
            "/tmp/today.log",
        )
        self.assertIn("Blocked deletes: 25", body)
        self.assertIn("Pending: 1", body)
        self.assertIn("25 missing Drive PDFs were neither moved nor re-downloaded", body)
        self.assertIn("--confirm-bulk-drive-delete", body)
        self.assertTrue(
            zsync.has_noteworthy_sync_activity(
                {"added": 0, "skipped": 50, "errors": 0, "drive_deleted_blocked_safety_cap": 25}
            )
        )

    def test_completion_notification_decouples_duplicate_blocks_from_tagged_review(self):
        block_only_en_singular = zsync.build_completion_notification_body(
            {"added": 0, "skipped": 5, "errors": 0, "blocked_duplicate_risk": 1, "review_tags_applied": 0},
            "/tmp/today.log",
        )
        self.assertNotIn(zsync.REVIEW_DUPLICATE_TAG, block_only_en_singular)
        self.assertNotIn("Review duplicates:", block_only_en_singular)
        self.assertIn("Duplicate blocks: 1 copy-variant upload blocked.", block_only_en_singular)
        self.assertIn("daily log", block_only_en_singular)

        block_only_en_plural = zsync.build_completion_notification_body(
            {"added": 0, "skipped": 5, "errors": 0, "blocked_duplicate_risk": 2, "review_tags_applied": 0},
            "/tmp/today.log",
        )
        self.assertNotIn(zsync.REVIEW_DUPLICATE_TAG, block_only_en_plural)
        self.assertIn("Duplicate blocks: 2 copy-variant uploads blocked.", block_only_en_plural)
        self.assertIn("daily log", block_only_en_plural)

        mixed_en = zsync.build_completion_notification_body(
            {"added": 0, "skipped": 5, "errors": 0, "blocked_duplicate_risk": 2, "review_tags_applied": 1},
            "/tmp/today.log",
        )
        self.assertIn(f"Review duplicates: 1. Open Zotero and search for tag '{zsync.REVIEW_DUPLICATE_TAG}'.", mixed_en)
        self.assertIn("Duplicate blocks: 2 copy-variant uploads blocked.", mixed_en)
        self.assertIn("daily log", mixed_en)

        try:
            zsync.i18n.set_lang("pt")
            block_only_pt = zsync.build_completion_notification_body(
                {"added": 0, "skipped": 5, "errors": 0, "blocked_duplicate_risk": 2, "review_tags_applied": 0},
                "/tmp/today.log",
            )
            mixed_pt = zsync.build_completion_notification_body(
                {"added": 0, "skipped": 5, "errors": 0, "blocked_duplicate_risk": 1, "review_tags_applied": 2},
                "/tmp/today.log",
            )
        finally:
            zsync.i18n.set_lang(None)

        self.assertNotIn(zsync.REVIEW_DUPLICATE_TAG, block_only_pt)
        self.assertNotIn("Revisar duplicatas:", block_only_pt)
        self.assertIn("Bloqueios de duplicata: 2 envios de cópia bloqueados.", block_only_pt)
        self.assertIn("log diário", block_only_pt)

        self.assertIn(f"Revisar duplicatas: 2. Abra o Zotero e pesquise a tag '{zsync.REVIEW_DUPLICATE_TAG}'.", mixed_pt)
        self.assertIn("Bloqueios de duplicata: 1 envio de cópia bloqueado.", mixed_pt)
        self.assertIn("log diário", mixed_pt)

    def test_completion_notification_uses_notify_send_action_when_dunstify_absent_and_caches_probe(self):
        log_path = "/tmp/zotero_sync_test/.cache/zotero_sync_webdav/logs/zotero_sync_today.log"
        stats = {"added": 2, "skipped": 1, "errors": 0}
        zsync._notify_send_supports_actions.cache_clear()
        try:
            with (
                patch.object(
                    zsync.shutil,
                    "which",
                    side_effect=[None, "/usr/bin/notify-send", None, "/usr/bin/notify-send"],
                ) as mock_which,
                patch.object(
                    zsync.subprocess,
                    "run",
                    return_value=SimpleNamespace(
                        returncode=0,
                        stdout="  -A, --action=[NAME=]Text\n  -w, --wait\n",
                        stderr="",
                    ),
                ) as mock_run,
                patch.object(zsync.subprocess, "Popen") as mock_popen,
                patch.object(zsync, "send_desktop_notification") as mock_notify,
            ):
                zsync.send_completion_notification(stats, log_path)
                zsync.send_completion_notification(stats, log_path)
        finally:
            zsync._notify_send_supports_actions.cache_clear()

        mock_notify.assert_not_called()
        mock_run.assert_called_once_with(
            ["/usr/bin/notify-send", "--help"],
            capture_output=True,
            text=True,
            check=False,
            timeout=5,
        )
        self.assertEqual(
            mock_which.call_args_list,
            [call("dunstify"), call("notify-send"), call("dunstify"), call("notify-send")],
        )
        self.assertEqual(mock_popen.call_count, 2)
        command = mock_popen.call_args.args[0]
        self.assertEqual(command[:2], ["/bin/sh", "-c"])
        self.assertIn('-A "$4=$5"', command[2])
        self.assertIn("--wait", command[2])
        self.assertEqual(
            command[4:9],
            [
                "/usr/bin/notify-send",
                "Zotero Sync",
                "text-x-log",
                "open-log",
                "Open log",
            ],
        )
        self.assertIn("Click to open today's log.", command[10])
        self.assertEqual(command[-2:], ["xdg-open", log_path])

    def test_send_desktop_notification_action_returns_false_when_notify_send_lacks_flags_or_fails(self):
        cases = [
            (
                "missing_wait",
                SimpleNamespace(returncode=0, stdout="  -A, --action=[NAME=]Text\n", stderr=""),
                None,
            ),
            (
                "missing_action",
                SimpleNamespace(returncode=0, stdout="  -w, --wait\n", stderr=""),
                None,
            ),
            (
                "nonzero_exit",
                SimpleNamespace(returncode=1, stdout="--action --wait", stderr=""),
                None,
            ),
            (
                "os_error",
                None,
                OSError("exec failed"),
            ),
        ]

        for name, run_result, run_exc in cases:
            with self.subTest(case=name):
                zsync._notify_send_supports_actions.cache_clear()
                try:
                    run_kwargs = {"side_effect": run_exc} if run_exc else {"return_value": run_result}
                    with (
                        patch.object(zsync.shutil, "which", side_effect=[None, "/usr/bin/notify-send"]),
                        patch.object(zsync.subprocess, "run", **run_kwargs),
                        patch.object(zsync.subprocess, "Popen") as mock_popen,
                    ):
                        sent = zsync.send_desktop_notification_action(
                            "Sync completed",
                            "Added: 1 • Existing: 0",
                            "text-x-log",
                            "open-log",
                            "Open log",
                            ["xdg-open", "/tmp/today.log"],
                        )
                finally:
                    zsync._notify_send_supports_actions.cache_clear()

                self.assertFalse(sent)
                mock_popen.assert_not_called()

    def test_completion_notification_fallback_prints_home_shortened_log_path_en_and_pt(self):
        fake_home = "/home/tester"
        home_log = f"{fake_home}/.cache/zotero_sync_webdav/logs/zotero_sync_today.log"
        sibling_log = "/home/tester2/.cache/zotero_sync_webdav/logs/zotero_sync_today.log"
        stats = {"added": 1, "skipped": 2, "errors": 0, "blocked_duplicate_risk": 1}

        with patch.dict("os.environ", {"HOME": fake_home}):
            with (
                patch.object(zsync, "send_desktop_notification_action", return_value=False),
                patch.object(zsync, "send_desktop_notification") as mock_notify,
            ):
                zsync.send_completion_notification(stats, home_log)

            mock_notify.assert_called_once()
            en_body = mock_notify.call_args.args[1]
            self.assertNotIn("Click to open today's log.", en_body)
            self.assertIn(
                "Log: ~/.cache/zotero_sync_webdav/logs/zotero_sync_today.log",
                en_body,
            )

            sibling_body = zsync.build_completion_notification_body(
                stats,
                sibling_log,
                actionable=False,
            )
            self.assertIn(f"Log: {sibling_log}", sibling_body)

            no_log_body = zsync.build_completion_notification_body(
                stats,
                None,
                actionable=False,
            )
            self.assertNotIn("Log:", no_log_body)
            self.assertNotIn("Click to open today's log.", no_log_body)

            try:
                zsync.i18n.set_lang("pt")
                pt_body = zsync.build_completion_notification_body(
                    stats,
                    home_log,
                    actionable=False,
                )
            finally:
                zsync.i18n.set_lang(None)

            self.assertNotIn("Clique para abrir o log de hoje.", pt_body)
            self.assertIn(
                "Log: ~/.cache/zotero_sync_webdav/logs/zotero_sync_today.log",
                pt_body,
            )

if __name__ == "__main__":
    unittest.main()
