import unittest
from unittest.mock import call, patch

import zotero_sync_webdav as zsync


class ZoteroWatchModeTests(unittest.TestCase):
    """Regression coverage for the immediate Zotero-open watcher mode."""

    def test_first_open_sync_progress_notification_mentions_detected_open_zotero(self):
        progress_body = zsync.build_first_open_sync_notification_body()

        self.assertEqual(zsync.SYNC_PROGRESS_NOTIFICATION_SUMMARY, "Sync em andamento")
        self.assertEqual(
            progress_body,
            "Zotero aberto detectado. Primeira sync iniciada.",
        )

        with patch.object(zsync, "send_desktop_notification") as mock_notify:
            zsync.send_sync_progress_notification(progress_body)

        mock_notify.assert_called_once_with(
            "Sync em andamento",
            "Zotero aberto detectado. Primeira sync iniciada.",
            icon="zotero",
        )

    def test_zotero_process_detection_ignores_headless_and_child_processes(self):
        self.assertFalse(zsync.is_zotero_desktop_process(
            "/home/lucas/Apps/zotero-beta/zotero-bin -app app.ini --headless"
        ))
        self.assertFalse(zsync.is_zotero_desktop_process(
            "/home/lucas/Apps/zotero-beta/zotero-bin -contentproc -parentPid 9930"
        ))
        self.assertFalse(zsync.is_zotero_desktop_process(
            "python3 zotero_sync_webdav.py watch-zotero"
        ))
        self.assertTrue(zsync.is_zotero_desktop_process(
            "/home/lucas/Apps/zotero-beta/zotero-bin -app app.ini"
        ))

    def test_run_open_zotero_sync_loop_only_notifies_on_first_iteration_and_stops_when_zotero_closes(self):
        with patch.object(
            zsync,
            "is_zotero_running",
            side_effect=[True, True, True, False],
        ) as mock_is_running:
            with patch.object(zsync, "run_sync_mode") as mock_run_sync_mode:
                with patch("time.sleep") as mock_sleep:
                    zsync.run_open_zotero_sync_loop(11)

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
        mock_sleep.assert_called_once_with(11)

    def test_loop_survives_a_busy_lock_and_keeps_the_first_cycle_notifications(self):
        with patch.object(zsync, "is_zotero_running", side_effect=[True, True, True, True, False]):
            with patch.object(
                zsync, "run_sync_mode", side_effect=[zsync.SyncLockBusy(), None]
            ) as mock_run_sync_mode:
                with patch("time.sleep") as mock_sleep:
                    zsync.run_open_zotero_sync_loop(7)

        first_policy = mock_run_sync_mode.call_args_list[0].kwargs["notification_policy"]
        retry_policy = mock_run_sync_mode.call_args_list[1].kwargs["notification_policy"]
        self.assertTrue(first_policy["announce_start"])
        self.assertTrue(retry_policy["announce_start"], "a notificação do primeiro ciclo não foi consumida")
        self.assertEqual(mock_sleep.call_count, 2)

    def test_loop_survives_fatal_sync_abort_keeps_first_cycle_and_logs_zsw_sys_003(self):
        with patch.object(zsync, "is_zotero_running", side_effect=[True, True, True, True, False]):
            with patch.object(
                zsync, "run_sync_mode", side_effect=[SystemExit(1), None]
            ) as mock_run_sync_mode:
                with patch.object(zsync, "log_event") as mock_log_event:
                    with patch("time.sleep") as mock_sleep:
                        zsync.run_open_zotero_sync_loop(9)

        first_policy = mock_run_sync_mode.call_args_list[0].kwargs["notification_policy"]
        retry_policy = mock_run_sync_mode.call_args_list[1].kwargs["notification_policy"]
        self.assertTrue(first_policy["announce_start"])
        self.assertTrue(first_policy["completion"])
        self.assertTrue(retry_policy["announce_start"])
        self.assertTrue(retry_policy["completion"])
        mock_log_event.assert_called_once_with(
            "ZSW-SYS-003",
            "Sync terminou com código %s; o watcher continua e tenta de novo em %ds.",
            1,
            9,
        )
        mock_sleep.assert_has_calls([call(9), call(9)])

    def test_busy_lock_is_still_a_systemexit_with_code_1_for_the_standalone_command(self):
        error = zsync.SyncLockBusy()
        self.assertIsInstance(error, SystemExit)
        self.assertEqual(error.code, 1)

    def test_busy_lock_does_not_announce_the_sync_start(self):
        with patch.object(zsync, "ensure_single_instance", side_effect=zsync.SyncLockBusy()):
            with patch.object(zsync, "send_sync_progress_notification") as mock_notify:
                with self.assertRaises(zsync.SyncLockBusy):
                    zsync.run_sync_mode(notification_policy={
                        "announce_start": True, "progress": True, "completion": True,
                    })
        mock_notify.assert_not_called()

    def test_run_zotero_open_watch_waits_for_open_then_starts_sync_loop_with_configured_interval(self):
        with patch.object(
            zsync,
            "is_zotero_running",
            side_effect=[False, False, True],
        ) as mock_is_running:
            with patch.object(
                zsync,
                "run_open_zotero_sync_loop",
                side_effect=SystemExit(0),
            ) as mock_run_loop:
                with patch("time.sleep") as mock_sleep:
                    with patch.dict(
                        "os.environ",
                        {
                            "ZOTERO_OPEN_WATCH_POLL_SECONDS": "4",
                            "ZOTERO_SYNC_INTERVAL_SECONDS": "19",
                        },
                        clear=False,
                    ):
                        with self.assertRaises(SystemExit) as raised:
                            zsync.run_zotero_open_watch()

        self.assertEqual(raised.exception.code, 0)
        self.assertEqual(mock_is_running.call_count, 3)
        mock_sleep.assert_has_calls([call(4), call(4)])
        mock_run_loop.assert_called_once_with(19)

    def test_setup_autostart_shell_includes_watch_service_unit_and_enablement(self):
        shell_script = zsync.SETUP_AUTOSTART_SHELL

        for snippet in [
            "zotero-sync-watch.service",
            "ExecStart=$launcher_path watch-zotero",
            "systemctl --user enable zotero-sync-watch.service",
        ]:
            with self.subTest(snippet=snippet):
                self.assertIn(snippet, shell_script)


if __name__ == "__main__":
    unittest.main()
