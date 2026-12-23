import contextlib
import http.server
import io
import json
import re
import shlex
import socket
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

import zotero_sync_webdav as zsync


MUTATING_SUBCOMMANDS = [
    ("remove-duplicatas", []),
    ("obsidian-mirror", []),
    ("obsidian-setup", ["--bundle", "/tmp/fake-bundle"]),
    ("obsidian-export", ["--out", "/tmp/fake-out"]),
    ("obsidian-apply", ["--bundle", "/tmp/fake-bundle"]),
    ("recover-orphans", []),
    ("reparar-titulos", []),
]


class AgentsMdExamplesTests(unittest.TestCase):
    def test_every_documented_cli_command_in_agents_md_parses_cleanly(self):
        agents_md = (Path(__file__).resolve().parent.parent / "AGENTS.md").read_text(
            encoding="utf-8"
        )
        parser = zsync.build_cli_parser()
        commands_found = []

        for block in re.findall(r"```bash\n(.*?)```", agents_md, flags=re.DOTALL):
            for raw_line in block.splitlines():
                line = raw_line.strip()
                if not line or line.startswith("#"):
                    continue
                tokens = shlex.split(line)
                if len(tokens) >= 2 and tokens[0] in ("python", "python3") and tokens[1] == "zotero_sync_webdav.py":
                    argv = tokens[2:]
                    commands_found.append(line)
                    try:
                        parser.parse_args(argv)
                    except SystemExit as exc:
                        self.fail(f"Documented AGENTS.md command failed to parse: {line!r} (exit={exc.code})")

        self.assertGreaterEqual(len(commands_found), 7)
        self.assertTrue(any("obsidian-setup" in cmd for cmd in commands_found))
        self.assertTrue(any("plugin-ping" in cmd for cmd in commands_found))


class MutatingSubcommandContractTests(unittest.TestCase):
    def test_all_six_mutating_subcommands_share_dry_run_apply_contract(self):
        parser = zsync.build_cli_parser()

        for subcommand, extra_args in MUTATING_SUBCOMMANDS:
            with self.subTest(subcommand=subcommand, mode="default"):
                args = parser.parse_args([subcommand, *extra_args])
                self.assertEqual(args.command, subcommand)
                self.assertFalse(args.dry_run)
                self.assertFalse(args.apply)
                self.assertTrue(zsync.resolve_cli_dry_run(args))

            with self.subTest(subcommand=subcommand, mode="dry-run"):
                args = parser.parse_args([subcommand, *extra_args, "--dry-run"])
                self.assertTrue(args.dry_run)
                self.assertFalse(args.apply)
                self.assertTrue(zsync.resolve_cli_dry_run(args))

            with self.subTest(subcommand=subcommand, mode="apply"):
                args = parser.parse_args([subcommand, *extra_args, "--apply"])
                self.assertFalse(args.dry_run)
                self.assertTrue(args.apply)
                self.assertFalse(zsync.resolve_cli_dry_run(args))

            with self.subTest(subcommand=subcommand, mode="conflicting"):
                stderr_buf = io.StringIO()
                with contextlib.redirect_stderr(stderr_buf):
                    with self.assertRaises(SystemExit) as cm:
                        parser.parse_args([subcommand, *extra_args, "--dry-run", "--apply"])
                self.assertNotEqual(cm.exception.code, 0)

    def test_obsidian_setup_and_apply_default_target_to_auto(self):
        parser = zsync.build_cli_parser()
        setup_args = parser.parse_args(["obsidian-setup", "--bundle", "/tmp/bundle"])
        apply_args = parser.parse_args(["obsidian-apply", "--bundle", "/tmp/bundle"])
        self.assertEqual(setup_args.target, "auto")
        self.assertEqual(apply_args.target, "auto")

    def test_remove_duplicatas_executar_alias_warns_and_executes(self):
        parser = zsync.build_cli_parser()
        stderr_buf = io.StringIO()
        with contextlib.redirect_stderr(stderr_buf):
            with self.assertRaises(SystemExit) as cm:
                parser.parse_args(["remove-duplicatas", "--dry-run", "--executar"])
        self.assertNotEqual(cm.exception.code, 0)

        with mock.patch.object(zsync, "run_duplicate_cleanup_mode") as cleanup_mock:
            with self.assertLogs(level="WARNING") as logs:
                zsync.main(["remove-duplicatas", "--executar"])
        cleanup_mock.assert_called_once_with(execute=True)
        self.assertTrue(any("--executar" in msg and "--apply" in msg for msg in logs.output))

    def test_remove_duplicatas_default_and_apply_dispatch(self):
        with mock.patch.object(zsync, "run_duplicate_cleanup_mode") as cleanup_mock:
            zsync.main(["remove-duplicatas"])
        cleanup_mock.assert_called_once_with(execute=False)

        with mock.patch.object(zsync, "run_duplicate_cleanup_mode") as cleanup_mock:
            zsync.main(["remove-duplicatas", "--apply"])
        cleanup_mock.assert_called_once_with(execute=True)

    def test_recover_orphans_defaults_to_dry_run_and_prints_apply_reminder(self):
        with mock.patch.object(zsync, "run_recover_orphans_mode") as recover_mock:
            zsync.main(["recover-orphans"])
        recover_mock.assert_called_once_with(dry_run=True)

        with mock.patch.object(zsync, "run_recover_orphans_mode") as recover_mock:
            zsync.main(["recover-orphans", "--apply"])
        recover_mock.assert_called_once_with(dry_run=False)

    def test_reparar_titulos_defaults_to_dry_run_and_dispatches_apply(self):
        with mock.patch.object(zsync, "run_repair_titles_mode", return_value=0) as repair_mock:
            rc = zsync.main(["reparar-titulos"])
        self.assertEqual(rc, 0)
        repair_mock.assert_called_once_with(dry_run=True)

        with mock.patch.object(zsync, "run_repair_titles_mode", return_value=0) as repair_mock:
            rc = zsync.main(["reparar-titulos", "--apply"])
        self.assertEqual(rc, 0)
        repair_mock.assert_called_once_with(dry_run=False)

        out = io.StringIO()
        with mock.patch.object(zsync, "check_environment_requirements"), \
                mock.patch.object(zsync, "connect_zotero_client", return_value=object()), \
                mock.patch.object(zsync, "collect_all_attachments", return_value=([], {}, {})), \
                mock.patch.object(zsync, "fetch_zotero_collections", return_value=[]), \
                mock.patch.object(zsync, "build_collection_path_model", return_value=({}, {}, {})), \
                mock.patch.object(zsync, "collect_all_bibliographic_items", return_value=[]), \
                mock.patch.object(zsync, "build_item_by_key", return_value={}), \
                mock.patch.object(zsync, "materialize_zotero_attachments_to_drive") as materialize, \
                contextlib.redirect_stdout(out):
            zsync.run_recover_orphans_mode(dry_run=True)
        materialize.assert_not_called()
        self.assertIn("--apply", out.getvalue())

    def test_obsidian_export_defaults_to_dry_run_without_writing_and_writes_with_apply(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            app_dir = base / "app"
            vault_dir = base / "vault"
            out_dir = base / "bundle_out"
            (vault_dir / ".obsidian").mkdir(parents=True)
            (vault_dir / ".obsidian" / "app.json").write_text("{}", encoding="utf-8")
            app_dir.mkdir(parents=True)
            (app_dir / "obsidian.json").write_text(
                json.dumps({"vaults": {"VAULT1": {"path": str(vault_dir)}}}),
                encoding="utf-8",
            )

            dry_out = io.StringIO()
            with contextlib.redirect_stdout(dry_out):
                zsync.main([
                    "obsidian-export",
                    "--source", "deb",
                    "--app-dir", str(app_dir),
                    "--out", str(out_dir),
                ])
            self.assertFalse(out_dir.exists())
            self.assertIn("--apply", dry_out.getvalue())

            zsync.main([
                "obsidian-export",
                "--source", "deb",
                "--app-dir", str(app_dir),
                "--out", str(out_dir),
                "--apply",
            ])
            self.assertTrue((out_dir / "manifest.json").is_file())

    def test_obsidian_apply_defaults_to_dry_run_without_writing_and_writes_with_apply(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            app_dir = base / "app"
            allowed_root = base / "allowed"
            target_vault = allowed_root / "myvault"
            bundle = base / "bundle"
            for d in (
                app_dir,
                target_vault,
                bundle / "app",
                bundle / "vaults" / "a1b2c3d4e5f60789" / ".obsidian",
            ):
                d.mkdir(parents=True)
            (bundle / "vaults" / "a1b2c3d4e5f60789" / ".obsidian" / "app.json").write_text(
                '{"theme":"dark"}', encoding="utf-8"
            )
            (bundle / "app" / "obsidian.json").write_text(
                json.dumps(
                    {
                        "vaults": {
                            "a1b2c3d4e5f60789": {
                                "path": "/expected_old/myvault",
                                "ts": 1700000000000,
                            }
                        }
                    }
                ),
                encoding="utf-8",
            )

            dry_out = io.StringIO()
            with contextlib.redirect_stdout(dry_out):
                zsync.main([
                    "obsidian-apply",
                    "--app-dir", str(app_dir),
                    "--bundle", str(bundle),
                    "--map", f"/expected_old={allowed_root}",
                ])
            self.assertFalse((target_vault / ".obsidian" / "app.json").exists())
            self.assertIn("--apply", dry_out.getvalue())

            zsync.main([
                "obsidian-apply",
                "--app-dir", str(app_dir),
                "--bundle", str(bundle),
                "--map", f"/expected_old={allowed_root}",
                "--apply",
            ])
            self.assertTrue((target_vault / ".obsidian" / "app.json").is_file())


class PluginPingAndErrorCatalogTests(unittest.TestCase):
    def _start_ping_server(self, status_code: int, body: dict):
        received_headers = []

        class PingHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                received_headers.append({k.lower(): v for k, v in self.headers.items()})
                payload = json.dumps(body).encode("utf-8")
                self.send_response(status_code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, format, *args):
                pass

        server = http.server.HTTPServer(("127.0.0.1", 0), PingHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        return server, thread, received_headers

    def test_plugin_ping_http_200_sends_token_and_never_prints_secret(self):
        server, thread, received = self._start_ping_server(
            200, {"ok": True, "plugin": "zotero-sync-recognizer"}
        )
        try:
            port = server.server_address[1]
            with tempfile.TemporaryDirectory() as tmp:
                token_path = Path(tmp) / "plugin_auth_token"
                secret_token = "super-secret-token-value-1234567890"
                token_path.write_text(secret_token + "\n", encoding="utf-8")
                url = f"http://127.0.0.1:{port}/zoteroSyncRecognize/ping"
                out = io.StringIO()
                with mock.patch.object(zsync, "PLUGIN_AUTH_TOKEN_FILE", token_path), \
                        mock.patch.object(zsync, "ZOTERO_DESKTOP_RECOGNIZER_PING_URL", url), \
                        contextlib.redirect_stdout(out):
                    rc = zsync.main(["plugin-ping"])
            self.assertEqual(rc, 0)
            self.assertEqual(len(received), 1)
            self.assertEqual(received[0].get("x-zotero-sync-token"), secret_token)
            output = out.getvalue()
            self.assertIn("HTTP 200", output)
            self.assertNotIn(secret_token, output)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_plugin_ping_http_401_reports_auth_failure_and_never_prints_secret(self):
        server, thread, received = self._start_ping_server(
            401, {"error": "Unauthorized"}
        )
        try:
            port = server.server_address[1]
            with tempfile.TemporaryDirectory() as tmp:
                token_path = Path(tmp) / "plugin_auth_token"
                secret_token = "another-secret-token-9876543210"
                token_path.write_text(secret_token + "\n", encoding="utf-8")
                url = f"http://127.0.0.1:{port}/zoteroSyncRecognize/ping"
                out = io.StringIO()
                with mock.patch.object(zsync, "PLUGIN_AUTH_TOKEN_FILE", token_path), \
                        mock.patch.object(zsync, "ZOTERO_DESKTOP_RECOGNIZER_PING_URL", url), \
                        contextlib.redirect_stdout(out):
                    rc = zsync.main(["plugin-ping"])
            self.assertEqual(rc, 1)
            self.assertEqual(received[0].get("x-zotero-sync-token"), secret_token)
            output = out.getvalue()
            self.assertIn("HTTP 401", output)
            self.assertNotIn(secret_token, output)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_plugin_ping_connection_failure_reports_clear_status(self):
        # Bind an ephemeral port and close it immediately to guarantee connection refused.
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.bind(("127.0.0.1", 0))
        unused_port = sock.getsockname()[1]
        sock.close()

        with tempfile.TemporaryDirectory() as tmp:
            token_path = Path(tmp) / "plugin_auth_token"
            secret_token = "connection-failure-secret-token-abc"
            token_path.write_text(secret_token + "\n", encoding="utf-8")
            url = f"http://127.0.0.1:{unused_port}/zoteroSyncRecognize/ping"
            out = io.StringIO()
            with mock.patch.object(zsync, "PLUGIN_AUTH_TOKEN_FILE", token_path), \
                    mock.patch.object(zsync, "ZOTERO_DESKTOP_RECOGNIZER_PING_URL", url), \
                    contextlib.redirect_stdout(out):
                rc = zsync.main(["plugin-ping"])
        self.assertEqual(rc, 1)
        output = out.getvalue()
        self.assertIn("Não foi possível conectar", output)
        self.assertNotIn(secret_token, output)

    def test_error_catalog_zsw_desk_001_references_plugin_ping(self):
        action = zsync.ERROR_CATALOG["ZSW-DESK-001"]["action"]
        self.assertIn("plugin-ping", action)
        self.assertNotIn("http://127.0.0.1:23119/zoteroSyncRecognize/ping", action)

    def test_confirm_bulk_drive_delete_flag_parses_and_dispatches(self):
        parser = zsync.build_cli_parser()
        self.assertFalse(parser.parse_args([]).confirm_bulk_drive_delete)
        self.assertFalse(parser.parse_args(["sync"]).confirm_bulk_drive_delete)
        self.assertTrue(parser.parse_args(["--confirm-bulk-drive-delete"]).confirm_bulk_drive_delete)
        self.assertTrue(parser.parse_args(["sync", "--confirm-bulk-drive-delete"]).confirm_bulk_drive_delete)
        self.assertTrue(parser.parse_args(["--confirm-bulk-drive-delete", "sync"]).confirm_bulk_drive_delete)

        with mock.patch.object(zsync, "configure_runtime_logging"), \
                mock.patch.object(zsync, "run_sync_mode") as mock_sync:
            zsync.main(["sync"])
        mock_sync.assert_called_once_with(allow_bulk_drive_delete=False)

        with mock.patch.object(zsync, "configure_runtime_logging"), \
                mock.patch.object(zsync, "run_sync_mode") as mock_sync:
            zsync.main(["sync", "--confirm-bulk-drive-delete"])
        mock_sync.assert_called_once_with(allow_bulk_drive_delete=True)


if __name__ == "__main__":
    unittest.main()
