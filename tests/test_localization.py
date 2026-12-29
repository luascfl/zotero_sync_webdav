"""Tests for EN/PT JSON locale catalogs, CLI language resolution, aliases, and plugin toggle."""

from __future__ import annotations

import argparse
import io
import json
import os
import re
import shutil
import string
import subprocess
import tempfile
import textwrap
import unittest
import zipfile
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

import zotero_i18n as i18n
import zotero_storage_quota_audit as quota_audit
import zotero_sync_webdav as zsync

REPO_ROOT = Path(__file__).resolve().parent.parent
LOCALES_DIR = REPO_ROOT / "locales"
PLUGIN_DIR = REPO_ROOT / "zotero_sync_recognizer"
PLUGIN_LOCALES_DIR = PLUGIN_DIR / "locales"
PLUGIN_BOOTSTRAP_PATH = PLUGIN_DIR / "bootstrap.js"


def _extract_python_placeholders(template: str) -> set[str]:
    formatter = string.Formatter()
    return {
        field_name
        for _, field_name, _, _ in formatter.parse(template)
        if field_name is not None
    }


def _extract_js_placeholders(template: str) -> set[str]:
    return set(re.findall(r"\{([a-zA-Z0-9_]+)\}", template))


class LocaleCatalogParityTests(unittest.TestCase):
    """Ensure EN and PT locale catalogs stay in sync for keys and placeholders."""

    def test_python_locale_catalogs_have_identical_keys_and_placeholders(self):
        en = json.loads((LOCALES_DIR / "en.json").read_text(encoding="utf-8"))
        pt = json.loads((LOCALES_DIR / "pt-BR.json").read_text(encoding="utf-8"))

        self.assertEqual(set(en.keys()), set(pt.keys()))
        self.assertGreater(len(en), 100)

        for key in sorted(en.keys()):
            with self.subTest(key=key):
                self.assertIsInstance(en[key], str)
                self.assertIsInstance(pt[key], str)
                self.assertTrue(en[key].strip(), f"Empty en value for {key}")
                self.assertTrue(pt[key].strip(), f"Empty pt-BR value for {key}")
                self.assertEqual(
                    _extract_python_placeholders(en[key]),
                    _extract_python_placeholders(pt[key]),
                    f"Placeholder mismatch for key {key}",
                )

    def test_no_parenthetical_plural_hacks_in_python_locale_catalogs(self):
        hack_re = re.compile(r"\((s|ns|m)\)")
        for fname in ("en.json", "pt-BR.json"):
            catalog = json.loads((LOCALES_DIR / fname).read_text(encoding="utf-8"))
            offenders = [k for k, v in catalog.items() if hack_re.search(v)]
            self.assertEqual(offenders, [], f"Parenthetical plural hacks found in {fname}: {offenders}")

    def test_all_python_i18n_keys_exist_in_catalogs(self):
        en = json.loads((LOCALES_DIR / "en.json").read_text(encoding="utf-8"))
        t_pattern = re.compile(r'i18n\.t\(\s*["\']([^"\']+)["\']')
        tn_pattern = re.compile(r'i18n\.tn\(\s*["\']([^"\']+)["\']\s*,\s*["\']([^"\']+)["\']')
        missing: list[str] = []
        for path in (REPO_ROOT / "zotero_sync_webdav.py", REPO_ROOT / "zotero_storage_quota_audit.py"):
            source = path.read_text(encoding="utf-8")
            for key in t_pattern.findall(source):
                if key not in en:
                    missing.append(f"{path.name}: {key}")
            for one_key, many_key in tn_pattern.findall(source):
                if one_key not in en:
                    missing.append(f"{path.name}: {one_key}")
                if many_key not in en:
                    missing.append(f"{path.name}: {many_key}")
        self.assertEqual(missing, [])

    def test_all_emitted_status_keys_exist_in_plugin_catalogs(self):
        en_plugin = json.loads((PLUGIN_LOCALES_DIR / "en.json").read_text(encoding="utf-8"))
        pt_plugin = json.loads((PLUGIN_LOCALES_DIR / "pt-BR.json").read_text(encoding="utf-8"))
        source = (REPO_ROOT / "zotero_sync_webdav.py").read_text(encoding="utf-8")
        key_pattern = re.compile(r'(?:stage_key|label_key)\s*=\s*["\']([^"\']+)["\']')
        emitted_keys = set(key_pattern.findall(source)) | {"stage.completed", "stage.failed"}
        self.assertGreaterEqual(len(emitted_keys), 25)
        for key in sorted(emitted_keys):
            with self.subTest(key=key):
                self.assertIn(key, en_plugin)
                self.assertIn(key, pt_plugin)

    def test_plugin_locale_catalogs_have_identical_keys_and_placeholders(self):
        en = json.loads((PLUGIN_LOCALES_DIR / "en.json").read_text(encoding="utf-8"))
        pt = json.loads((PLUGIN_LOCALES_DIR / "pt-BR.json").read_text(encoding="utf-8"))

        self.assertEqual(set(en.keys()), set(pt.keys()))
        self.assertGreater(len(en), 40)

        for key in sorted(en.keys()):
            with self.subTest(key=key):
                self.assertIsInstance(en[key], str)
                self.assertIsInstance(pt[key], str)
                self.assertTrue(en[key].strip(), f"Empty en value for {key}")
                self.assertTrue(pt[key].strip(), f"Empty pt-BR value for {key}")
                self.assertEqual(
                    _extract_js_placeholders(en[key]),
                    _extract_js_placeholders(pt[key]),
                    f"Plugin placeholder mismatch for key {key}",
                )

        for locale_name, catalog in (("en", en), ("pt-BR", pt)):
            with self.subTest(locale=locale_name):
                self.assertTrue(
                    catalog["lang.toggle_aria"].startswith(catalog["lang.toggle_label"]),
                    f"lang.toggle_aria for {locale_name} must start with lang.toggle_label (WCAG 2.2 SC 2.5.3)",
                )

    @unittest.skipUnless(shutil.which("node"), "node is required to inspect bootstrap.js LOCALE_CATALOGS")
    def test_bootstrap_builtin_locale_catalogs_match_bundled_json_files(self):
        en_file = json.loads((PLUGIN_LOCALES_DIR / "en.json").read_text(encoding="utf-8"))
        pt_file = json.loads((PLUGIN_LOCALES_DIR / "pt-BR.json").read_text(encoding="utf-8"))

        script = textwrap.dedent(
            """
            const fs = require("fs");
            const vm = require("vm");
            const src = fs.readFileSync(process.argv[1], "utf8");
            const ctx = { console, setTimeout, clearTimeout, setInterval, clearInterval, URL };
            vm.createContext(ctx);
            vm.runInContext(src, ctx);
            process.stdout.write(JSON.stringify(ctx.LOCALE_CATALOGS));
            """
        )
        proc = subprocess.run(
            ["node", "-e", script, str(PLUGIN_BOOTSTRAP_PATH)],
            capture_output=True,
            text=True,
            timeout=15,
            check=True,
        )
        builtin = json.loads(proc.stdout)
        self.assertEqual(builtin["en"], en_file)
        self.assertEqual(builtin["pt-BR"], pt_file)


class LanguageResolutionTests(unittest.TestCase):
    """Verify --lang > ZOTERO_LANG > default 'en' resolution and fallback."""

    def tearDown(self):
        i18n.set_lang(None)

    def test_normalize_and_validate_lang(self):
        self.assertEqual(i18n.SUPPORTED_LANGS, ("en", "pt-BR"))
        self.assertEqual(i18n.normalize_lang(None), "en")
        self.assertEqual(i18n.normalize_lang(""), "en")
        self.assertEqual(i18n.normalize_lang("EN"), "en")
        self.assertEqual(i18n.normalize_lang("en-US"), "en")
        self.assertEqual(i18n.normalize_lang("pt"), "pt-BR")
        self.assertEqual(i18n.normalize_lang("pt-BR"), "pt-BR")
        self.assertEqual(i18n.normalize_lang("PT_br"), "pt-BR")
        self.assertEqual(i18n.normalize_lang("fr"), "en")

        self.assertEqual(i18n.validate_lang_arg("pt"), "pt-BR")
        self.assertEqual(i18n.validate_lang_arg("pt-BR"), "pt-BR")
        self.assertEqual(i18n.validate_lang_arg("EN"), "en")
        with self.assertRaises(argparse.ArgumentTypeError):
            i18n.validate_lang_arg("es")

    def test_precedence_cli_over_env_over_default(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("ZOTERO_LANG", None)
            self.assertEqual(i18n.resolve_lang(), "en")
            self.assertEqual(i18n.resolve_lang("pt-BR"), "pt-BR")
            self.assertEqual(i18n.resolve_lang("pt"), "pt-BR")

        with mock.patch.dict(os.environ, {"ZOTERO_LANG": "pt-BR"}, clear=False):
            self.assertEqual(i18n.resolve_lang(), "pt-BR")
            self.assertEqual(i18n.resolve_lang("en"), "en")

    def test_extract_lang_from_argv(self):
        self.assertIsNone(i18n.extract_lang_from_argv(["diagnose"]))
        self.assertEqual(i18n.extract_lang_from_argv(["--lang", "pt-BR", "diagnose"]), "pt-BR")
        self.assertEqual(i18n.extract_lang_from_argv(["diagnose", "--lang=pt"]), "pt-BR")

    def test_t_falls_back_to_english_for_missing_pt_key(self):
        fake_en = {"only.en": "Hello {name}"}
        fake_pt: dict[str, str] = {}
        with mock.patch.object(
            i18n,
            "load_catalog",
            side_effect=lambda lang: fake_en if lang == "en" else fake_pt,
        ):
            self.assertEqual(i18n.t("only.en", lang="pt", name="World"), "Hello World")
            self.assertEqual(i18n.t("missing.key", lang="pt"), "missing.key")

    def test_env_file_precedence_and_no_environ_mutation(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "home"
            fake_cwd = Path(tmp) / "cwd"
            config_env = fake_home / ".config" / "zotero_sync_webdav" / "zotero_sync.env"
            config_env.parent.mkdir(parents=True)
            fake_cwd.mkdir(parents=True)
            local_env = fake_cwd / ".env"
            explicit_env = fake_cwd / "custom.env"

            # 1. Default 'en' when no files exist
            env_snapshot = dict(os.environ)
            self.assertEqual(
                i18n.resolve_cli_lang(["explain"], env={}, home_dir=fake_home, cwd=fake_cwd),
                "en",
            )
            self.assertEqual(dict(os.environ), env_snapshot)

            # 2. ./.env provides fallback
            local_env.write_text('ZOTERO_LANG="pt-BR"\n', encoding="utf-8")
            self.assertEqual(
                i18n.resolve_cli_lang(["explain"], env={}, home_dir=fake_home, cwd=fake_cwd),
                "pt-BR",
            )

            # 3. ~/.config/zotero_sync_webdav/zotero_sync.env overrides ./.env
            config_env.write_text("ZOTERO_LANG=en\n", encoding="utf-8")
            self.assertEqual(
                i18n.resolve_cli_lang(["explain"], env={}, home_dir=fake_home, cwd=fake_cwd),
                "en",
            )

            # 4. ZOTERO_ENV_FILE overrides zotero_sync.env
            explicit_env.write_text("export ZOTERO_LANG='pt'\n", encoding="utf-8")
            self.assertEqual(
                i18n.resolve_cli_lang(
                    ["explain"],
                    env={"ZOTERO_ENV_FILE": str(explicit_env)},
                    home_dir=fake_home,
                    cwd=fake_cwd,
                ),
                "pt-BR",
            )

            # 5. Shell ZOTERO_LANG overrides ZOTERO_ENV_FILE
            self.assertEqual(
                i18n.resolve_cli_lang(
                    ["explain"],
                    env={"ZOTERO_ENV_FILE": str(explicit_env), "ZOTERO_LANG": "en"},
                    home_dir=fake_home,
                    cwd=fake_cwd,
                ),
                "en",
            )

            # 6. Explicit --lang overrides shell ZOTERO_LANG
            self.assertEqual(
                i18n.resolve_cli_lang(
                    ["--lang", "pt-BR", "explain"],
                    env={"ZOTERO_ENV_FILE": str(explicit_env), "ZOTERO_LANG": "en"},
                    home_dir=fake_home,
                    cwd=fake_cwd,
                ),
                "pt-BR",
            )
            self.assertEqual(dict(os.environ), env_snapshot)

    def test_load_config_does_not_overwrite_shell_zotero_lang(self):
        with tempfile.TemporaryDirectory() as tmp:
            env_file = Path(tmp) / "zotero_sync.env"
            env_file.write_text("ZOTERO_LANG=pt-BR\n", encoding="utf-8")
            with (
                mock.patch.dict(
                    os.environ,
                    {"ZOTERO_ENV_FILE": str(env_file), "ZOTERO_LANG": "en"},
                    clear=False,
                ),
                mock.patch.object(zsync, "_config_loaded", False),
            ):
                zsync.load_config()
                self.assertEqual(os.environ.get("ZOTERO_LANG"), "en")
                self.assertEqual(i18n.get_lang(), "en")

    def test_saved_zotero_lang_localizes_cli_help_subcommands_and_quota_audit_help(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "home"
            fake_cwd = Path(tmp) / "cwd"
            config_env = fake_home / ".config" / "zotero_sync_webdav" / "zotero_sync.env"
            config_env.parent.mkdir(parents=True)
            fake_cwd.mkdir(parents=True)
            config_env.write_text("ZOTERO_LANG=pt-BR\n", encoding="utf-8")

            clean_env = {
                k: v for k, v in os.environ.items() if not k.startswith(("ZOTERO_", "ZSW_"))
            }
            with (
                mock.patch.dict(os.environ, clean_env, clear=True),
                mock.patch.object(Path, "home", return_value=fake_home),
            ):
                # zotero_sync_webdav.py --help renders in Portuguese
                out_help = io.StringIO()
                with redirect_stdout(out_help), self.assertRaises(SystemExit) as ctx:
                    zsync.main(["--help"])
                self.assertEqual(ctx.exception.code, 0)
                self.assertIn("Entry point unificado do workflow Zotero/WebDAV", out_help.getvalue())

                # explain subcommand renders in Portuguese
                out_explain = io.StringIO()
                with redirect_stdout(out_explain):
                    zsync.main(["explain", "ZSW-HASH-001"])
                self.assertIn("Causa:", out_explain.getvalue())

                # zotero_storage_quota_audit.py --help renders in Portuguese
                out_audit_help = io.StringIO()
                with redirect_stdout(out_audit_help), self.assertRaises(SystemExit) as ctx:
                    quota_audit.main(["--help"])
                self.assertEqual(ctx.exception.code, 0)
                self.assertIn("Audita quais anexos provavelmente consomem a quota do Zotero", out_audit_help.getvalue())

                # --lang en overrides saved ZOTERO_LANG=pt-BR
                out_override = io.StringIO()
                with redirect_stdout(out_override), self.assertRaises(SystemExit) as ctx:
                    quota_audit.main(["--lang", "en", "--help"])
                self.assertEqual(ctx.exception.code, 0)
                self.assertIn("Audit which attachments likely consume Zotero storage quota", out_override.getvalue())

                # Shell ZOTERO_LANG=en overrides saved ZOTERO_LANG=pt-BR
                out_shell = io.StringIO()
                with (
                    mock.patch.dict(os.environ, {"ZOTERO_LANG": "en"}, clear=False),
                    redirect_stdout(out_shell),
                    self.assertRaises(SystemExit) as ctx,
                ):
                    zsync.main(["--help"])
                self.assertEqual(ctx.exception.code, 0)
                self.assertIn("Unified entry point for the Zotero/WebDAV workflow", out_shell.getvalue())

            # Explicit language override is cleanly restored after main() exits
            self.assertIsNone(i18n.get_explicit_lang())

    def test_early_sync_start_notification_uses_saved_zotero_lang(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "home"
            config_env = fake_home / ".config" / "zotero_sync_webdav" / "zotero_sync.env"
            config_env.parent.mkdir(parents=True)
            config_env.write_text("ZOTERO_LANG=pt-BR\n", encoding="utf-8")

            clean_env = {
                k: v for k, v in os.environ.items() if not k.startswith(("ZOTERO_", "ZSW_"))
            }
            captured_bodies: list[str] = []

            def fake_run_sync_mode(**_kwargs):
                captured_bodies.append(zsync.build_first_open_sync_notification_body())

            with (
                mock.patch.dict(os.environ, clean_env, clear=True),
                mock.patch.object(Path, "home", return_value=fake_home),
                mock.patch.object(zsync, "configure_runtime_logging"),
                mock.patch.object(zsync, "run_sync_mode", side_effect=fake_run_sync_mode),
            ):
                zsync.main(["sync"])

            self.assertEqual(len(captured_bodies), 1)
            self.assertEqual(
                captured_bodies[0],
                i18n.t("notify.body.first_open_sync", lang="pt-BR"),
            )


class CliLocalizationAndAliasTests(unittest.TestCase):
    """Verify English defaults, Portuguese toggle, and backward-compatible CLI aliases."""

    def tearDown(self):
        i18n.set_lang(None)

    def test_canonical_english_subcommands_and_portuguese_aliases(self):
        parser = zsync.build_cli_parser()
        pairs = [
            ("diagnose", "diagnostico"),
            ("remove-duplicates", "remove-duplicatas"),
            ("duplicates-report", "duplicatas-relatorio"),
            ("library-health", "biblioteca-relatorio"),
            ("explain", "explicar"),
            ("events", "eventos"),
            ("repair-titles", "reparar-titulos"),
        ]
        for english, portuguese in pairs:
            with self.subTest(english=english, portuguese=portuguese):
                en_args = parser.parse_args([english])
                pt_args = parser.parse_args([portuguese])
                self.assertEqual(en_args.command, english)
                self.assertEqual(pt_args.command, portuguese)

    def test_events_accepts_english_and_portuguese_flags(self):
        parser = zsync.build_cli_parser()
        en_args = parser.parse_args(
            ["events", "--code", "ZSW-HASH-001", "--run", "latest", "--days", "7", "--limit", "10"]
        )
        pt_args = parser.parse_args(
            ["eventos", "--codigo", "ZSW-HASH-001", "--run", "ultimo", "--dias", "7", "--limite", "10"]
        )
        self.assertEqual(en_args.code, "ZSW-HASH-001")
        self.assertEqual(en_args.run, "latest")
        self.assertEqual(en_args.days, 7)
        self.assertEqual(en_args.limit, 10)
        self.assertEqual(pt_args.code, "ZSW-HASH-001")
        self.assertEqual(pt_args.run, "ultimo")
        self.assertEqual(pt_args.days, 7)
        self.assertEqual(pt_args.limit, 10)

    def test_help_and_explain_respect_lang_flag_and_env(self):
        out_en = io.StringIO()
        with redirect_stdout(out_en):
            zsync.main(["explain", "ZSW-HASH-001"])
        self.assertIn("ZSW-HASH-001", out_en.getvalue())
        self.assertIn("Cause:", out_en.getvalue())
        self.assertIn("Action:", out_en.getvalue())

        out_pt = io.StringIO()
        with redirect_stdout(out_pt):
            zsync.main(["--lang", "pt-BR", "explain", "ZSW-HASH-001"])
        self.assertIn("ZSW-HASH-001", out_pt.getvalue())
        self.assertIn("Causa:", out_pt.getvalue())
        self.assertIn("Ação:", out_pt.getvalue())

        out_env = io.StringIO()
        with mock.patch.dict(os.environ, {"ZOTERO_LANG": "pt"}, clear=False), redirect_stdout(out_env):
            zsync.main(["explicar", "ZSW-HASH-001"])
        self.assertIn("Causa:", out_env.getvalue())

        # --lang en overrides ZOTERO_LANG=pt
        out_override = io.StringIO()
        with mock.patch.dict(os.environ, {"ZOTERO_LANG": "pt"}, clear=False), redirect_stdout(out_override):
            zsync.main(["explain", "ZSW-HASH-001", "--lang", "en"])
        self.assertIn("Cause:", out_override.getvalue())

    def test_events_latest_and_ultimo_work_in_both_languages(self):
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(zsync, "LOG_DIR", tmp):
                zsync.RUN.reset()
                with self.assertLogs(level="WARNING"):
                    zsync.log_event("ZSW-HASH-001", "first run event", subject="a")
                zsync.RUN.reset()
                with self.assertLogs(level="WARNING"):
                    zsync.log_event("ZSW-HASH-001", "second run event", subject="b")

                out_en = io.StringIO()
                with redirect_stdout(out_en):
                    zsync.main(["events", "--run", "latest"])
                self.assertIn("second run event", out_en.getvalue())
                self.assertNotIn("first run event", out_en.getvalue())
                self.assertIn("1 event", out_en.getvalue())
                self.assertNotIn("event(s)", out_en.getvalue())

                out_pt = io.StringIO()
                with redirect_stdout(out_pt):
                    zsync.main(["--lang", "pt", "eventos", "--run", "ultimo"])
                self.assertIn("second run event", out_pt.getvalue())
                self.assertIn("1 evento", out_pt.getvalue())
                self.assertNotIn("evento(s)", out_pt.getvalue())

    def test_invalid_lang_flag_exits_with_code_2(self):
        with self.assertRaises(SystemExit) as ctx:
            zsync.main(["--lang", "es", "explain"])
        self.assertEqual(ctx.exception.code, 2)

    def test_quota_audit_localizes_text_while_preserving_json_schema(self):
        fake_settings = {"protocol": "webdav", "url": "https://example.com/dav", "prefs_path": None}
        fake_attachments = [
            {
                "key": "ABCD1234",
                "data": {
                    "key": "ABCD1234",
                    "itemType": "attachment",
                    "linkMode": "imported_file",
                    "filename": "paper.pdf",
                    "title": "paper.pdf",
                    "contentType": "application/pdf",
                    "parentItem": "P1",
                },
            }
        ]
        fake_parents = [{"key": "P1", "data": {"key": "P1", "itemType": "journalArticle", "title": "Paper"}}]
        with (
            mock.patch.object(quota_audit, "get_desktop_storage_settings", return_value=fake_settings),
            mock.patch.object(zsync, "connect_zotero_client", return_value=object()),
            mock.patch.object(zsync, "collect_all_attachments", return_value=(fake_attachments, {}, {})),
            mock.patch.object(zsync, "collect_all_bibliographic_items", return_value=fake_parents),
            mock.patch.object(quota_audit, "resolve_attachment_local_path", return_value=None),
        ):
            out_en = io.StringIO()
            with redirect_stdout(out_en):
                quota_audit.main([])
            self.assertIn("Zotero storage audit report", out_en.getvalue())

            out_pt = io.StringIO()
            with redirect_stdout(out_pt):
                quota_audit.main(["--lang", "pt-BR"])
            self.assertIn("Relatório de armazenamento do Zotero", out_pt.getvalue())

            out_json = io.StringIO()
            with redirect_stdout(out_json):
                quota_audit.main(["--lang", "pt", "--json"])
            parsed = json.loads(out_json.getvalue())
            self.assertEqual(set(parsed.keys()), {"summary", "top_managed_attachments"})
            self.assertIn("managed_backend_total_bytes", parsed["summary"])
            self.assertIn("mode_breakdown", parsed["summary"])

    def test_quota_audit_json_uses_empty_key_instead_of_vazio(self):
        rows = [
            {
                "link_mode": "",
                "managed_backend": "webdav",
                "size_bytes": 100,
                "counts_toward_remote_storage": True,
            }
        ]
        summary = quota_audit.summarize_rows(rows, {"protocol": "webdav", "url": ""})
        self.assertIn("empty", summary["mode_breakdown"])
        self.assertNotIn("<vazio>", summary["mode_breakdown"])

    def test_previously_bypassed_cli_surfaces_localize_in_en_and_pt_br(self):
        script_path = REPO_ROOT / "zotero_sync_webdav.py"

        # 1. _print_manual_scheduling_guidance
        i18n.set_lang("en")
        buf = io.StringIO()
        with redirect_stdout(buf):
            zsync._print_manual_scheduling_guidance(script_path)
        self.assertIn("Manual and scheduled execution options:", buf.getvalue())

        i18n.set_lang("pt-BR")
        buf = io.StringIO()
        with redirect_stdout(buf):
            zsync._print_manual_scheduling_guidance(script_path)
        self.assertIn("Opções de execução manual e agendada:", buf.getvalue())
        self.assertNotIn("Manual and scheduled execution options:", buf.getvalue())

        # 2. _report_bootstrap_plugin_status
        with mock.patch.object(zsync, "request_local_json", return_value=(200, {})):
            i18n.set_lang("en")
            buf = io.StringIO()
            with redirect_stdout(buf):
                zsync._report_bootstrap_plugin_status(script_path)
            self.assertIn("active and authenticated (HTTP 200)", buf.getvalue())
            self.assertNotIn("ativo e autenticado", buf.getvalue())

            i18n.set_lang("pt-BR")
            buf = io.StringIO()
            with redirect_stdout(buf):
                zsync._report_bootstrap_plugin_status(script_path)
            self.assertIn("ativo e autenticado (HTTP 200)", buf.getvalue())

        # 3. print_obsidian_report
        sample_report = {
            "kind": "linux",
            "app_dir": "/tmp/obsidian",
            "skipped": False,
            "errors": [],
            "app_dir_exists": True,
            "obsidian_json_exists": True,
            "obsidian_json_valid": True,
            "vault_total": 1,
            "vault_existing_path": 1,
            "vault_with_obsidian_dir": 1,
            "vault_with_remotely_save": 0,
            "vault_missing_paths": [],
            "ready": True,
        }
        i18n.set_lang("en")
        buf = io.StringIO()
        with redirect_stdout(buf):
            zsync.print_obsidian_report(i18n.t("obsidian.report.title_verify"), sample_report)
        self.assertIn("Verification | kind=linux", buf.getvalue())
        self.assertIn("Summary:", buf.getvalue())
        self.assertNotIn("Resumo:", buf.getvalue())

        i18n.set_lang("pt-BR")
        buf = io.StringIO()
        with redirect_stdout(buf):
            zsync.print_obsidian_report(i18n.t("obsidian.report.title_verify"), sample_report)
        self.assertIn("Verificação | kind=linux", buf.getvalue())
        self.assertIn("Resumo:", buf.getvalue())


class PluginLocalizationToggleTests(unittest.TestCase):
    """Verify plugin status window EN default, PT-BR toggle, Zotero.Prefs persistence, and XPI bundle."""

    @unittest.skipUnless(shutil.which("node"), "node is required to test bootstrap.js localization")
    def test_status_window_defaults_to_en_and_toggles_to_pt_br_with_prefs_persistence(self):
        script = textwrap.dedent(
            """
            const assert = require("assert");
            const fs = require("fs");
            const vm = require("vm");

            function makeElement(tagName, doc) {
                const attrs = {};
                const classes = new Set();
                const listeners = {};
                const el = {
                    tagName,
                    ownerDocument: doc,
                    children: [],
                    style: {},
                    hidden: false,
                    disabled: false,
                    textContent: "",
                    id: "",
                    value: 0,
                    classList: {
                        add: (...c) => c.forEach((x) => classes.add(x)),
                        remove: (...c) => c.forEach((x) => classes.delete(x)),
                        contains: (c) => classes.has(c),
                        toggle: (c, force) => {
                            if (force === undefined) {
                                if (classes.has(c)) { classes.delete(c); return false; }
                                classes.add(c); return true;
                            }
                            if (force) classes.add(c); else classes.delete(c);
                            return Boolean(force);
                        },
                    },
                    set className(v) {
                        classes.clear();
                        String(v || "").split(/\\s+/).filter(Boolean).forEach((c) => classes.add(c));
                    },
                    get className() { return Array.from(classes).join(" "); },
                    setAttribute(k, v) { attrs[k] = String(v); if (k === "id") this.id = String(v); },
                    getAttribute(k) { return Object.prototype.hasOwnProperty.call(attrs, k) ? attrs[k] : null; },
                    removeAttribute(k) { delete attrs[k]; },
                    hasAttribute(k) { return Object.prototype.hasOwnProperty.call(attrs, k); },
                    appendChild(child) { this.children.push(child); return child; },
                    addEventListener(ev, fn) { (listeners[ev] = listeners[ev] || []).push(fn); },
                    click() { (listeners.click || []).forEach((fn) => fn({ preventDefault() {} })); },
                    focus() {},
                };
                return el;
            }

            function makeDoc() {
                const doc = {
                    title: "",
                    documentElement: { lang: "" },
                    head: null,
                    body: null,
                    createElement(tag) { return makeElement(tag, doc); },
                    createElementNS(_ns, tag) { return makeElement(tag, doc); },
                    getElementById() { return null; },
                };
                doc.head = makeElement("head", doc);
                doc.body = makeElement("body", doc);
                return doc;
            }

            const prefsStore = new Map();
            const zoteroStub = {
                Prefs: {
                    get(key, global) { return prefsStore.get(key); },
                    set(key, val, global) { prefsStore.set(key, val); },
                },
                logError() {},
                debug() {},
            };

            const src = fs.readFileSync(process.argv[1], "utf8");
            const ctx = {
                console,
                Zotero: zoteroStub,
                setTimeout,
                clearTimeout,
                setInterval: () => 1,
                clearInterval() {},
                URL,
            };
            vm.createContext(ctx);
            vm.runInContext(src, ctx);

            const snapshot = {
                schemaVersion: 1,
                state: "completed",
                stage: "Sincronização concluída",
                stageKey: "stage.completed",
                updatedAt: "2026-12-22T10:00:00Z",
                progress: { processed: 5, total: 5 },
                counts: { added: 1, existing: 1234, pending: 0, pendingImports: 0, errors: 0 },
            };
            const runningSnapshot = {
                schemaVersion: 1,
                state: "running",
                stage: "Baixando anexo 5 de 12",
                stageKey: "stage.downloading_attachment_progress",
                stageParams: { current: 5, total: 12 },
                phase: "materialize_downloads",
                phaseProgress: {
                    mode: "determinate",
                    completed: 5,
                    total: 12,
                    label: "Anexos baixados",
                    labelKey: "progress.attachments_downloaded",
                },
                updatedAt: "2026-12-22T10:00:30Z",
                progress: { processed: 12, total: 12 },
                counts: { added: 1200, existing: 3456, pending: 0, pendingImports: 0, errors: 0 },
            };

            // 1. Default locale is English (even when fallback strings are Portuguese).
            (async () => {
                const doc1 = makeDoc();
                const state1 = { window: { document: doc1, close() {}, addEventListener() {} }, refreshing: false };
                ctx.buildStatusWindow(state1);
                await new Promise((r) => setImmediate(r));
                ctx.renderStatusWindow(state1, snapshot, Date.parse("2026-12-22T10:01:00Z"));
                assert.strictEqual(doc1.documentElement.lang, "en");
                assert.strictEqual(state1.refreshButton.textContent, "Refresh");
                assert.strictEqual(state1.closeButton.textContent, "Close");
                assert.strictEqual(state1.openLogButton.textContent, "Open log");
                assert.strictEqual(state1.title.textContent, "Last synchronization completed");
                assert.strictEqual(state1.stage.textContent, "Synchronization finished");
                assert.strictEqual(state1.metrics.existing.textContent, new Intl.NumberFormat("en").format(1234));
                assert.strictEqual(state1.langToggleButton.textContent, "PT-BR");
                assert.strictEqual(
                    state1.langToggleButton.getAttribute("aria-label"),
                    "PT-BR: Switch language to Portuguese (Brazil)",
                );
                assert.ok(
                    state1.langToggleButton
                        .getAttribute("aria-label")
                        .startsWith(state1.langToggleButton.textContent),
                );

                // 2. Active running snapshot resolves stageKey + labelKey in EN, then live-toggles to pt-BR.
                ctx.renderStatusWindow(state1, runningSnapshot, Date.parse("2026-12-22T10:01:00Z"));
                assert.strictEqual(state1.stage.textContent, "Downloading attachment 5 of 12");
                assert.strictEqual(state1.progressLabel.textContent, "Attachments downloaded: 5 of 12 (42%)");
                assert.strictEqual(state1.metrics.added.textContent, new Intl.NumberFormat("en").format(1200));

                // 3. Clicking language toggle switches to pt-BR and re-renders active snapshot immediately.
                state1.langToggleButton.click();
                assert.strictEqual(prefsStore.get("extensions.zotero-sync-recognizer.language"), "pt-BR");
                assert.strictEqual(doc1.documentElement.lang, "pt-BR");
                assert.strictEqual(state1.refreshButton.textContent, "Atualizar");
                assert.strictEqual(state1.closeButton.textContent, "Fechar");
                assert.strictEqual(state1.openLogButton.textContent, "Abrir log");
                assert.strictEqual(state1.stage.textContent, "Baixando anexo 5 de 12");
                assert.strictEqual(state1.progressLabel.textContent, "Anexos baixados: 5 de 12 (42%)");
                assert.strictEqual(state1.metrics.added.textContent, new Intl.NumberFormat("pt-BR").format(1200));
                assert.strictEqual(state1.langToggleButton.textContent, "EN");
                assert.strictEqual(
                    state1.langToggleButton.getAttribute("aria-label"),
                    "EN: Mudar idioma para inglês (English)",
                );
                assert.ok(
                    state1.langToggleButton
                        .getAttribute("aria-label")
                        .startsWith(state1.langToggleButton.textContent),
                );

                // 4. New status window respects persisted pt-BR preference.
                const doc2 = makeDoc();
                const state2 = { window: { document: doc2, close() {}, addEventListener() {} }, refreshing: false };
                ctx.buildStatusWindow(state2);
                await new Promise((r) => setImmediate(r));
                ctx.renderStatusWindow(state2, snapshot, Date.parse("2026-12-22T10:01:00Z"));
                assert.strictEqual(doc2.documentElement.lang, "pt-BR");
                assert.strictEqual(state2.title.textContent, "Última sincronização concluída");
                assert.strictEqual(state2.stage.textContent, "Sincronização concluída");
                assert.strictEqual(state2.metrics.existing.textContent, new Intl.NumberFormat("pt-BR").format(1234));
                assert.strictEqual(state2.langToggleButton.textContent, "EN");
                assert.ok(
                    state2.langToggleButton
                        .getAttribute("aria-label")
                        .startsWith(state2.langToggleButton.textContent),
                );

                // 5. Clicking toggle again switches back to en and persists pref.
                state2.langToggleButton.click();
                assert.strictEqual(prefsStore.get("extensions.zotero-sync-recognizer.language"), "en");
                assert.strictEqual(doc2.documentElement.lang, "en");
                assert.strictEqual(state2.title.textContent, "Last synchronization completed");
                assert.strictEqual(state2.stage.textContent, "Synchronization finished");
                assert.strictEqual(state2.metrics.existing.textContent, new Intl.NumberFormat("en").format(1234));
                assert.strictEqual(state2.langToggleButton.textContent, "PT-BR");
                assert.ok(
                    state2.langToggleButton
                        .getAttribute("aria-label")
                        .startsWith(state2.langToggleButton.textContent),
                );

                // 6. Legacy snapshot without stageKey/labelKey falls back to stage/label.
                const legacySnapshot = {
                    schemaVersion: 1,
                    state: "running",
                    stage: "Custom legacy stage",
                    phaseProgress: { mode: "indeterminate", label: "Custom legacy label..." },
                    updatedAt: "2026-12-22T10:00:40Z",
                    progress: { processed: 1, total: 2 },
                    counts: { added: 0, existing: 0 },
                };
                ctx.renderStatusWindow(state2, legacySnapshot, Date.parse("2026-12-22T10:01:00Z"));
                assert.strictEqual(state2.stage.textContent, "Custom legacy stage");
                assert.strictEqual(state2.progressLabel.textContent, "Custom legacy label...");
            })().catch((err) => {
                console.error(err);
                process.exit(1);
            });
            """
        )
        proc = subprocess.run(
            ["node", "-e", script, str(PLUGIN_BOOTSTRAP_PATH)],
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(
            proc.returncode,
            0,
            f"Plugin localization toggle harness failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
        )

    def test_xpi_bundles_locale_catalogs(self):
        xpi_path = REPO_ROOT / "zotero-sync-recognizer.xpi"
        with zipfile.ZipFile(xpi_path, "r") as archive:
            self.assertEqual(
                archive.namelist(),
                ["manifest.json", "bootstrap.js", "locales/en.json", "locales/pt-BR.json"],
            )


class WorkflowLocalizationTests(unittest.TestCase):
    """Verify the library-health workflow uses English copy and the canonical command."""

    def test_library_health_workflow_uses_canonical_command_and_english_text(self):
        workflow = (REPO_ROOT / ".github" / "workflows" / "library-health.yml").read_text(encoding="utf-8")
        self.assertIn("python zotero_sync_webdav.py library-health", workflow)
        self.assertNotIn("biblioteca-relatorio", workflow)
        self.assertIn("Zotero library health", workflow)


if __name__ == "__main__":
    unittest.main()
