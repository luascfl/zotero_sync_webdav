import contextlib
import io
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import zotero_sync_webdav as zsync


def _make_attachment(key: str, filename: str, *, date_added: str = "2025-01-01T00:00:00Z", parent: str = "P1") -> dict:
    return {
        "key": key,
        "filename": filename,
        "dateAdded": date_added,
        "parentItem": parent,
    }


def _make_collection(key: str, name: str, *, parent: bool | str = False, num_items: int = 0) -> dict:
    return {
        "key": key,
        "data": {"key": key, "name": name, "parentCollection": parent},
        "meta": {"numItems": num_items},
    }


class _FakeDriveZotero:
    def __init__(self, collections_payload=None, nonempty_keys=None):
        self._collections_payload = collections_payload or []
        self.nonempty_keys = set(nonempty_keys or [])

    def collections(self):
        return self._collections_payload

    def everything(self, payload):
        return payload

    def collection_items(self, key, limit=1):
        if key in self.nonempty_keys:
            return [{"key": f"ITEM-{key}"}]
        return []


class DuplicateCleanupInteractiveTests(unittest.TestCase):
    def _sample_groups(self):
        keeper = _make_attachment("KEEP1", "artigo_duplicado.pdf", date_added="2024-01-01T00:00:00Z")
        true_dup = _make_attachment("DUP1", "artigo_duplicado.pdf", date_added="2024-02-01T00:00:00Z")
        protected = _make_attachment("PROT1", "artigo_duplicado.pdf", date_added="2024-03-01T00:00:00Z")
        return [
            {
                "method": "filename",
                "keeper": keeper,
                "to_delete": [true_dup, protected],
            }
        ]

    @staticmethod
    def _sample_preview(key: str, _filename: str) -> str:
        if key in ("KEEP1", "DUP1"):
            return "conteudo identico do pdf"
        return "conteudo diferente protegido"

    def test_scan_first_ordering_and_recoverable_trash_prompt_copy(self):
        events: list[str] = []
        client = _FakeDriveZotero()

        def fake_connect():
            events.append("connect")
            return client

        def fake_collect(*_args, **_kwargs):
            events.append("collect")
            return ([{"key": "KEEP1"}], {}, {})

        def fake_groups(_attachments):
            events.append("groups")
            return self._sample_groups()

        def fake_preview(key, filename):
            events.append(f"preview:{key}")
            return self._sample_preview(key, filename)

        def fake_input(prompt):
            events.append("input")
            return "nao"

        out = io.StringIO()
        with tempfile.TemporaryDirectory() as temp_dir, \
                mock.patch.object(zsync, "TARGET_FOLDER", temp_dir), \
                mock.patch.object(zsync, "_is_interactive_stdin", return_value=True), \
                mock.patch.object(zsync, "connect_zotero_client", side_effect=fake_connect), \
                mock.patch.object(zsync, "collect_all_attachments", side_effect=fake_collect), \
                mock.patch.object(zsync, "build_duplicate_groups", side_effect=fake_groups), \
                mock.patch.object(zsync, "extract_pdf_content_preview", side_effect=fake_preview), \
                mock.patch.object(zsync, "delete_attachment_keys") as delete_mock, \
                mock.patch("builtins.input", side_effect=fake_input), \
                contextlib.redirect_stdout(out):
            zsync.run_duplicate_cleanup_mode(execute=True)

        # Every scan step must happen strictly before input()
        input_idx = events.index("input")
        self.assertLess(events.index("connect"), input_idx)
        self.assertLess(events.index("collect"), input_idx)
        self.assertLess(events.index("groups"), input_idx)
        self.assertLess(events.index("preview:KEEP1"), input_idx)
        self.assertLess(events.index("preview:DUP1"), input_idx)
        self.assertLess(events.index("preview:PROT1"), input_idx)
        self.assertEqual(events.count("input"), 1)

        output = out.getvalue()
        self.assertIn("artigo_duplicado.pdf", output)
        self.assertIn("Duplicatas confirmadas a mover para a lixeira do Zotero: 1", output)
        self.assertIn("Anexos protegidos (conteúdo diferente): 1", output)
        self.assertIn("recuperável", output.lower())
        self.assertNotIn("IRREVERSÍVEL pela API", output)
        delete_mock.assert_not_called()

    def test_zero_targets_skips_all_prompts_and_exits_cleanly(self):
        client = _FakeDriveZotero()
        out = io.StringIO()
        with tempfile.TemporaryDirectory() as temp_dir, \
                mock.patch.object(zsync, "TARGET_FOLDER", temp_dir), \
                mock.patch.object(zsync, "connect_zotero_client", return_value=client), \
                mock.patch.object(zsync, "collect_all_attachments", return_value=([], {}, {})), \
                mock.patch.object(zsync, "build_duplicate_groups", return_value=[]), \
                mock.patch.object(zsync, "delete_attachment_keys") as delete_mock, \
                mock.patch.object(zsync.shutil, "rmtree") as rmtree_mock, \
                mock.patch("builtins.input", side_effect=AssertionError("input() should not be called")), \
                contextlib.redirect_stdout(out):
            zsync.run_duplicate_cleanup_mode(execute=True)

        delete_mock.assert_not_called()
        rmtree_mock.assert_not_called()
        self.assertIn("Nenhuma duplicata de PDF encontrada", out.getvalue())
        self.assertIn("Nenhuma pasta duplicada ou vazia encontrada no drive", out.getvalue())

    def test_all_protected_attachments_and_no_folders_skips_prompts(self):
        client = _FakeDriveZotero()
        keeper = _make_attachment("KEEP1", "mesmo_nome.pdf")
        different = _make_attachment("DIFF1", "mesmo_nome.pdf")
        groups = [{"method": "filename", "keeper": keeper, "to_delete": [different]}]

        out = io.StringIO()
        with tempfile.TemporaryDirectory() as temp_dir, \
                mock.patch.object(zsync, "TARGET_FOLDER", temp_dir), \
                mock.patch.object(zsync, "connect_zotero_client", return_value=client), \
                mock.patch.object(zsync, "collect_all_attachments", return_value=([keeper, different], {}, {})), \
                mock.patch.object(zsync, "build_duplicate_groups", return_value=groups), \
                mock.patch.object(
                    zsync,
                    "extract_pdf_content_preview",
                    side_effect=lambda key, _fn: f"conteudo-{key}",
                ), \
                mock.patch.object(zsync, "delete_attachment_keys") as delete_mock, \
                mock.patch("builtins.input", side_effect=AssertionError("input() should not be called")), \
                contextlib.redirect_stdout(out):
            zsync.run_duplicate_cleanup_mode(execute=True)

        delete_mock.assert_not_called()
        self.assertIn("Protegido (conteúdo diferente)", out.getvalue())

    def test_confirm_attachments_and_decline_drive_folders(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            orphan_dir = root / "PastaOrfaVazia"
            orphan_dir.mkdir()
            dup_keep = root / "Projeto"
            dup_keep.mkdir()
            (dup_keep / "doc.pdf").write_bytes(b"%PDF-1.4")
            dup_empty = root / "projeto_"
            dup_empty.mkdir()

            client = _FakeDriveZotero(collections_payload=[_make_collection("COL1", "Projeto", num_items=1)])
            prompts: list[str] = []
            answers = iter(["sim", "nao"])

            def fake_input(prompt):
                prompts.append(prompt)
                return next(answers)

            out = io.StringIO()
            with mock.patch.object(zsync, "TARGET_FOLDER", temp_dir), \
                    mock.patch.object(zsync, "_is_interactive_stdin", return_value=True), \
                    mock.patch.object(zsync, "connect_zotero_client", return_value=client), \
                    mock.patch.object(zsync, "collect_all_attachments", return_value=([], {}, {})), \
                    mock.patch.object(zsync, "build_duplicate_groups", return_value=self._sample_groups()), \
                    mock.patch.object(zsync, "extract_pdf_content_preview", side_effect=self._sample_preview), \
                    mock.patch.object(zsync, "delete_attachment_keys", return_value=(1, 0)) as delete_mock, \
                    mock.patch.object(zsync.shutil, "rmtree") as rmtree_mock, \
                    mock.patch("builtins.input", side_effect=fake_input), \
                    contextlib.redirect_stdout(out):
                zsync.run_duplicate_cleanup_mode(execute=True)

            self.assertEqual(len(prompts), 2)
            delete_mock.assert_called_once_with(client, ["DUP1"], dry_run=False)
            rmtree_mock.assert_not_called()
            self.assertTrue(orphan_dir.exists())
            self.assertTrue(dup_empty.exists())

            output = out.getvalue()
            self.assertIn(str(orphan_dir), output)
            self.assertIn(str(dup_empty), output)
            self.assertIn("PERMANENTE", output)
            self.assertIn("disco/Drive", output)
            self.assertNotIn("shutil.rmtree", output)

    def test_decline_attachments_and_confirm_drive_folders(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            orphan_dir = root / "PastaOrfaVazia"
            orphan_dir.mkdir()

            client = _FakeDriveZotero(collections_payload=[])
            answers = iter(["nao", "sim"])
            out = io.StringIO()

            with mock.patch.object(zsync, "TARGET_FOLDER", temp_dir), \
                    mock.patch.object(zsync, "_is_interactive_stdin", return_value=True), \
                    mock.patch.object(zsync, "connect_zotero_client", return_value=client), \
                    mock.patch.object(zsync, "collect_all_attachments", return_value=([], {}, {})), \
                    mock.patch.object(zsync, "build_duplicate_groups", return_value=self._sample_groups()), \
                    mock.patch.object(zsync, "extract_pdf_content_preview", side_effect=self._sample_preview), \
                    mock.patch.object(zsync, "delete_attachment_keys") as delete_mock, \
                    mock.patch("builtins.input", side_effect=lambda _p: next(answers)), \
                    contextlib.redirect_stdout(out):
                zsync.run_duplicate_cleanup_mode(execute=True)

            delete_mock.assert_not_called()
            self.assertFalse(orphan_dir.exists())
            self.assertIn(str(orphan_dir), out.getvalue())

    def test_dry_run_never_prompts_or_mutates(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            orphan_dir = root / "PastaOrfaVazia"
            orphan_dir.mkdir()

            client = _FakeDriveZotero(collections_payload=[])
            out = io.StringIO()

            with mock.patch.object(zsync, "TARGET_FOLDER", temp_dir), \
                    mock.patch.object(zsync, "connect_zotero_client", return_value=client), \
                    mock.patch.object(zsync, "collect_all_attachments", return_value=([], {}, {})), \
                    mock.patch.object(zsync, "build_duplicate_groups", return_value=self._sample_groups()), \
                    mock.patch.object(zsync, "extract_pdf_content_preview", side_effect=self._sample_preview), \
                    mock.patch.object(zsync, "move_item_to_zotero_trash") as trash_mock, \
                    mock.patch.object(zsync.shutil, "rmtree") as rmtree_mock, \
                    mock.patch("builtins.input", side_effect=AssertionError("input() should not be called in dry-run")), \
                    contextlib.redirect_stdout(out):
                zsync.run_duplicate_cleanup_mode(execute=False)

            trash_mock.assert_not_called()
            rmtree_mock.assert_not_called()
            self.assertTrue(orphan_dir.exists())
            self.assertIn("--apply", out.getvalue())

    def test_plan_empty_drive_folders_cleanup_is_read_only_and_execute_removes(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            orphan_dir = root / "Orfa"
            orphan_dir.mkdir()
            occupied_dir = root / "Ocupada"
            occupied_dir.mkdir()

            client = _FakeDriveZotero(
                collections_payload=[_make_collection("OCC", "Ocupada", num_items=2)],
            )

            plan = zsync.plan_empty_drive_folders_cleanup(client, temp_dir)
            self.assertEqual(plan["candidate_paths"], [str(orphan_dir)])
            self.assertEqual(plan["skipped"], 1)
            self.assertTrue(orphan_dir.exists())
            self.assertTrue(occupied_dir.exists())

            removed, skipped = zsync.execute_empty_drive_folders_cleanup(plan, dry_run=False)
            self.assertEqual((removed, skipped), (1, 1))
            self.assertFalse(orphan_dir.exists())
            self.assertTrue(occupied_dir.exists())

    def test_header_prints_library_id_loaded_by_connect_zotero_client(self):
        client = _FakeDriveZotero()

        def fake_connect():
            zsync.LIBRARY_ID = "554433"
            zsync.LIBRARY_TYPE = "group"
            return client

        out = io.StringIO()
        with tempfile.TemporaryDirectory() as temp_dir, \
                mock.patch.object(zsync, "TARGET_FOLDER", temp_dir), \
                mock.patch.object(zsync, "LIBRARY_ID", ""), \
                mock.patch.object(zsync, "LIBRARY_TYPE", "user"), \
                mock.patch.object(zsync, "connect_zotero_client", side_effect=fake_connect), \
                mock.patch.object(zsync, "collect_all_attachments", return_value=([], {}, {})), \
                mock.patch.object(zsync, "build_duplicate_groups", return_value=[]), \
                contextlib.redirect_stdout(out):
            zsync.run_duplicate_cleanup_mode(execute=False)

        output = out.getvalue()
        self.assertIn("library_id=554433, type=group", output)

    def test_connection_failure_exits_with_error_before_banner(self):
        out = io.StringIO()
        with mock.patch.object(
            zsync,
            "connect_zotero_client",
            side_effect=RuntimeError("credenciais ausentes"),
        ), contextlib.redirect_stdout(out):
            with self.assertRaises(SystemExit) as cm:
                zsync.run_duplicate_cleanup_mode(execute=False)

        self.assertIn("Falha na conexão", str(cm.exception))
        self.assertIn("credenciais ausentes", str(cm.exception))
        self.assertNotIn("REMOÇÃO DE DUPLICATAS ZOTERO", out.getvalue())

    def test_non_interactive_stdin_cancels_both_prompts_safely(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            orphan_dir = root / "PastaOrfaVazia"
            orphan_dir.mkdir()

            client = _FakeDriveZotero(collections_payload=[])
            out = io.StringIO()
            with mock.patch.object(zsync, "TARGET_FOLDER", temp_dir), \
                    mock.patch.object(zsync, "_is_interactive_stdin", return_value=False), \
                    mock.patch.object(zsync, "connect_zotero_client", return_value=client), \
                    mock.patch.object(zsync, "collect_all_attachments", return_value=([], {}, {})), \
                    mock.patch.object(zsync, "build_duplicate_groups", return_value=self._sample_groups()), \
                    mock.patch.object(zsync, "extract_pdf_content_preview", side_effect=self._sample_preview), \
                    mock.patch.object(zsync, "delete_attachment_keys") as delete_mock, \
                    mock.patch.object(zsync.shutil, "rmtree") as rmtree_mock, \
                    mock.patch("builtins.input", side_effect=AssertionError("input() must not be called")), \
                    contextlib.redirect_stdout(out):
                zsync.run_duplicate_cleanup_mode(execute=True)

            delete_mock.assert_not_called()
            rmtree_mock.assert_not_called()
            self.assertTrue(orphan_dir.exists())
            output = out.getvalue()
            self.assertIn("Terminal não interativo", output)
            self.assertIn("operação cancelada pelo usuário", output)
            self.assertIn("remoção cancelada pelo usuário", output)

    def test_eof_and_keyboard_interrupt_cancel_prompts_without_crashing(self):
        for exc_cls in (EOFError, KeyboardInterrupt):
            with self.subTest(exc_cls=exc_cls.__name__), tempfile.TemporaryDirectory() as temp_dir:
                root = Path(temp_dir)
                orphan_dir = root / "PastaOrfaVazia"
                orphan_dir.mkdir()

                client = _FakeDriveZotero(collections_payload=[])
                out = io.StringIO()
                with mock.patch.object(zsync, "TARGET_FOLDER", temp_dir), \
                        mock.patch.object(zsync, "_is_interactive_stdin", return_value=True), \
                        mock.patch.object(zsync, "connect_zotero_client", return_value=client), \
                        mock.patch.object(zsync, "collect_all_attachments", return_value=([], {}, {})), \
                        mock.patch.object(zsync, "build_duplicate_groups", return_value=self._sample_groups()), \
                        mock.patch.object(zsync, "extract_pdf_content_preview", side_effect=self._sample_preview), \
                        mock.patch.object(zsync, "delete_attachment_keys") as delete_mock, \
                        mock.patch.object(zsync.shutil, "rmtree") as rmtree_mock, \
                        mock.patch("builtins.input", side_effect=exc_cls()), \
                        contextlib.redirect_stdout(out):
                    zsync.run_duplicate_cleanup_mode(execute=True)

                delete_mock.assert_not_called()
                rmtree_mock.assert_not_called()
                self.assertTrue(orphan_dir.exists())
                output = out.getvalue()
                self.assertIn("Entrada interrompida", output)
                self.assertIn("operação cancelada pelo usuário", output)
                self.assertIn("remoção cancelada pelo usuário", output)


if __name__ == "__main__":
    unittest.main()
