import contextlib
import io
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import zotero_sync_webdav as zsync


def _make_attachment(
    key: str,
    filename: str,
    *,
    date_added: str = "2025-01-01T00:00:00Z",
    parent: str = "P1",
    md5: str = "",
) -> dict:
    return {
        "key": key,
        "filename": filename,
        "dateAdded": date_added,
        "parentItem": parent,
        "md5": md5,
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
    def tearDown(self):
        zsync.i18n.set_lang(None)

    def _sample_groups(self):
        keeper = _make_attachment(
            "KEEP1",
            "artigo_duplicado.pdf",
            date_added="2024-01-01T00:00:00Z",
            md5="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        )
        true_dup = _make_attachment(
            "DUP1",
            "artigo_duplicado.pdf",
            date_added="2024-02-01T00:00:00Z",
            md5="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        )
        protected = _make_attachment(
            "PROT1",
            "artigo_duplicado.pdf",
            date_added="2024-03-01T00:00:00Z",
            md5="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        )
        return [
            {
                "method": "filename",
                "keeper": keeper,
                "to_delete": [true_dup, protected],
            }
        ]

    @staticmethod
    def _sample_preview(key: str, _filename: str) -> dict[str, str]:
        if key in ("KEEP1", "DUP1"):
            return {"status": "ok", "reason": "extracted", "text": "conteudo identico do pdf"}
        return {"status": "ok", "reason": "extracted", "text": "conteudo diferente protegido"}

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
        self.assertIn("Confirmed duplicates to move to Zotero trash: 1", output)
        self.assertIn("Protected attachments (different content): 1", output)
        self.assertIn("recoverable", output.lower())
        self.assertNotIn("IRREVERSIBLE via API", output)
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
        self.assertIn("No duplicate PDFs found", out.getvalue())
        self.assertIn("No duplicate or empty folders found in the Drive", out.getvalue())

    def test_all_protected_attachments_and_no_folders_skips_prompts(self):
        client = _FakeDriveZotero()
        keeper = _make_attachment("KEEP1", "mesmo_nome.pdf", md5="11111111111111111111111111111111")
        different = _make_attachment("DIFF1", "mesmo_nome.pdf", md5="22222222222222222222222222222222")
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
                    side_effect=lambda key, _fn: {"status": "ok", "reason": "extracted", "text": f"conteudo-{key}"},
                ), \
                mock.patch.object(zsync, "delete_attachment_keys") as delete_mock, \
                mock.patch("builtins.input", side_effect=AssertionError("input() should not be called")), \
                contextlib.redirect_stdout(out):
            rc = zsync.run_duplicate_cleanup_mode(execute=True)

        self.assertEqual(rc, 0)
        delete_mock.assert_not_called()
        self.assertIn("Protected (different content)", out.getvalue())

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
            self.assertIn("PERMANENTLY", output)
            self.assertIn("disk/Drive", output)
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

        self.assertIn("Connection failed", str(cm.exception))
        self.assertIn("credenciais ausentes", str(cm.exception))
        self.assertNotIn("ZOTERO DUPLICATE REMOVAL", out.getvalue())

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
            self.assertIn("Non-interactive terminal", output)
            self.assertIn("operation cancelled by user", output)
            self.assertIn("removal cancelled by user", output)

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
                self.assertIn("Input interrupted", output)
                self.assertIn("operation cancelled by user", output)
                self.assertIn("removal cancelled by user", output)

    def test_build_duplicate_groups_carries_md5_field(self):
        attachments = [
            {
                "key": "ATT00001",
                "data": {
                    "filename": "Paper.pdf",
                    "dateAdded": "2024-01-01T00:00:00Z",
                    "parentItem": "PAR1",
                    "md5": "ABCDEF0123456789abcdef0123456789",
                },
            },
            {
                "key": "ATT00002",
                "data": {
                    "filename": "Paper.pdf",
                    "dateAdded": "2024-02-01T00:00:00Z",
                    "parentItem": "PAR2",
                    "md5": None,
                },
            },
        ]
        groups = zsync.build_duplicate_groups(attachments)
        self.assertEqual(len(groups), 1)
        self.assertEqual(groups[0]["keeper"]["md5"], "ABCDEF0123456789abcdef0123456789")
        self.assertEqual(groups[0]["to_delete"][0]["md5"], "")

    def test_extract_pdf_content_preview_returns_structured_localized_results(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            storage = Path(temp_dir)
            key_dir = storage / "ABCD1234"
            key_dir.mkdir()
            pdf_file = key_dir / "paper.pdf"
            pdf_file.write_bytes(b"%PDF-1.4 sample")

            with mock.patch.object(zsync, "LOCAL_COPY_DIR", str(storage)):
                # Missing local file
                zsync.i18n.set_lang("en")
                missing_en = zsync.extract_pdf_content_preview("ABCD1234", "absent.pdf")
                self.assertEqual(
                    missing_en,
                    {
                        "status": "unverified",
                        "reason": "missing_local",
                        "text": "(file not found in local storage)",
                    },
                )
                zsync.i18n.set_lang("pt")
                missing_pt = zsync.extract_pdf_content_preview("ABCD1234", "absent.pdf")
                self.assertEqual(
                    missing_pt,
                    {
                        "status": "unverified",
                        "reason": "missing_local",
                        "text": "(arquivo não encontrado no storage local)",
                    },
                )

                # Extracted text
                zsync.i18n.set_lang("en")
                ok_proc = mock.Mock(returncode=0, stdout="Line one\n\nLine two\n")
                with mock.patch.object(zsync.subprocess, "run", return_value=ok_proc):
                    ok_res = zsync.extract_pdf_content_preview("ABCD1234", "paper.pdf")
                self.assertEqual(
                    ok_res,
                    {"status": "ok", "reason": "extracted", "text": "Line one | Line two"},
                )

                # Scanned / no extractable text
                empty_proc = mock.Mock(returncode=0, stdout="   \n\n")
                with mock.patch.object(zsync.subprocess, "run", return_value=empty_proc):
                    no_text = zsync.extract_pdf_content_preview("ABCD1234", "paper.pdf")
                self.assertEqual(
                    no_text,
                    {"status": "unverified", "reason": "no_extractable_text", "text": "(no extractable text)"},
                )

                # pdftotext missing
                with mock.patch.object(zsync.subprocess, "run", side_effect=FileNotFoundError()):
                    no_bin = zsync.extract_pdf_content_preview("ABCD1234", "paper.pdf")
                self.assertEqual(
                    no_bin,
                    {"status": "unverified", "reason": "pdftotext_missing", "text": "(pdftotext not installed)"},
                )

                # pdftotext non-zero exit code
                err_proc = mock.Mock(returncode=1, stdout="")
                with mock.patch.object(zsync.subprocess, "run", return_value=err_proc):
                    err_res = zsync.extract_pdf_content_preview("ABCD1234", "paper.pdf")
                self.assertEqual(
                    err_res,
                    {"status": "unverified", "reason": "extract_error", "text": "(failed to extract text)"},
                )

    def test_unreadable_missing_and_pdftotext_failed_pdfs_are_unverified_and_excluded(self):
        """Distinct PDFs missing locally or failing pdftotext must fail closed as unverified."""
        client = _FakeDriveZotero()
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            storage = root / "storage"
            target = root / "target"
            storage.mkdir()
            target.mkdir()

            keeper = _make_attachment("MISS0001", "scanned.pdf", date_added="2024-01-01T00:00:00Z", md5="")
            cand_missing = _make_attachment("MISS0002", "scanned.pdf", date_added="2024-02-01T00:00:00Z", md5="")
            groups = [{"method": "nome normalizado", "keeper": keeper, "to_delete": [cand_missing]}]

            out = io.StringIO()
            with mock.patch.object(zsync, "LOCAL_COPY_DIR", str(storage)), \
                    mock.patch.object(zsync, "TARGET_FOLDER", str(target)), \
                    mock.patch.object(zsync, "connect_zotero_client", return_value=client), \
                    mock.patch.object(zsync, "collect_all_attachments", return_value=([], {}, {})), \
                    mock.patch.object(zsync, "build_duplicate_groups", return_value=groups), \
                    mock.patch.object(zsync, "delete_attachment_keys") as delete_mock, \
                    mock.patch("builtins.input", side_effect=AssertionError("input() must not be called")), \
                    contextlib.redirect_stdout(out):
                rc = zsync.run_duplicate_cleanup_mode(execute=True)

            self.assertEqual(rc, 0)
            delete_mock.assert_not_called()
            output = out.getvalue()
            self.assertIn("0 confirmed duplicate attachment(s)", output)
            self.assertIn("1 protected (unverified)", output)
            self.assertIn("Protected (unverified:", output)

    def test_scanned_identical_pdfs_confirmed_by_md5_or_local_sha256_even_without_text(self):
        """Genuine scanned/cloud-only duplicates with matching MD5 or local SHA-256 are confirmed."""
        client = _FakeDriveZotero()
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            storage = root / "storage"
            target = root / "target"
            storage.mkdir()
            target.mkdir()

            # Group 1: Cloud-only identical scanned PDFs with matching Zotero md5 (no local files)
            cloud_keeper = _make_attachment("CLD00001", "cloud_scan.pdf", date_added="2024-01-01T00:00:00Z", md5="deadbeef" * 4)
            cloud_dup = _make_attachment("CLD00002", "cloud_scan.pdf", date_added="2024-02-01T00:00:00Z", md5="DEADBEEF" * 4)

            # Group 2: Local identical scanned PDFs with absent md5 and empty pdftotext output
            scan_bytes = b"%PDF-1.4\nscanned-image-only-identical-payload\n"
            for k in ("SCN00001", "SCN00002"):
                (storage / k).mkdir()
                (storage / k / "local_scan.pdf").write_bytes(scan_bytes)
            local_keeper = _make_attachment("SCN00001", "local_scan.pdf", date_added="2024-01-01T00:00:00Z", md5="")
            local_dup = _make_attachment("SCN00002", "local_scan.pdf", date_added="2024-02-01T00:00:00Z", md5="")

            groups = [
                {"method": "nome normalizado", "keeper": cloud_keeper, "to_delete": [cloud_dup]},
                {"method": "nome normalizado", "keeper": local_keeper, "to_delete": [local_dup]},
            ]

            empty_pdftotext = mock.Mock(returncode=0, stdout="")
            out = io.StringIO()
            with mock.patch.object(zsync, "LOCAL_COPY_DIR", str(storage)), \
                    mock.patch.object(zsync, "TARGET_FOLDER", str(target)), \
                    mock.patch.object(zsync, "_is_interactive_stdin", return_value=True), \
                    mock.patch.object(zsync, "connect_zotero_client", return_value=client), \
                    mock.patch.object(zsync, "collect_all_attachments", return_value=([], {}, {})), \
                    mock.patch.object(zsync, "build_duplicate_groups", return_value=groups), \
                    mock.patch.object(zsync.subprocess, "run", return_value=empty_pdftotext), \
                    mock.patch.object(zsync, "delete_attachment_keys", return_value=(2, 0)) as delete_mock, \
                    mock.patch("builtins.input", return_value="yes"), \
                    contextlib.redirect_stdout(out):
                rc = zsync.run_duplicate_cleanup_mode(execute=True)

            self.assertEqual(rc, 0)
            delete_mock.assert_called_once_with(client, ["CLD00002", "SCN00002"], dry_run=False)
            output = out.getvalue()
            self.assertIn("2 confirmed duplicate attachment(s)", output)
            self.assertIn("0 protected due to different content", output)
            self.assertIn("0 protected (unverified)", output)

    def test_different_local_sha256_protected_even_when_page1_text_matches(self):
        """Distinct local PDFs with matching page-1 text but different SHA-256 are protected."""
        client = _FakeDriveZotero()
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            storage = root / "storage"
            target = root / "target"
            storage.mkdir()
            target.mkdir()

            (storage / "PAGE0001").mkdir()
            (storage / "PAGE0002").mkdir()
            (storage / "PAGE0001" / "report.pdf").write_bytes(b"%PDF-1.4\npage1 same\npage2 version A")
            (storage / "PAGE0002" / "report.pdf").write_bytes(b"%PDF-1.4\npage1 same\npage2 version B")

            keeper = _make_attachment("PAGE0001", "report.pdf", date_added="2024-01-01T00:00:00Z", md5="")
            cand = _make_attachment("PAGE0002", "report.pdf", date_added="2024-02-01T00:00:00Z", md5="")
            groups = [{"method": "nome normalizado", "keeper": keeper, "to_delete": [cand]}]

            same_page1 = mock.Mock(returncode=0, stdout="Annual Report 2025\nCover Page\n")
            out = io.StringIO()
            with mock.patch.object(zsync, "LOCAL_COPY_DIR", str(storage)), \
                    mock.patch.object(zsync, "TARGET_FOLDER", str(target)), \
                    mock.patch.object(zsync, "connect_zotero_client", return_value=client), \
                    mock.patch.object(zsync, "collect_all_attachments", return_value=([], {}, {})), \
                    mock.patch.object(zsync, "build_duplicate_groups", return_value=groups), \
                    mock.patch.object(zsync.subprocess, "run", return_value=same_page1), \
                    mock.patch.object(zsync, "delete_attachment_keys") as delete_mock, \
                    mock.patch("builtins.input", side_effect=AssertionError("input() must not be called")), \
                    contextlib.redirect_stdout(out):
                rc = zsync.run_duplicate_cleanup_mode(execute=True)

            self.assertEqual(rc, 0)
            delete_mock.assert_not_called()
            output = out.getvalue()
            self.assertIn("0 confirmed duplicate attachment(s)", output)
            self.assertIn("1 protected due to different content", output)
            self.assertIn("0 protected (unverified)", output)
            self.assertIn("Protected (different content)", output)

    def test_compute_sha256_returning_none_classifies_as_unverified(self):
        """Timeout quarantine or unreadable hash (compute_sha256 -> None) must fail closed."""
        with tempfile.TemporaryDirectory() as temp_dir:
            storage = Path(temp_dir)
            for k in ("QUAR0001", "QUAR0002"):
                (storage / k).mkdir()
                (storage / k / "big.pdf").write_bytes(b"%PDF-1.4 payload")

            keeper = _make_attachment("QUAR0001", "big.pdf", md5="")
            cand = _make_attachment("QUAR0002", "big.pdf", md5="")

            with mock.patch.object(zsync, "LOCAL_COPY_DIR", str(storage)), \
                    mock.patch.object(zsync, "compute_sha256", return_value=None):
                classification, reason = zsync.classify_duplicate_candidate(keeper, cand)

            self.assertEqual(classification, "unverified")
            self.assertEqual(reason, "hash_unavailable")

    def test_summary_and_confirmation_prompt_counts_in_english_and_portuguese(self):
        """Interactive summary and confirmation prompt state exact 3-bucket counts in EN and PT."""
        client = _FakeDriveZotero()
        keeper = _make_attachment("KEEP0001", "mixed.pdf", date_added="2024-01-01T00:00:00Z", md5="a" * 32)
        confirmed = _make_attachment("CONF0001", "mixed.pdf", date_added="2024-02-01T00:00:00Z", md5="a" * 32)
        different = _make_attachment("DIFF0001", "mixed.pdf", date_added="2024-03-01T00:00:00Z", md5="b" * 32)
        unverified = _make_attachment("UNVR0001", "mixed.pdf", date_added="2024-04-01T00:00:00Z", md5="")
        groups = [
            {
                "method": "nome normalizado",
                "keeper": keeper,
                "to_delete": [confirmed, different, unverified],
            }
        ]

        for lang, expected_phrases in (
            (
                "en",
                (
                    "1 confirmed duplicate attachment(s) for Zotero trash | 1 protected due to different content | 1 protected (unverified).",
                    "Confirmed duplicates to move to Zotero trash: 1",
                    "Protected attachments (different content): 1",
                    "Protected attachments (unverified): 1",
                    "Protected (unverified:",
                ),
            ),
            (
                "pt",
                (
                    "1 anexo(s) duplicado(s) confirmado(s) para a lixeira do Zotero | 1 protegido(s) por conteúdo diferente | 1 protegido(s) (não verificado).",
                    "Duplicatas confirmadas a mover para a lixeira do Zotero: 1",
                    "Anexos protegidos (conteúdo diferente): 1",
                    "Anexos protegidos (não verificados): 1",
                    "Protegido (não verificado:",
                ),
            ),
        ):
            with self.subTest(lang=lang), tempfile.TemporaryDirectory() as temp_dir:
                root = Path(temp_dir)
                storage = root / "storage"
                target = root / "target"
                storage.mkdir()
                target.mkdir()
                zsync.i18n.set_lang(lang)
                out = io.StringIO()
                with mock.patch.object(zsync, "LOCAL_COPY_DIR", str(storage)), \
                        mock.patch.object(zsync, "TARGET_FOLDER", str(target)), \
                        mock.patch.object(zsync, "_is_interactive_stdin", return_value=True), \
                        mock.patch.object(zsync, "connect_zotero_client", return_value=client), \
                        mock.patch.object(zsync, "collect_all_attachments", return_value=([], {}, {})), \
                        mock.patch.object(zsync, "build_duplicate_groups", return_value=groups), \
                        mock.patch.object(zsync, "delete_attachment_keys") as delete_mock, \
                        mock.patch("builtins.input", return_value="no"), \
                        contextlib.redirect_stdout(out):
                    rc = zsync.run_duplicate_cleanup_mode(execute=True)

                self.assertEqual(rc, 0)
                delete_mock.assert_not_called()
                output = out.getvalue()
                for phrase in expected_phrases:
                    self.assertIn(phrase, output)

    def test_nonzero_exit_code_when_deleted_err_gt_zero_and_main_propagates(self):
        client = _FakeDriveZotero()
        out = io.StringIO()
        with tempfile.TemporaryDirectory() as temp_dir, \
                mock.patch.object(zsync, "TARGET_FOLDER", temp_dir), \
                mock.patch.object(zsync, "_is_interactive_stdin", return_value=True), \
                mock.patch.object(zsync, "connect_zotero_client", return_value=client), \
                mock.patch.object(zsync, "collect_all_attachments", return_value=([], {}, {})), \
                mock.patch.object(zsync, "build_duplicate_groups", return_value=self._sample_groups()), \
                mock.patch.object(zsync, "extract_pdf_content_preview", side_effect=self._sample_preview), \
                mock.patch.object(zsync, "delete_attachment_keys", return_value=(0, 1)) as delete_mock, \
                mock.patch("builtins.input", return_value="yes"), \
                contextlib.redirect_stdout(out):
            rc = zsync.run_duplicate_cleanup_mode(execute=True)

        self.assertEqual(rc, 1)
        delete_mock.assert_called_once_with(client, ["DUP1"], dry_run=False)
        self.assertIn("1 error(s)", out.getvalue())

        # main() propagates the return code from run_duplicate_cleanup_mode
        with mock.patch.object(zsync, "run_duplicate_cleanup_mode", return_value=1):
            self.assertEqual(zsync.main(["remove-duplicates", "--apply"]), 1)
        with mock.patch.object(zsync, "run_duplicate_cleanup_mode", return_value=0):
            self.assertEqual(zsync.main(["remove-duplicates", "--apply"]), 0)


if __name__ == "__main__":
    unittest.main()
