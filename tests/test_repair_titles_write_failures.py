"""Unit tests for Zotero API write failure tracking and reporting in repair-titles."""

from __future__ import annotations

import io
import os
import tempfile
import unittest
from contextlib import ExitStack, redirect_stdout
from unittest.mock import patch

import zotero_i18n as i18n
import zotero_sync_webdav as zsync


def _make_institutional_parent(key: str, *, version: int = 5, tags: list[dict] | None = None) -> dict:
    return {
        "key": key,
        "version": version,
        "data": {
            "key": key,
            "version": version,
            "itemType": "journalArticle",
            "title": "UNIVERSIDADE DO ESTADO DA BAHIA - UNEB",
            "libraryCatalog": "Zotero",
            "tags": list(tags or []),
        },
    }


def _make_attachment(key: str, filename: str, *, parent: str) -> dict:
    return {
        "key": key,
        "version": 1,
        "data": {
            "key": key,
            "version": 1,
            "itemType": "attachment",
            "linkMode": "imported_file",
            "contentType": "application/pdf",
            "title": filename,
            "filename": filename,
            "path": f"storage:{filename}",
            "parentItem": parent,
            "collections": [],
        },
    }


class _FakeZoteroClient:
    """Minimal fake Zotero client; actual writes are intercepted via update_zotero_items_batch."""


class RepairTitlesWriteFailureTests(unittest.TestCase):
    """Verify write failures in repair helpers are tracked in stats and reported by repair-titles."""

    def tearDown(self):
        i18n.set_lang(None)

    def _run_repair_mode(
        self,
        *,
        attachments: list[dict],
        bibliographic_items: list[dict],
        dry_run: bool,
        batch_side_effect,
        lang: str = "en",
        extra_patches: list | None = None,
    ) -> tuple[int, str]:
        i18n.set_lang(lang)
        out = io.StringIO()
        with ExitStack() as stack:
            stack.enter_context(patch.object(zsync, "load_config"))
            stack.enter_context(patch.object(zsync, "check_environment_requirements", return_value=None))
            stack.enter_context(patch.object(zsync, "connect_zotero_client", return_value=_FakeZoteroClient()))
            stack.enter_context(
                patch.object(zsync, "collect_all_attachments", return_value=(attachments, set(), {}))
            )
            stack.enter_context(
                patch.object(zsync, "collect_all_bibliographic_items", return_value=bibliographic_items)
            )
            stack.enter_context(
                patch.object(
                    zsync,
                    "load_title_review_state",
                    side_effect=lambda *_a, **_kw: {"tagged": {}, "dismissed": {}},
                )
            )
            stack.enter_context(patch.object(zsync, "save_title_review_state"))
            stack.enter_context(patch.object(zsync, "load_pdf_title_cache", return_value={}))
            stack.enter_context(patch.object(zsync, "save_pdf_title_cache"))
            stack.enter_context(patch.object(zsync, "load_catalog_card_cache", return_value={}))
            stack.enter_context(patch.object(zsync, "save_catalog_card_cache"))
            stack.enter_context(
                patch.object(zsync, "update_zotero_items_batch", side_effect=batch_side_effect)
            )
            for p in extra_patches or []:
                stack.enter_context(p)
            with redirect_stdout(out):
                rc = zsync.run_repair_titles_mode(dry_run=dry_run)
        return rc, out.getvalue()

    def test_total_title_repair_failure_records_stats_and_exits_1_in_en_and_pt(self):
        p1 = _make_institutional_parent("PAR001")
        p2 = _make_institutional_parent("PAR002")
        attachments = [
            _make_attachment("ATT001", "Estudo Clinico Detalhado 01 - Silva 2024.pdf", parent="PAR001"),
            _make_attachment("ATT002", "Estudo Clinico Detalhado 02 - Costa 2024.pdf", parent="PAR002"),
        ]

        # Direct helper check: preserves list[dict] return contract and populates stats.
        stats: dict = {}
        with patch.object(
            zsync,
            "update_zotero_items_batch",
            return_value={
                "confirmed": {},
                "failed": {
                    "PAR001": {"code": 403, "message": "Write access denied"},
                    "PAR002": RuntimeError("Connection timed out"),
                },
            },
        ), self.assertLogs(level="WARNING"):
            applied = zsync.repair_institutional_parent_titles(
                _FakeZoteroClient(),
                attachments,
                {"PAR001": p1, "PAR002": p2},
                stats,
                apply=True,
                include_pdf_fallback=False,
            )

        self.assertEqual(applied, [])
        self.assertEqual(stats["repair_write_failures"], 2)
        self.assertEqual(
            stats["repair_write_failure_items"],
            [
                {"stage": "title_repair", "item_key": "PAR001", "error": "HTTP 403: Write access denied"},
                {"stage": "title_repair", "item_key": "PAR002", "error": "Connection timed out"},
            ],
        )

        # CLI check in both English and Portuguese.
        def _fail_all(_zot, entries, **_kwargs):
            return {
                "confirmed": {},
                "failed": {
                    entry["key"]: {"code": 403, "message": "Write access denied"}
                    for entry in entries
                },
            }

        for lang, expected_stage, expected_summary, expected_hint in (
            (
                "en",
                "title repair",
                "All 2 planned Zotero write(s) failed",
                "ZOTERO_API_KEY",
            ),
            (
                "pt",
                "reparo de título",
                "Todas as 2 gravação(ões) planejada(s) no Zotero falharam",
                "ZOTERO_API_KEY",
            ),
        ):
            with self.subTest(lang=lang), self.assertLogs(level="WARNING"):
                rc, output = self._run_repair_mode(
                    attachments=attachments,
                    bibliographic_items=[
                        _make_institutional_parent("PAR001"),
                        _make_institutional_parent("PAR002"),
                    ],
                    dry_run=False,
                    batch_side_effect=_fail_all,
                    lang=lang,
                    extra_patches=[
                        patch.object(zsync, "plan_catalog_card_enrichments", return_value=[]),
                        patch.object(zsync, "plan_manual_title_reviews", return_value=[]),
                    ],
                )
            self.assertEqual(rc, 1)
            self.assertNotIn(i18n.t("repair.none_found", lang=lang), output)
            self.assertNotIn(i18n.t("repair.applied_done", lang=lang), output)
            self.assertIn("PAR001", output)
            self.assertIn("PAR002", output)
            self.assertIn(expected_stage, output)
            self.assertIn("HTTP 403: Write access denied", output)
            self.assertIn(expected_summary, output)
            self.assertIn(expected_hint, output)

    def test_partial_title_repair_failure_prints_applied_and_failed_and_exits_1(self):
        attachments = [
            _make_attachment("ATT001", "Estudo Clinico Detalhado 01 - Silva 2024.pdf", parent="PAR001"),
            _make_attachment("ATT002", "Estudo Clinico Detalhado 02 - Costa 2024.pdf", parent="PAR002"),
        ]

        def _partial_fail(_zot, entries, **_kwargs):
            confirmed = {}
            failed = {}
            for entry in entries:
                if entry["key"] == "PAR001":
                    confirmed["PAR001"] = {
                        "data": dict(entry["payload"]),
                        "version": 6,
                        "unchanged": False,
                    }
                else:
                    failed[entry["key"]] = {"code": 429, "message": "Rate limit exceeded"}
            return {"confirmed": confirmed, "failed": failed}

        for lang, expected_summary in (
            ("en", "Repairs incomplete: 1 write(s) succeeded, 1 failed."),
            ("pt", "Reparos incompletos: 1 gravação(ões) concluída(s), 1 falha(s)."),
        ):
            with self.subTest(lang=lang), self.assertLogs(level="WARNING"):
                rc, output = self._run_repair_mode(
                    attachments=attachments,
                    bibliographic_items=[
                        _make_institutional_parent("PAR001"),
                        _make_institutional_parent("PAR002"),
                    ],
                    dry_run=False,
                    batch_side_effect=_partial_fail,
                    lang=lang,
                    extra_patches=[
                        patch.object(zsync, "plan_catalog_card_enrichments", return_value=[]),
                        patch.object(zsync, "plan_manual_title_reviews", return_value=[]),
                    ],
                )
            self.assertEqual(rc, 1)
            self.assertIn("PAR001", output)
            self.assertIn("Estudo Clinico Detalhado 01 - Silva 2024", output)
            self.assertIn("PAR002", output)
            self.assertIn("HTTP 429: Rate limit exceeded", output)
            self.assertIn(expected_summary, output)
            self.assertNotIn(i18n.t("repair.applied_done", lang=lang), output)
            self.assertNotIn(i18n.t("repair.none_found", lang=lang), output)

    def test_catalog_card_enrichment_write_failure_records_stats_and_exits_1(self):
        parent = _make_institutional_parent("CAT001")
        plan_entry = {
            "parent_key": "CAT001",
            "source": "catalog_card",
            "itemType": "book",
            "old_title": "Documento Sem Titulo",
            "new_title": "Historia da Ciencia",
            "metadata": {"itemType": "book", "title": "Historia da Ciencia", "publisher": "Editora X"},
        }

        stats: dict = {}
        with patch.object(zsync, "plan_catalog_card_enrichments", return_value=[plan_entry]), \
                patch.object(
                    zsync,
                    "update_zotero_items_batch",
                    return_value={"confirmed": {}, "failed": {"CAT001": RuntimeError("500 Internal Server Error")}},
                ), \
                self.assertLogs(level="WARNING"):
            applied = zsync.enrich_fallback_parents_from_catalog_card(
                _FakeZoteroClient(),
                [],
                {"CAT001": parent},
                stats,
                apply=True,
            )

        self.assertEqual(applied, [])
        self.assertEqual(stats["repair_write_failures"], 1)
        self.assertEqual(
            stats["repair_write_failure_items"],
            [
                {
                    "stage": "catalog_enrichment",
                    "item_key": "CAT001",
                    "error": "500 Internal Server Error",
                }
            ],
        )

        with self.assertLogs(level="WARNING"):
            rc, output = self._run_repair_mode(
                attachments=[],
                bibliographic_items=[_make_institutional_parent("CAT001")],
                dry_run=False,
                batch_side_effect=lambda _zot, entries, **_kw: {
                    "confirmed": {},
                    "failed": {e["key"]: RuntimeError("500 Internal Server Error") for e in entries},
                },
                lang="en",
                extra_patches=[
                    patch.object(zsync, "plan_institutional_title_repairs", return_value=[]),
                    patch.object(zsync, "plan_catalog_card_enrichments", return_value=[plan_entry]),
                    patch.object(zsync, "plan_manual_title_reviews", return_value=[]),
                ],
            )
        self.assertEqual(rc, 1)
        self.assertNotIn(i18n.t("repair.none_found", lang="en"), output)
        self.assertIn("CAT001", output)
        self.assertIn("catalog enrichment", output)
        self.assertIn("500 Internal Server Error", output)

    def test_sync_title_review_tags_add_and_remove_failures_record_stats_and_exit_1(self):
        parent_add = _make_institutional_parent("TAGADD1")
        parent_remove = _make_institutional_parent(
            "TAGREM1",
            tags=[{"tag": zsync.REVIEW_TITLE_TAG}],
        )
        review_entry = {
            "parent_key": "TAGADD1",
            "reason": "ambiguous_title",
            "title": "UNIVERSIDADE DO ESTADO DA BAHIA - UNEB",
            "attachment_name": "scan001.pdf",
        }

        stats: dict = {}
        with tempfile.TemporaryDirectory() as td:
            state_path = os.path.join(td, "state.json")
            with patch.object(zsync, "plan_manual_title_reviews", return_value=[review_entry]), \
                    patch.object(
                        zsync,
                        "update_zotero_items_batch",
                        side_effect=[
                            {"confirmed": {}, "failed": {"TAGADD1": {"code": 403, "message": "Forbidden add"}}},
                            {"confirmed": {}, "failed": {"TAGREM1": {"code": 412, "message": "Version conflict"}}},
                        ],
                    ), \
                    self.assertLogs(level="WARNING"):
                reviews = zsync.sync_title_review_tags(
                    _FakeZoteroClient(),
                    [],
                    {"TAGADD1": parent_add, "TAGREM1": parent_remove},
                    stats,
                    apply=True,
                    state_path=state_path,
                )

        # Return contract remains list[dict] containing reviews.
        self.assertEqual(reviews, [review_entry])
        self.assertEqual(stats["repair_write_failures"], 2)
        self.assertEqual(
            stats["repair_write_failure_items"],
            [
                {"stage": "review_tag_add", "item_key": "TAGADD1", "error": "HTTP 403: Forbidden add"},
                {"stage": "review_tag_remove", "item_key": "TAGREM1", "error": "HTTP 412: Version conflict"},
            ],
        )

        # End-to-end through run_repair_titles_mode(dry_run=False).
        def _fail_tags(_zot, entries, **_kwargs):
            return {
                "confirmed": {},
                "failed": {
                    entry["key"]: {"code": 403, "message": f"Denied for {entry['key']}"}
                    for entry in entries
                },
            }

        with self.assertLogs(level="WARNING"):
            rc, output = self._run_repair_mode(
                attachments=[],
                bibliographic_items=[
                    _make_institutional_parent("TAGADD1"),
                    _make_institutional_parent("TAGREM1", tags=[{"tag": zsync.REVIEW_TITLE_TAG}]),
                ],
                dry_run=False,
                batch_side_effect=_fail_tags,
                lang="en",
                extra_patches=[
                    patch.object(zsync, "plan_institutional_title_repairs", return_value=[]),
                    patch.object(zsync, "plan_catalog_card_enrichments", return_value=[]),
                    patch.object(zsync, "plan_manual_title_reviews", return_value=[review_entry]),
                ],
            )
        self.assertEqual(rc, 1)
        self.assertIn("TAGADD1", output)
        self.assertIn("TAGREM1", output)
        self.assertIn("review tag addition", output)
        self.assertIn("review tag removal", output)
        self.assertNotIn(i18n.t("repair.applied_done", lang="en"), output)

    def test_dry_run_and_successful_apply_preserve_output_and_return_0(self):
        attachments = [
            _make_attachment("ATT001", "Estudo Clinico Detalhado 01 - Silva 2024.pdf", parent="PAR001"),
        ]

        # Dry run must not write and must return 0 with repair.dry_run_done.
        rc_dry, out_dry = self._run_repair_mode(
            attachments=attachments,
            bibliographic_items=[_make_institutional_parent("PAR001")],
            dry_run=True,
            batch_side_effect=AssertionError("update_zotero_items_batch must not run during dry-run"),
            lang="en",
            extra_patches=[
                patch.object(zsync, "plan_catalog_card_enrichments", return_value=[]),
                patch.object(zsync, "plan_manual_title_reviews", return_value=[]),
            ],
        )
        self.assertEqual(rc_dry, 0)
        self.assertIn(i18n.t("repair.dry_run_done", lang="en"), out_dry)

        # Successful apply returns 0 with repair.applied_done.
        def _succeed_all(_zot, entries, **_kwargs):
            return {
                "confirmed": {
                    entry["key"]: {"data": dict(entry["payload"]), "version": 6, "unchanged": False}
                    for entry in entries
                },
                "failed": {},
            }

        rc_ok, out_ok = self._run_repair_mode(
            attachments=attachments,
            bibliographic_items=[_make_institutional_parent("PAR001")],
            dry_run=False,
            batch_side_effect=_succeed_all,
            lang="en",
            extra_patches=[
                patch.object(zsync, "plan_catalog_card_enrichments", return_value=[]),
                patch.object(zsync, "plan_manual_title_reviews", return_value=[]),
            ],
        )
        self.assertEqual(rc_ok, 0)
        self.assertIn(i18n.t("repair.applied_done", lang="en"), out_ok)

        # No repairs needed returns 0 with repair.none_found.
        rc_none, out_none = self._run_repair_mode(
            attachments=[],
            bibliographic_items=[],
            dry_run=False,
            batch_side_effect=AssertionError("No writes should occur when nothing is planned"),
            lang="en",
            extra_patches=[
                patch.object(zsync, "plan_institutional_title_repairs", return_value=[]),
                patch.object(zsync, "plan_catalog_card_enrichments", return_value=[]),
                patch.object(zsync, "plan_manual_title_reviews", return_value=[]),
            ],
        )
        self.assertEqual(rc_none, 0)
        self.assertIn(i18n.t("repair.none_found", lang="en"), out_none)

    def test_error_summary_redacts_api_keys(self):
        secret_key = "SUPERSECRETZOTEROKEY999"
        attachments = [
            _make_attachment("ATT001", "Estudo Clinico Detalhado 01 - Silva 2024.pdf", parent="PAR001"),
        ]

        def _fail_with_secret(_zot, entries, **_kwargs):
            return {
                "confirmed": {},
                "failed": {
                    entry["key"]: RuntimeError(
                        f"403 Forbidden for Zotero-API-Key: {secret_key} "
                        f"(https://api.zotero.org/users/1/items?key=INLINEKEY123)"
                    )
                    for entry in entries
                },
            }

        with patch.object(zsync, "API_KEY", secret_key), self.assertLogs(level="WARNING"):
            rc, output = self._run_repair_mode(
                attachments=attachments,
                bibliographic_items=[_make_institutional_parent("PAR001")],
                dry_run=False,
                batch_side_effect=_fail_with_secret,
                lang="en",
                extra_patches=[
                    patch.object(zsync, "plan_catalog_card_enrichments", return_value=[]),
                    patch.object(zsync, "plan_manual_title_reviews", return_value=[]),
                ],
            )
        self.assertEqual(rc, 1)
        self.assertNotIn(secret_key, output)
        self.assertNotIn("INLINEKEY123", output)
        self.assertIn("***", output)


if __name__ == "__main__":
    unittest.main()
