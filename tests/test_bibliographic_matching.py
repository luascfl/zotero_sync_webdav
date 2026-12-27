import importlib
import json
import os
import subprocess
import tempfile
import threading
import time
import unittest
import unittest.mock
from pathlib import Path


_TEMP_DIR = tempfile.TemporaryDirectory()
_TARGET_DIR = Path(_TEMP_DIR.name) / "target"
_TARGET_DIR.mkdir()
_ENV_FILE = Path(_TEMP_DIR.name) / "zotero_sync.env"
_ENV_FILE.write_text(
    "ZOTERO_LIBRARY_ID=1\n"
    "ZOTERO_LIBRARY_TYPE=user\n"
    "ZOTERO_API_KEY=dummy\n"
    f"ZOTERO_SYNC_TARGET_FOLDER={_TARGET_DIR}\n",
    encoding="utf-8",
)
os.environ["ZOTERO_ENV_FILE"] = str(_ENV_FILE)

zsync = importlib.import_module("zotero_sync_webdav")


def make_item(
    key,
    title,
    *,
    doi="",
    date="",
    creators=None,
    date_added="2025-01-01T00:00:00Z",
    item_type="journalArticle",
):
    return {
        "key": key,
        "data": {
            "key": key,
            "itemType": item_type,
            "title": title,
            "DOI": doi,
            "date": date,
            "creators": list(creators or []),
            "dateAdded": date_added,
        },
    }



def make_attachment(
    key,
    filename,
    *,
    parent_key="",
    link_mode="imported_file",
    content_type="application/pdf",
    title=None,
    path=None,
):
    data = {
        "key": key,
        "itemType": "attachment",
        "title": title if title is not None else filename,
        "linkMode": link_mode,
        "contentType": content_type,
    }
    if filename is not None:
        data["filename"] = filename
    if parent_key:
        data["parentItem"] = parent_key
    if path is not None:
        data["path"] = path
    return {"key": key, "data": data}

class BibliographicMatchingTests(unittest.TestCase):
    def setUp(self):
        isolated = tempfile.TemporaryDirectory()
        self.addCleanup(isolated.cleanup)
        for name, value in (
            ("QUARANTINE_DIR", os.path.join(isolated.name, "quarantine")),
            ("DUPLICATE_ACTIONS_LOG", os.path.join(isolated.name, "actions.jsonl")),
        ):
            patcher = unittest.mock.patch.object(zsync, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_truncated_zotero_filename_selects_existing_parent(self):
        index = zsync.build_bibliographic_parent_index([
            make_item(
                "8W8XDT6E",
                "A situação atual dos cursos de licenciatura no Brasil frente à hegemonia da educação mercantil e empresarial",
                doi="10.14244/198271991355",
            )
        ])

        parent, candidates = zsync.select_parent_for_new_attachment(
            "A situação atual dos cursos de licenciatura no Brasil frente à hegemonia da - Diniz-Pereira 2015 (1).pdf",
            index,
        )

        self.assertEqual(parent["key"], "8W8XDT6E")
        self.assertEqual(len(candidates), 1)

    def test_truncated_oficinas_filename_selects_existing_parent_without_attachment(self):
        index = zsync.build_bibliographic_parent_index([
            make_item(
                "AWKA6AM8",
                "Oficinas de identidade com adolescentes: relato de experiência de um projeto de extensão",
                doi="10.35700/ca.2021.ano8n14.p117-121.3050",
            )
        ])

        parent, candidates = zsync.select_parent_for_new_attachment(
            "Oficinas de identidade com adolescentes relato de experiência de um projeto de -  2021 1.pdf",
            index,
        )

        self.assertEqual(parent["key"], "AWKA6AM8")
        self.assertEqual(len(candidates), 1)

    def test_duplicate_bibliographic_candidates_block_automatic_parent_selection(self):
        title = "Oficinas de identidade com adolescentes: relato de experiência de um projeto de extensão"
        index = zsync.build_bibliographic_parent_index([
            make_item("AWKA6AM8", title, date_added="2025-11-02T20:12:21Z"),
            make_item("YUV3E6U5", title, date_added="2026-05-08T18:21:40Z"),
        ])

        parent, candidates = zsync.select_parent_for_new_attachment(
            "Oficinas de identidade com adolescentes relato de experiência de um projeto de -  2021 1.pdf",
            index,
        )

        self.assertIsNone(parent)
        self.assertEqual({candidate["key"] for candidate in candidates}, {"AWKA6AM8", "YUV3E6U5"})

    def test_roman_numeral_series_titles_do_not_match_other_parts(self):
        title_i = "O processo de ensinagem no grau superior I"
        title_ii = "O processo de ensinagem no grau superior II"
        index = zsync.build_bibliographic_parent_index([
            make_item("PART1", title_i),
        ])

        parent, candidates = zsync.select_parent_for_new_attachment(
            f"{title_ii}.pdf",
            index,
        )

        self.assertIsNone(parent)
        self.assertEqual(candidates, [])

    def test_same_title_with_different_item_types_is_not_duplicate_risk(self):
        title = "O que é a Psicologia"
        index = zsync.build_bibliographic_parent_index([
            make_item("BOOK0001", title, item_type="book", date_added="2025-11-02T20:12:21Z"),
            make_item("SLIDE001", title, item_type="presentation", date_added="2026-05-08T18:21:40Z"),
        ])

        parent, candidates = zsync.select_parent_for_new_attachment(
            "O que é a Psicologia.pdf",
            index,
        )

        self.assertIsNone(parent)
        self.assertEqual(candidates, [])

    def test_leading_author_year_filename_can_match_book_title(self):
        index = zsync.build_bibliographic_parent_index([
            make_item("BOOK1234", "Compreender o Behaviorismo Comportamento, Cultura e Evolução")
        ])

        parent, candidates = zsync.select_parent_for_new_attachment(
            "Baum (2019) Compreender o Behaviorismo Comportamento, Cultura e Evolução - 3ª ed.-30-41.pdf",
            index,
        )

        self.assertEqual(parent["key"], "BOOK1234")
        self.assertEqual(len(candidates), 1)

    def test_shared_topic_suffix_does_not_create_false_duplicate_risk(self):
        index = zsync.build_bibliographic_parent_index([
            make_item("YDAY3JHH", "Roteiro do trabalho final - Imagens sobre a fase adulta na velhice"),
            make_item("5JZ5VZEP", "Formulário e respostas completas - Imagens sobre a fase adulta na velhice"),
        ])

        parent, candidates = zsync.select_parent_for_new_attachment(
            "Imagens sobre a fase adulta na velhice - versão PDF enviada ao grupo em 15-12-2026.pdf",
            index,
        )

        self.assertIsNone(parent)
        self.assertEqual(candidates, [])

    def test_distinct_document_prefix_does_not_match_shorter_topic_title(self):
        index = zsync.build_bibliographic_parent_index([
            make_item("TOPIC001", "Imagens sobre a fase adulta na velhice"),
        ])

        parent, candidates = zsync.select_parent_for_new_attachment(
            "Roteiro do trabalho final - Imagens sobre a fase adulta na velhice.pdf",
            index,
        )

        self.assertIsNone(parent)
        self.assertEqual(candidates, [])

    def test_short_prefix_before_full_title_still_matches(self):
        index = zsync.build_bibliographic_parent_index([
            make_item("BOOK5678", "Título completo do livro acadêmico importante"),
        ])

        parent, candidates = zsync.select_parent_for_new_attachment(
            "Silva 2020 - Título completo do livro acadêmico importante.pdf",
            index,
        )

        self.assertIsNotNone(parent)
        self.assertEqual(parent["key"], "BOOK5678")
        self.assertEqual(len(candidates), 1)

    def test_copy_prefix_is_removed_before_parent_matching(self):
        index = zsync.build_bibliographic_parent_index([
            make_item("PARENT1", "Arquivo X e sua teoria principal")
        ])

        parent, candidates = zsync.select_parent_for_new_attachment(
            "Cópia de Arquivo X e sua teoria principal.pdf",
            index,
        )

        self.assertEqual(parent["key"], "PARENT1")
        self.assertEqual(len(candidates), 1)

    def test_fuzzy_match_near_threshold_preserves_exact_sequencematcher_behavior(self):
        base = "psicologia clinica e analise institucional contemporanea"
        # Two single-character edits: ratio = 2 * 54 / (56 + 56) = 0.9642... >= 0.92
        above_threshold = "psicologia clinica e analise instituciomal contemporanea"
        # Five substitutions: ratio = 2 * 51 / 112 = 0.9107... < 0.92
        below_threshold = "psicologia clinica e analise xnstitucionxz contemporanxz"

        expected_above = zsync.SequenceMatcher(None, above_threshold, base).ratio()
        self.assertGreaterEqual(expected_above, 0.92)

        expected_below = zsync.SequenceMatcher(None, below_threshold, base).ratio()
        self.assertLess(expected_below, 0.92)

        # Transposition with identical character counts (passes both upper bounds) but ratio < 0.92
        reordered = "analise institucional contemporanea psicologia clinica e"
        self.assertLess(zsync.SequenceMatcher(None, reordered, base).ratio(), 0.92)

        index = zsync.build_bibliographic_parent_index([make_item("FUZZY1", base)])
        matches = zsync.find_parent_candidates_for_pdf(f"{above_threshold}.pdf", index)
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["key"], "FUZZY1")
        self.assertEqual(matches[0]["score"], round(expected_above, 4))
        self.assertNotIn("_terminal_sequence_marker", matches[0])
        self.assertNotIn("_title_char_counts", matches[0])

        no_matches = zsync.find_parent_candidates_for_pdf(f"{below_threshold}.pdf", index)
        self.assertEqual(no_matches, [])
        self.assertEqual(zsync.find_parent_candidates_for_pdf(f"{reordered}.pdf", index), [])

    def test_terminal_sequence_marker_conflicts_block_matching_across_formats(self):
        part1 = "Historia da psicologia social no Brasil parte 1"
        part2 = "Historia da psicologia social no Brasil parte 2"

        index = zsync.build_bibliographic_parent_index([
            make_item("PART1", part1),
            make_item("PART2", part2),
        ])
        parent, candidates = zsync.select_parent_for_new_attachment(f"{part2}.pdf", index)
        self.assertEqual(parent["key"], "PART2")
        self.assertEqual([c["key"] for c in candidates], ["PART2"])

    def test_find_parent_candidates_supports_custom_entries_without_precomputed_fields(self):
        custom_index = [
            {
                "key": "CUSTOM1",
                "title": "Oficinas de identidade com adolescentes: relato de experiência",
                "normalized_title": "Oficinas de Identidade com Adolescentes: Relato de Experiência!",
                "itemType": "journalArticle",
                "dateAdded": "2025-01-01T00:00:00Z",
            },
            {
                "key": "CUSTOM2",
                "title": "Outro título completamente diferente sobre metodologia",
                "normalized_title": "outro titulo completamente diferente sobre metodologia",
                "itemType": "journalArticle",
                "dateAdded": "2025-01-02T00:00:00Z",
            },
        ]

        matches = zsync.find_parent_candidates_for_pdf(
            "Oficinas de identidade com adolescentes relato de experiência.pdf",
            custom_index,
        )

        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["key"], "CUSTOM1")
        self.assertEqual(matches[0]["score"], 1.0)
        self.assertNotIn("_terminal_sequence_marker", matches[0])
        self.assertNotIn("_title_char_counts", matches[0])

    def test_hot_loop_avoids_normalization_and_sequencematcher_for_unrelated_titles(self):
        unrelated_titles = [
            "Aspectos historicos da educacao infantil publica brasileira",
            "Metodologias quantitativas aplicadas a saude coletiva urbana",
            "Neurobiologia do sono e consolidacao da memoria declarativa",
            "Economia politica internacional e desenvolvimento regional",
            "Filosofia da ciencia contemporanea e epistemologia critica",
        ]
        index = zsync.build_bibliographic_parent_index([
            make_item(f"ITEM{i}", title) for i, title in enumerate(unrelated_titles)
        ])
        candidate = zsync.normalize_bibliographic_text(
            "Teoria da subjetividade e praticas clinicas em psicologia"
        )

        with unittest.mock.patch.object(
            zsync, "filename_title_candidates", return_value=[candidate]
        ), unittest.mock.patch.object(
            zsync,
            "normalize_bibliographic_text",
            wraps=zsync.normalize_bibliographic_text,
        ) as mock_norm, unittest.mock.patch.object(
            zsync,
            "SequenceMatcher",
            wraps=zsync.SequenceMatcher,
        ) as mock_sm:
            matches = zsync.find_parent_candidates_for_pdf("unrelated.pdf", index)

        self.assertEqual(matches, [])
        self.assertEqual(mock_norm.call_count, 0)
        self.assertEqual(mock_sm.call_count, 0)

    def test_indexed_parent_matching_matches_plain_list_linear_scan_parity(self):
        items = [
            make_item(
                "EXACT1",
                "Oficinas de identidade com adolescentes: relato de experiência de um projeto de extensão",
                date_added="2025-01-01T00:00:00Z",
            ),
            make_item(
                "EXACT2",
                "Oficinas de identidade com adolescentes: relato de experiência de um projeto de extensão",
                date_added="2025-02-01T00:00:00Z",
            ),
            make_item(
                "PREFIX1",
                "A situação atual dos cursos de licenciatura no Brasil frente à hegemonia da educação mercantil e empresarial",
                date_added="2025-01-03T00:00:00Z",
            ),
            make_item(
                "SUBSTR1",
                "Compreender o Behaviorismo Comportamento, Cultura e Evolução",
                date_added="2025-01-04T00:00:00Z",
            ),
            make_item(
                "SHORTTOK",
                "the art of war and the way of the sea for all",
                date_added="2025-01-05T00:00:00Z",
            ),
            make_item(
                "FUZZY1",
                "psicologia clinica e analise institucional contemporanea",
                date_added="2025-01-06T00:00:00Z",
            ),
            make_item(
                "SINGLETOK",
                "electroencephalographicalstudy",
                date_added="2025-01-07T00:00:00Z",
            ),
            make_item(
                "SEQ1",
                "Historia da psicologia social no Brasil parte 1",
                date_added="2025-01-08T00:00:00Z",
            ),
            make_item(
                "SEQ2",
                "Historia da psicologia social no Brasil parte 2",
                date_added="2025-01-09T00:00:00Z",
            ),
            make_item(
                "UNREL1",
                "Economia politica internacional e desenvolvimento regional",
                date_added="2025-01-10T00:00:00Z",
            ),
        ]
        indexed = zsync.build_bibliographic_parent_index(items)
        plain_list = list(indexed)
        self.assertIsInstance(indexed, zsync.BibliographicParentIndex)
        self.assertIs(type(plain_list), list)

        test_filenames = [
            # Exact match with duplicate items
            "Oficinas de identidade com adolescentes relato de experiência de um projeto de extensão.pdf",
            # Truncated prefix match
            "A situação atual dos cursos de licenciatura no Brasil frente à hegemonia da - Diniz-Pereira 2015 (1).pdf",
            # Word-bounded substring match with leading citation
            "Baum (2019) Compreender o Behaviorismo Comportamento, Cultura e Evolução - 3ª ed.-30-41.pdf",
            # Fallback short/stopword-only title with extra leading word
            "intro the art of war and the way of the sea for all.pdf",
            # Multi-word fuzzy typo above threshold
            "psicologia clinica e analise instituciomal contemporanea.pdf",
            # Single-token fuzzy typo above threshold (length 30, 1 substitution -> ratio 0.9667 >= 0.92)
            "electroencephalographicalstudx.pdf",
            # Terminal sequence marker conflict (must match SEQ2 only, never SEQ1)
            "Historia da psicologia social no Brasil parte 2.pdf",
            # Unmatched filename
            "Astronomia observacional de galaxias distantes e materia escura.pdf",
        ]

        for filename in test_filenames:
            with self.subTest(filename=filename):
                indexed_matches = zsync.find_parent_candidates_for_pdf(filename, indexed)
                linear_matches = zsync.find_parent_candidates_for_pdf(filename, plain_list)
                self.assertEqual(indexed_matches, linear_matches)

                indexed_sel = zsync.select_parent_for_new_attachment(filename, indexed)
                linear_sel = zsync.select_parent_for_new_attachment(filename, plain_list)
                self.assertEqual(indexed_sel, linear_sel)

    def test_large_library_parent_matching_avoids_full_scan_for_unmatched_and_exact_pdfs(self):
        items = [
            make_item(
                f"UNQ{i:04d}",
                f"alpha{i:04d} beta{i:04d} gamma{i:04d} delta{i:04d}",
                date_added=f"2025-01-{(i % 28) + 1:02d}T00:00:00Z",
            )
            for i in range(500)
        ]
        items.append(
            make_item(
                "UNQ0123_DUP",
                "alpha0123 beta0123 gamma0123 delta0123",
                date_added="2025-02-01T00:00:00Z",
            )
        )
        index = zsync.build_bibliographic_parent_index(items)

        with unittest.mock.patch.object(
            zsync,
            "_title_match_score_normalized",
            wraps=zsync._title_match_score_normalized,
        ) as mock_score:
            unmatched = zsync.find_parent_candidates_for_pdf(
                "Biologia marinha abissal e bioluminescencia pelagica.pdf",
                index,
            )
            self.assertEqual(unmatched, [])
            self.assertEqual(mock_score.call_count, 0)

        with unittest.mock.patch.object(
            zsync,
            "_title_match_score_normalized",
            wraps=zsync._title_match_score_normalized,
        ) as mock_score:
            exact_matches = zsync.find_parent_candidates_for_pdf(
                "alpha0123 beta0123 gamma0123 delta0123.pdf",
                index,
            )
            self.assertEqual([m["key"] for m in exact_matches], ["UNQ0123", "UNQ0123_DUP"])
            self.assertLess(mock_score.call_count, 10)

    def test_copy_variant_never_beats_clean_name(self):
        preferred = zsync.choose_non_copy_canonical_name(
            "Cópia de Arquivo X.pdf",
            "Arquivo X - Autor 2020.pdf",
        )

        self.assertEqual(preferred, "Arquivo X - Autor 2020.pdf")

    def test_numbered_copy_variant_does_not_become_canonical(self):
        preferred = zsync.choose_non_copy_canonical_name(
            "Arquivo X (1).pdf",
            "Arquivo X.pdf",
        )

        self.assertEqual(preferred, "Arquivo X.pdf")

    def test_plain_trailing_number_is_not_treated_as_copy_variant(self):
        self.assertFalse(zsync.is_copy_variant_filename("Slides 1.pdf"))
        self.assertEqual(zsync.canonical_duplicate_filename("Slides 1.pdf"), "Slides 1.pdf")


    def test_canonical_parent_pdf_filename_uses_title_author_year(self):
        item = make_item(
            "PARENT1",
            "A situação atual dos cursos de licenciatura no Brasil frente à hegemonia da educação mercantil e empresarial",
            date="2015-12",
            creators=[{"creatorType": "author", "lastName": "Diniz-Pereira"}],
        )

        filename = zsync.canonical_parent_pdf_filename(item)

        self.assertEqual(
            filename,
            "A situação atual dos cursos de licenciatura no Brasil frente à hegemonia da educação mercantil e empresarial - Diniz-Pereira 2015.pdf",
        )

    def test_canonical_parent_pdf_filename_removes_copy_markers(self):
        item = make_item(
            "PARENT1",
            "Cópia de Arquivo X (1)",
            date="2024",
            creators=[{"creatorType": "author", "name": "Maria Silva"}],
        )

        filename = zsync.canonical_parent_pdf_filename(item)

        self.assertEqual(filename, "Arquivo X - Silva 2024.pdf")

    def test_canonical_standalone_attachment_filename_strips_copy_markers(self):
        attachment = make_attachment(
            "ATT1",
            "Cópia de Campo da especularidade Clínica pulsional do bebê - Marie Couvert 2020 (1).pdf",
        )

        filename = zsync.canonical_standalone_attachment_filename(attachment)

        self.assertEqual(
            filename,
            "Campo da especularidade Clínica pulsional do bebê - Marie Couvert 2020.pdf",
        )

    def test_canonical_standalone_attachment_filename_ignores_child_attachments(self):
        attachment = make_attachment(
            "ATT1",
            "Cópia de Arquivo X.pdf",
            parent_key="PARENT1",
        )

        self.assertIsNone(zsync.canonical_standalone_attachment_filename(attachment))

    def test_parse_path_map_entries_parses_pairs(self):
        pairs = zsync.parse_path_map_entries([
            "/mnt/old=/mnt/new",
            "/vault a=/vault b",
        ])

        self.assertEqual(
            pairs,
            [("/mnt/old", "/mnt/new"), ("/vault a", "/vault b")],
        )

    def test_match_path_prefix_rewrites_vault_root(self):
        mapped, matched_root = zsync._match_path_prefix(
            "/mnt/old/vaults/a",
            [("/mnt/old", "/srv/obsidian")],
        )

        self.assertEqual(mapped, "/srv/obsidian/vaults/a")
        self.assertEqual(matched_root, "/srv/obsidian")

    def test_sanitize_obsidian_folder_name_replaces_invalid_chars(self):
        clean = zsync.sanitize_obsidian_folder_name('Pasta: "A/B"?', 'fallback')
        self.assertEqual(clean, "Pasta_ _A_B__")

    def test_parse_path_map_entries_rejects_invalid_rule(self):
        with self.assertRaises(SystemExit):
            zsync.parse_path_map_entries(["sem-separador"])

    def test_build_collection_path_model_creates_hierarchy(self):
        collections = [
            {"key": "ROOT", "data": {"name": "UNEB Psicologia 2025.2"}},
            {"key": "CHILD", "data": {"name": "Psicologia Social", "parentCollection": "ROOT"}},
        ]
        by_key, children, path_to_key = zsync.build_collection_path_model(collections)
        self.assertEqual(by_key["ROOT"]["relative_path"], "UNEB Psicologia 2025.2")
        self.assertEqual(by_key["CHILD"]["relative_path"], "UNEB Psicologia 2025.2/Psicologia Social")
        self.assertEqual(children[None], ["ROOT"])
        self.assertEqual(children["ROOT"], ["CHILD"])
        self.assertEqual(path_to_key["uneb psicologia 2025.2/psicologia social"], "CHILD")

    def test_attachment_target_location_uses_parent_collection(self):
        parent = make_item("PARENT1", "Título", creators=[{"creatorType": "author", "lastName": "Autor"}])
        parent["data"]["collections"] = ["COL1"]
        attachment = make_attachment("ATT1", "Arquivo.pdf", parent_key="PARENT1")
        collection_by_key = {
            "COL1": {"relative_path": "UNEB Psicologia 2025.2", "relative_parts": ["UNEB Psicologia 2025.2"]}
        }
        location = zsync.attachment_target_location(
            attachment,
            "Arquivo.pdf",
            {"PARENT1": parent},
            collection_by_key,
        )
        self.assertEqual(location["collection_key"], "COL1")
        self.assertEqual(location["relative_path"], "UNEB Psicologia 2025.2/Arquivo.pdf")

    def test_infer_collection_key_from_relative_path_uses_deepest_match(self):
        path_to_key = {
            "uneb psicologia 2025.2": "ROOT",
            "uneb psicologia 2025.2/psicologia social": "CHILD",
        }
        key = zsync.infer_collection_key_from_relative_path(
            "UNEB Psicologia 2025.2/Psicologia Social/Artigo.pdf",
            path_to_key,
        )
        self.assertEqual(key, "CHILD")


    def test_hash_match_selection_prefers_metadata_name_matching_drive(self):
        parent_a = make_item(
            "PARENTA",
            "O conceito de biopoder no pensamento de michel foucault",
            date="2017",
            creators=[{"creatorType": "author", "lastName": "Nogueira Furtado"}],
        )
        parent_b = make_item(
            "PARENTB",
            "O conceito de biopoder no pensamento de Michel Foucault",
            date="2016",
            creators=[{"creatorType": "author", "lastName": "Furtado"}],
        )
        attachments = {
            "ATTA": {"key": "ATTA", "data": {"key": "ATTA", "parentItem": "PARENTA"}},
            "ATTB": {"key": "ATTB", "data": {"key": "ATTB", "parentItem": "PARENTB"}},
        }
        parents = {
            "PARENTA": parent_a,
            "PARENTB": parent_b,
        }
        drive_name = "O conceito de biopoder no pensamento de Michel Foucault - Furtado 2016.pdf"

        entry = zsync.choose_hash_match_entry(
            [
                {"key": "ATTA", "filename": "O conceito de biopoder no pensamento de michel foucault - Nogueira Furtado 2017.pdf", "info": {}},
                {"key": "ATTB", "filename": drive_name, "info": {}},
            ],
            drive_name,
            attachments,
            parents,
        )

        self.assertEqual(entry["key"], "ATTB")

    def test_enforce_drive_canonical_name_deletes_same_hash_copy(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            folder = Path(temp_dir)
            canonical = folder / "Arquivo X.pdf"
            duplicate = folder / "Cópia de Arquivo X.pdf"
            content = b"same pdf content"
            canonical.write_bytes(content)
            duplicate.write_bytes(content)
            stats = {"pruned_drive_duplicates": 0, "renamed_webdav": 0}
            duplicate_hash = zsync.compute_sha256(str(duplicate), cache={})

            with unittest.mock.patch.object(zsync, "TARGET_FOLDER", temp_dir):
                result = zsync.enforce_drive_canonical_name(
                    str(duplicate),
                    canonical.name,
                    duplicate_hash,
                    stats,
                )

            self.assertEqual(Path(result), canonical)
            self.assertTrue(canonical.exists())
            self.assertFalse(duplicate.exists())
            self.assertEqual(stats["pruned_drive_duplicates"], 1)

    def test_enforce_drive_canonical_name_renames_copy_when_destination_absent(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            folder = Path(temp_dir)
            duplicate = folder / "Cópia de Arquivo X.pdf"
            duplicate.write_bytes(b"same pdf content")
            stats = {"pruned_drive_duplicates": 0, "renamed_webdav": 0}
            duplicate_hash = zsync.compute_sha256(str(duplicate), cache={})

            with unittest.mock.patch.object(zsync, "TARGET_FOLDER", temp_dir):
                result = zsync.enforce_drive_canonical_name(
                    str(duplicate),
                    "Arquivo X.pdf",
                    duplicate_hash,
                    stats,
                )

            self.assertEqual(Path(result), folder / "Arquivo X.pdf")
            self.assertTrue((folder / "Arquivo X.pdf").exists())
            self.assertFalse(duplicate.exists())
            self.assertEqual(stats["renamed_webdav"], 1)

    def test_rename_caso3_local_attachment_updates_bookkeeping_without_entry_info(self):
        entry_info = {"original": "Antigo.pdf", "dateModified": "2025-01-01T00:00:00Z"}
        entry = {
            "key": "ATT1",
            "path": "/tmp/storage/ATT1/Antigo.pdf",
            "filename": "Antigo.pdf",
            "info": entry_info,
        }
        key_to_path = {"ATT1": "/tmp/storage/ATT1/Antigo.pdf"}
        stats = {"renamed_local": 0}
        new_path = "/tmp/storage/ATT1/Canonico.pdf"
        attachment_item = {"key": "ATT1", "data": {"key": "ATT1", "filename": "Antigo.pdf"}}
        zot = object()

        with unittest.mock.patch.object(
            zsync, "rename_local_attachment", return_value=new_path
        ) as mock_rename, self.assertNoLogs(level="INFO"):
            result = zsync._rename_caso3_local_attachment(
                zot,
                "ATT1",
                "/tmp/storage/ATT1/Antigo.pdf",
                "Canonico.pdf",
                entry,
                key_to_path,
                stats,
                item=attachment_item,
                entry_info=entry_info,
                update_entry_info=False,
            )

        self.assertEqual(result, new_path)
        mock_rename.assert_called_once_with(
            zot,
            "ATT1",
            "/tmp/storage/ATT1/Antigo.pdf",
            "Canonico.pdf",
            item=attachment_item,
        )
        self.assertEqual(entry["path"], new_path)
        self.assertEqual(entry["filename"], "Canonico.pdf")
        self.assertEqual(key_to_path["ATT1"], new_path)
        self.assertEqual(stats["renamed_local"], 1)
        self.assertEqual(entry_info["original"], "Antigo.pdf")
        self.assertEqual(entry_info["dateModified"], "2025-01-01T00:00:00Z")

    def test_rename_caso3_local_attachment_updates_entry_info_and_logs(self):
        entry_info = {}
        entry = {
            "key": "ATT2",
            "path": "/tmp/storage/ATT2/Antigo.pdf",
            "filename": "Antigo.pdf",
            "info": entry_info,
        }
        key_to_path = {"ATT2": "/tmp/storage/ATT2/Antigo.pdf"}
        stats = {"renamed_local": 0}
        new_path = "/tmp/storage/ATT2/DriveNovo.pdf"

        with unittest.mock.patch.object(
            zsync, "rename_local_attachment", return_value=new_path
        ), self.assertLogs(level="INFO") as logs:
            result = zsync._rename_caso3_local_attachment(
                object(),
                "ATT2",
                "/tmp/storage/ATT2/Antigo.pdf",
                "DriveNovo.pdf",
                entry,
                key_to_path,
                stats,
                entry_info=entry_info,
                update_entry_info=True,
                log_message="[CASO 3] Zotero atualizado para o nome mais recente do drive: '%s'.",
            )

        self.assertEqual(result, new_path)
        self.assertEqual(entry["path"], new_path)
        self.assertEqual(entry["filename"], "DriveNovo.pdf")
        self.assertEqual(key_to_path["ATT2"], new_path)
        self.assertEqual(stats["renamed_local"], 1)
        self.assertEqual(entry_info["original"], "DriveNovo.pdf")
        self.assertTrue(entry_info["dateModified"].endswith("Z"))
        self.assertTrue(
            any(
                "[CASO 3] Zotero atualizado para o nome mais recente do drive: 'DriveNovo.pdf'." in msg
                for msg in logs.output
            )
        )

    def test_rename_caso3_local_attachment_noop_when_path_unchanged(self):
        entry_info = {"original": "Antigo.pdf", "dateModified": "2025-01-01T00:00:00Z"}
        original_path = "/tmp/storage/ATT3/Antigo.pdf"
        entry = {
            "key": "ATT3",
            "path": original_path,
            "filename": "Antigo.pdf",
            "info": entry_info,
        }
        key_to_path = {"ATT3": original_path}
        stats = {"renamed_local": 0}

        with unittest.mock.patch.object(
            zsync, "rename_local_attachment", return_value=original_path
        ), self.assertNoLogs(level="INFO"):
            result = zsync._rename_caso3_local_attachment(
                object(),
                "ATT3",
                original_path,
                "DriveNovo.pdf",
                entry,
                key_to_path,
                stats,
                entry_info=entry_info,
                update_entry_info=True,
                log_message="[CASO 3] Zotero atualizado para nome não-cópia do drive: '%s'.",
            )

        self.assertEqual(result, original_path)
        self.assertEqual(entry["path"], original_path)
        self.assertEqual(entry["filename"], "Antigo.pdf")
        self.assertEqual(key_to_path["ATT3"], original_path)
        self.assertEqual(stats["renamed_local"], 0)
        self.assertEqual(entry_info["original"], "Antigo.pdf")
        self.assertEqual(entry_info["dateModified"], "2025-01-01T00:00:00Z")

    def test_canonicalize_caso3_drive_file_updates_path_name_and_logs(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            folder = Path(temp_dir)
            duplicate = folder / "Cópia de Arquivo X.pdf"
            duplicate.write_bytes(b"same pdf content")
            stats = {"pruned_drive_duplicates": 0, "renamed_webdav": 0}
            duplicate_hash = zsync.compute_sha256(str(duplicate), cache={})
            drive_scan = unittest.mock.MagicMock()

            with unittest.mock.patch.object(zsync, "TARGET_FOLDER", temp_dir), self.assertLogs(level="INFO") as logs:
                new_path, new_name = zsync._canonicalize_caso3_drive_file(
                    str(duplicate),
                    duplicate.name,
                    "Arquivo X.pdf",
                    duplicate_hash,
                    stats,
                    "[CASO 3] Drive atualizado para nome canônico por metadados: '%s'.",
                    drive_scan=drive_scan,
                )

            self.assertEqual(Path(new_path), folder / "Arquivo X.pdf")
            self.assertEqual(new_name, "Arquivo X.pdf")
            self.assertTrue((folder / "Arquivo X.pdf").exists())
            self.assertFalse(duplicate.exists())
            self.assertEqual(stats["renamed_webdav"], 1)
            drive_scan.invalidate.assert_called_once_with()
            self.assertTrue(
                any(
                    "[CASO 3] Drive atualizado para nome canônico por metadados: 'Arquivo X.pdf'." in msg
                    for msg in logs.output
                )
            )

    def test_canonicalize_caso3_drive_file_noop_when_path_unchanged(self):
        original_path = "/tmp/drive/Arquivo X.pdf"
        stats = {"pruned_drive_duplicates": 0, "renamed_webdav": 0}
        drive_scan = unittest.mock.MagicMock()

        with unittest.mock.patch.object(
            zsync, "enforce_drive_canonical_name", return_value=original_path
        ), self.assertNoLogs(level="INFO"):
            new_path, new_name = zsync._canonicalize_caso3_drive_file(
                original_path,
                "Arquivo X.pdf",
                "Arquivo X.pdf",
                "deadbeef",
                stats,
                "[CASO 3] Drive atualizado para o nome mais recente do Zotero: '%s'.",
                drive_scan=drive_scan,
            )

        self.assertEqual(new_path, original_path)
        self.assertEqual(new_name, "Arquivo X.pdf")
        self.assertEqual(stats["renamed_webdav"], 0)
        drive_scan.invalidate.assert_not_called()

    def test_apply_caso3_zotero_preferred_name_copy_branch_renames_local_and_drive(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            folder = Path(temp_dir)
            drive_copy = folder / "Cópia de Canonico.pdf"
            drive_copy.write_bytes(b"same pdf content")
            file_hash = zsync.compute_sha256(str(drive_copy), cache={})
            entry = {
                "key": "ATT10",
                "path": "/tmp/storage/ATT10/LocalVelho.pdf",
                "filename": "LocalVelho.pdf",
                "info": {"original": "Canonico.pdf"},
            }
            key_to_path = {"ATT10": "/tmp/storage/ATT10/LocalVelho.pdf"}
            stats = {"renamed_local": 0, "pruned_drive_duplicates": 0, "renamed_webdav": 0}
            drive_scan = unittest.mock.MagicMock()
            attachment_item = {"key": "ATT10", "data": {"key": "ATT10", "filename": "Canonico.pdf"}}
            zot = object()
            renamed_local = "/tmp/storage/ATT10/Canonico.pdf"
            log_msg = "[CASO 3] Nome de cópia no drive consolidado para canônico do Zotero: '%s'."

            with unittest.mock.patch.object(zsync, "TARGET_FOLDER", temp_dir), unittest.mock.patch.object(
                zsync, "rename_local_attachment", return_value=renamed_local
            ) as mock_rename, self.assertLogs(level="INFO") as logs:
                new_path, new_name, snapshot_dirty = zsync._apply_caso3_zotero_preferred_name(
                    zot,
                    "ATT10",
                    "/tmp/storage/ATT10/LocalVelho.pdf",
                    "LocalVelho.pdf",
                    "Canonico.pdf",
                    entry,
                    key_to_path,
                    str(drive_copy),
                    drive_copy.name,
                    file_hash,
                    stats,
                    log_msg,
                    item=attachment_item,
                    drive_scan=drive_scan,
                    snapshot_dirty=False,
                )

            mock_rename.assert_called_once_with(
                zot,
                "ATT10",
                "/tmp/storage/ATT10/LocalVelho.pdf",
                "Canonico.pdf",
                item=attachment_item,
            )
            self.assertEqual(Path(new_path), folder / "Canonico.pdf")
            self.assertEqual(new_name, "Canonico.pdf")
            self.assertTrue(snapshot_dirty)
            self.assertEqual(stats["renamed_local"], 1)
            self.assertEqual(stats["renamed_webdav"], 1)
            self.assertEqual(entry["path"], renamed_local)
            self.assertEqual(entry["filename"], "Canonico.pdf")
            self.assertEqual(key_to_path["ATT10"], renamed_local)
            drive_scan.invalidate.assert_called_once_with()
            self.assertTrue(
                any(
                    "[CASO 3] Nome de cópia no drive consolidado para canônico do Zotero: 'Canonico.pdf'." in msg
                    for msg in logs.output
                )
            )

    def test_apply_caso3_zotero_preferred_name_mtime_branch_skips_local_and_preserves_dirty(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            folder = Path(temp_dir)
            drive_old = folder / "NomeAntigo.pdf"
            drive_old.write_bytes(b"same pdf content")
            file_hash = zsync.compute_sha256(str(drive_old), cache={})
            entry = {
                "key": "ATT11",
                "path": "/tmp/storage/ATT11/ZoteroMaisNovo.pdf",
                "filename": "ZoteroMaisNovo.pdf",
                "info": {"original": "ZoteroMaisNovo.pdf"},
            }
            key_to_path = {"ATT11": "/tmp/storage/ATT11/ZoteroMaisNovo.pdf"}
            stats = {"renamed_local": 0, "pruned_drive_duplicates": 0, "renamed_webdav": 0}
            drive_scan = unittest.mock.MagicMock()
            log_msg = "[CASO 3] Drive atualizado para o nome mais recente do Zotero: '%s'."

            with unittest.mock.patch.object(zsync, "TARGET_FOLDER", temp_dir), unittest.mock.patch.object(
                zsync, "_rename_caso3_local_attachment"
            ) as mock_local_rename, self.assertLogs(level="INFO") as logs:
                new_path, new_name, snapshot_dirty = zsync._apply_caso3_zotero_preferred_name(
                    object(),
                    "ATT11",
                    "/tmp/storage/ATT11/ZoteroMaisNovo.pdf",
                    "ZoteroMaisNovo.pdf",
                    "ZoteroMaisNovo.pdf",
                    entry,
                    key_to_path,
                    str(drive_old),
                    drive_old.name,
                    file_hash,
                    stats,
                    log_msg,
                    drive_scan=drive_scan,
                    snapshot_dirty=False,
                )

            mock_local_rename.assert_not_called()
            self.assertEqual(Path(new_path), folder / "ZoteroMaisNovo.pdf")
            self.assertEqual(new_name, "ZoteroMaisNovo.pdf")
            self.assertFalse(snapshot_dirty)
            self.assertEqual(stats["renamed_local"], 0)
            self.assertEqual(stats["renamed_webdav"], 1)
            drive_scan.invalidate.assert_called_once_with()
            self.assertTrue(
                any(
                    "[CASO 3] Drive atualizado para o nome mais recente do Zotero: 'ZoteroMaisNovo.pdf'." in msg
                    for msg in logs.output
                )
            )

    def test_apply_caso3_zotero_preferred_name_preserves_dirty_when_local_rename_unchanged(self):
        original_local = "/tmp/storage/ATT12/LocalVelho.pdf"
        entry = {
            "key": "ATT12",
            "path": original_local,
            "filename": "LocalVelho.pdf",
            "info": {"original": "Canonico.pdf"},
        }
        key_to_path = {"ATT12": original_local}
        stats = {"renamed_local": 0, "pruned_drive_duplicates": 0, "renamed_webdav": 0}
        drive_scan = unittest.mock.MagicMock()
        log_msg = "[CASO 3] Drive atualizado para o nome mais recente do Zotero: '%s'."

        for incoming_dirty in (False, True):
            with unittest.mock.patch.object(
                zsync, "_rename_caso3_local_attachment", return_value=original_local
            ) as mock_local_rename, unittest.mock.patch.object(
                zsync, "_canonicalize_caso3_drive_file", return_value=("/tmp/drive/Canonico.pdf", "Canonico.pdf")
            ) as mock_canon:
                new_path, new_name, snapshot_dirty = zsync._apply_caso3_zotero_preferred_name(
                    object(),
                    "ATT12",
                    original_local,
                    "LocalVelho.pdf",
                    "Canonico.pdf",
                    entry,
                    key_to_path,
                    "/tmp/drive/DriveAntigo.pdf",
                    "DriveAntigo.pdf",
                    "deadbeef",
                    stats,
                    log_msg,
                    drive_scan=drive_scan,
                    snapshot_dirty=incoming_dirty,
                )

            mock_local_rename.assert_called_once()
            mock_canon.assert_called_once_with(
                "/tmp/drive/DriveAntigo.pdf",
                "DriveAntigo.pdf",
                "Canonico.pdf",
                "deadbeef",
                stats,
                log_msg,
                drive_scan=drive_scan,
            )
            self.assertEqual(new_path, "/tmp/drive/Canonico.pdf")
            self.assertEqual(new_name, "Canonico.pdf")
            self.assertEqual(snapshot_dirty, incoming_dirty)

    def test_preprocess_drive_copy_variants_renames_copy_before_sync(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            folder = Path(temp_dir)
            duplicate = folder / "Cópia de Arquivo X.pdf"
            duplicate.write_bytes(b"same pdf content")
            stats = {
                "renamed_webdav": 0,
                "pruned_drive_duplicates": 0,
                "preprocessed_drive_copy_variants": 0,
                "blocked_drive_copy_variants": 0,
            }
            with unittest.mock.patch.object(zsync, "TARGET_FOLDER", temp_dir):
                result = zsync.preprocess_drive_copy_variants([str(duplicate)], stats)

            self.assertEqual(result, [str(folder / "Arquivo X.pdf")])
            self.assertTrue((folder / "Arquivo X.pdf").exists())
            self.assertFalse(duplicate.exists())
            self.assertEqual(stats["preprocessed_drive_copy_variants"], 1)

    def test_preprocess_drive_copy_variants_blocks_when_collision_differs(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            folder = Path(temp_dir)
            canonical = folder / "Arquivo X.pdf"
            duplicate = folder / "Cópia de Arquivo X.pdf"
            canonical.write_bytes(b"a")
            duplicate.write_bytes(b"b")
            stats = {
                "renamed_webdav": 0,
                "pruned_drive_duplicates": 0,
                "preprocessed_drive_copy_variants": 0,
                "blocked_drive_copy_variants": 0,
            }
            with unittest.mock.patch.object(zsync, "TARGET_FOLDER", temp_dir):
                result = zsync.preprocess_drive_copy_variants([str(duplicate)], stats)

            self.assertEqual(result, [str(duplicate)])
            self.assertTrue(duplicate.exists())
            self.assertEqual(stats["blocked_drive_copy_variants"], 1)

    def test_bibliographic_duplicate_groups_use_doi_before_title(self):
        index = zsync.build_bibliographic_parent_index([
            make_item("OLDITEM1", "Título antigo grafia A", doi="https://doi.org/10.123/ABC"),
            make_item("NEWITEM2", "Título novo grafia B", doi="10.123/abc"),
        ])

        groups = zsync.build_bibliographic_duplicate_groups(index)

        self.assertEqual(len(groups), 1)
        self.assertEqual(groups[0]["identity"], ("doi", "10.123/abc"))
        self.assertEqual({item["key"] for item in groups[0]["items"]}, {"OLDITEM1", "NEWITEM2"})

    def test_title_only_duplicate_groups_are_separated_by_item_type(self):
        title = "O que é a Psicologia"
        index = zsync.build_bibliographic_parent_index([
            make_item("BOOK0001", title, item_type="book"),
            make_item("SLIDE001", title, item_type="presentation"),
        ])

        groups = zsync.build_bibliographic_duplicate_groups(index)

        self.assertEqual(groups, [])

    def test_duplicate_cleanup_keeper_prefers_pdf_over_empty_older_item(self):
        older = {"key": "OLD", "dateAdded": "2024-01-01T00:00:00Z"}
        newer_with_pdf = {"key": "NEW", "dateAdded": "2026-01-01T00:00:00Z"}

        keeper = zsync.choose_bibliographic_duplicate_keeper(
            [older, newer_with_pdf],
            {
                "OLD": {"pdf_hashes": set(), "pdf_filenames": []},
                "NEW": {"pdf_hashes": {"abc"}, "pdf_filenames": ["Arquivo X.pdf"]},
            },
        )

        self.assertEqual(keeper["key"], "NEW")

    def test_duplicate_cleanup_allows_redundant_pdf_hash_deletion(self):
        duplicate = {"key": "DUP", "doi": "10.123/x", "relations": {}}
        keeper = {"key": "KEEP", "doi": "10.123/x", "relations": {}}

        can_delete, reason = zsync.duplicate_item_can_be_deleted(
            duplicate,
            keeper,
            {"pdf_hashes": {"same"}, "unsafe_children": [], "missing_hash_attachments": []},
            {"pdf_hashes": {"same"}, "unsafe_children": [], "missing_hash_attachments": []},
        )

        self.assertTrue(can_delete, reason)

    def test_duplicate_cleanup_blocks_nonredundant_pdf_hash(self):
        duplicate = {"key": "DUP", "doi": "10.123/x", "relations": {}}
        keeper = {"key": "KEEP", "doi": "10.123/x", "relations": {}}

        can_delete, reason = zsync.duplicate_item_can_be_deleted(
            duplicate,
            keeper,
            {"pdf_hashes": {"different"}, "unsafe_children": [], "missing_hash_attachments": []},
            {"pdf_hashes": {"same"}, "unsafe_children": [], "missing_hash_attachments": []},
        )

        self.assertFalse(can_delete)
        self.assertIn("não redundante", reason)

    def test_duplicate_cleanup_blocks_title_only_metadata_when_all_items_are_empty(self):
        duplicate = {"key": "DUP", "doi": "", "relations": {}}
        keeper = {"key": "KEEP", "doi": "", "relations": {}}

        can_delete, reason = zsync.duplicate_item_can_be_deleted(
            duplicate,
            keeper,
            {"pdf_hashes": set(), "unsafe_children": [], "missing_hash_attachments": []},
            {"pdf_hashes": set(), "unsafe_children": [], "missing_hash_attachments": []},
        )

        self.assertFalse(can_delete)
        self.assertIn("sem DOI", reason)

    def test_duplicate_cleanup_allows_empty_duplicate_when_keeper_has_attachment(self):
        duplicate = {"key": "DUP", "doi": "", "relations": {}}
        keeper = {"key": "KEEP", "doi": "", "relations": {}}

        can_delete, reason = zsync.duplicate_item_can_be_deleted(
            duplicate,
            keeper,
            {
                "pdf_hashes": set(),
                "pdf_filenames": [],
                "unsafe_children": [],
                "missing_hash_attachments": [],
            },
            {
                "pdf_hashes": {"same"},
                "pdf_filenames": ["Arquivo.pdf"],
                "unsafe_children": [],
                "missing_hash_attachments": [],
            },
        )

        self.assertTrue(can_delete, reason)
        self.assertIn("sem anexos", reason)

    def test_duplicate_cleanup_allows_empty_duplicate_with_relations(self):
        duplicate = {
            "key": "DUP",
            "doi": "",
            "relations": {"dc:replaces": "http://zotero.org/users/1/items/OLD"},
        }
        keeper = {"key": "KEEP", "doi": "", "relations": {}}

        can_delete, reason = zsync.duplicate_item_can_be_deleted(
            duplicate,
            keeper,
            {
                "pdf_hashes": set(),
                "pdf_filenames": [],
                "unsafe_children": [],
                "missing_hash_attachments": [],
            },
            {
                "pdf_hashes": {"same"},
                "pdf_filenames": ["Arquivo.pdf"],
                "unsafe_children": [],
                "missing_hash_attachments": [],
            },
        )

        self.assertTrue(can_delete, reason)
        self.assertIn("sem anexos", reason)

    def test_duplicate_cleanup_merges_relations_before_deletion(self):
        class FakeZotero:
            def __init__(self):
                self.updated = []

            def update_item(self, item):
                self.updated.append(item)

        zot = FakeZotero()
        keeper_item = {
            "data": {
                "collections": [],
                "tags": [],
                "relations": {"dc:relation": "existing"},
            }
        }
        keeper = {"item": keeper_item}
        duplicate = {
            "collections": [],
            "tags": [],
            "relations": {
                "dc:relation": "new",
                "dc:replaces": "old",
            },
        }

        self.assertTrue(zsync.merge_duplicate_metadata_into_keeper(zot, keeper, duplicate))
        self.assertEqual(zot.updated, [keeper_item["data"]])
        self.assertEqual(keeper_item["data"]["relations"]["dc:relation"], ["existing", "new"])
        self.assertEqual(keeper_item["data"]["relations"]["dc:replaces"], "old")

    def test_stale_review_duplicate_tag_is_removed_when_item_no_longer_matches(self):
        class FakeZotero:
            def __init__(self):
                self.updated = []

            def update_item(self, item):
                self.updated.append(item)

        item = make_item("BOOK0001", "O que é a Psicologia", item_type="book")
        item["data"]["tags"] = [
            {"tag": zsync.REVIEW_DUPLICATE_TAG},
            {"tag": "preservar"},
        ]
        stats = {
            "current_review_duplicate_keys": set(),
            "review_tags_removed": 0,
        }

        zsync.clear_stale_review_duplicate_tags(
            FakeZotero(),
            zsync.build_bibliographic_parent_index([item]),
            stats,
        )

        self.assertEqual(item["data"]["tags"], [{"tag": "preservar"}])
        self.assertEqual(stats["review_tags_removed"], 1)

    def test_current_review_duplicate_tag_is_preserved(self):
        class FakeZotero:
            def __init__(self):
                self.updated = []

            def update_item(self, item):
                self.updated.append(item)

        item = make_item("BOOK0001", "O que é a Psicologia", item_type="book")
        item["data"]["tags"] = [{"tag": zsync.REVIEW_DUPLICATE_TAG}]
        stats = {
            "current_review_duplicate_keys": {"BOOK0001"},
            "review_tags_removed": 0,
        }

        zsync.clear_stale_review_duplicate_tags(
            FakeZotero(),
            zsync.build_bibliographic_parent_index([item]),
            stats,
        )

        self.assertEqual(item["data"]["tags"], [{"tag": zsync.REVIEW_DUPLICATE_TAG}])
        self.assertEqual(stats["review_tags_removed"], 0)

    def test_clear_stale_review_duplicate_tags_accepts_raw_items_and_parent_index_identically(self):
        class FakeZotero:
            def __init__(self):
                self.updated = []

            def update_item(self, item):
                self.updated.append(item)

        for mutate_items in (True, False):
            raw_item = make_item("BOOK0001", "O que é a Psicologia Moderna", item_type="book")
            raw_item["data"]["tags"] = [
                {"tag": zsync.REVIEW_DUPLICATE_TAG},
                {"tag": "preservar"},
            ]
            indexed_item = make_item("BOOK0001", "O que é a Psicologia Moderna", item_type="book")
            indexed_item["data"]["tags"] = [
                {"tag": zsync.REVIEW_DUPLICATE_TAG},
                {"tag": "preservar"},
            ]

            zot_raw = FakeZotero()
            stats_raw = {"current_review_duplicate_keys": set(), "review_tags_removed": 0}
            zsync.clear_stale_review_duplicate_tags(
                zot_raw,
                [raw_item],
                stats_raw,
                mutate_items=mutate_items,
            )

            zot_indexed = FakeZotero()
            stats_indexed = {"current_review_duplicate_keys": set(), "review_tags_removed": 0}
            zsync.clear_stale_review_duplicate_tags(
                zot_indexed,
                zsync.build_bibliographic_parent_index([indexed_item]),
                stats_indexed,
                mutate_items=mutate_items,
            )

            self.assertEqual(stats_raw["review_tags_removed"], 1)
            self.assertEqual(stats_indexed["review_tags_removed"], 1)
            self.assertEqual(zot_raw.updated, zot_indexed.updated)
            if mutate_items:
                self.assertEqual(raw_item["data"]["tags"], [{"tag": "preservar"}])
                self.assertEqual(indexed_item["data"]["tags"], [{"tag": "preservar"}])
            else:
                self.assertEqual(
                    raw_item["data"]["tags"],
                    [{"tag": zsync.REVIEW_DUPLICATE_TAG}, {"tag": "preservar"}],
                )
                self.assertEqual(
                    indexed_item["data"]["tags"],
                    [{"tag": zsync.REVIEW_DUPLICATE_TAG}, {"tag": "preservar"}],
                )

    def test_clear_stale_review_duplicate_tags_handles_short_title_items_safely(self):
        class FakeZotero:
            def __init__(self):
                self.updated = []

            def update_item(self, item):
                self.updated.append(item)

        untouched_short = make_item("SHORT1", "Brief Title", item_type="book")
        untouched_short["data"]["tags"] = [{"tag": "normal"}]
        stale_short = make_item("SHORT2", "Tiny Title", item_type="book")
        stale_short["data"]["tags"] = [{"tag": zsync.REVIEW_DUPLICATE_TAG}, {"tag": "keep"}]
        active_short = make_item("SHORT3", "Small Book", item_type="book")
        active_short["data"]["tags"] = [{"tag": zsync.REVIEW_DUPLICATE_TAG}]

        zot = FakeZotero()
        stats = {
            "current_review_duplicate_keys": {"SHORT3"},
            "review_tags_removed": 0,
        }
        zsync.clear_stale_review_duplicate_tags(
            zot,
            [untouched_short, stale_short, active_short],
            stats,
            mutate_items=False,
        )

        self.assertEqual(stats["review_tags_removed"], 1)
        self.assertEqual([item["key"] for item in zot.updated], ["SHORT2"])
        self.assertEqual(zot.updated[0]["tags"], [{"tag": "keep"}])

    def test_unsafe_duplicate_child_classifies_highlight_annotation(self):
        detail = zsync.classify_unsafe_duplicate_child({
            "key": "ANN1",
            "data": {
                "itemType": "annotation",
                "annotationType": "highlight",
            },
        })

        self.assertEqual(detail["reason"], "highlight")
        self.assertEqual(detail["label"], "highlight")

    def test_duplicate_cleanup_reports_highlight_block_reason(self):
        duplicate = {"key": "DUP", "doi": "10.123/x", "relations": {}}
        keeper = {"key": "KEEP", "doi": "10.123/x", "relations": {}}
        summary = {
            "pdf_hashes": {"same"},
            "unsafe_children": ["ANN1"],
            "unsafe_child_details": [{"key": "ANN1", "reason": "highlight", "label": "highlight"}],
            "missing_hash_attachments": [],
        }
        keeper_summary = {
            "pdf_hashes": {"same"},
            "unsafe_children": [],
            "unsafe_child_details": [],
            "missing_hash_attachments": [],
        }

        can_delete, reason = zsync.duplicate_item_can_be_deleted(
            duplicate,
            keeper,
            summary,
            keeper_summary,
        )

        self.assertFalse(can_delete)
        self.assertIn("highlight", reason)

    def test_duplicate_cleanup_reports_snapshot_block_reason(self):
        duplicate = {"key": "DUP", "doi": "10.123/x", "relations": {}}
        keeper = {"key": "KEEP", "doi": "10.123/x", "relations": {}}
        summary = {
            "pdf_hashes": {"same"},
            "unsafe_children": ["SNAP1"],
            "unsafe_child_details": [{"key": "SNAP1", "reason": "snapshot", "label": "snapshot HTML"}],
            "missing_hash_attachments": [],
        }
        keeper_summary = {
            "pdf_hashes": {"same"},
            "unsafe_children": [],
            "unsafe_child_details": [],
            "missing_hash_attachments": [],
        }

        can_delete, reason = zsync.duplicate_item_can_be_deleted(
            duplicate,
            keeper,
            summary,
            keeper_summary,
        )

        self.assertFalse(can_delete)
        self.assertIn("snapshot HTML", reason)

    def test_desktop_recognizer_manifest_declares_update_url(self):
        manifest = json.loads(Path("zotero_sync_recognizer/manifest.json").read_text(encoding="utf-8"))
        zotero_app = manifest["applications"]["zotero"]
        self.assertEqual(zotero_app["id"], "zotero-sync-recognizer@luascfl.github.io")
        self.assertTrue(zotero_app["update_url"].startswith("https://"))
        self.assertEqual(zotero_app["strict_max_version"], "9.*")

    def test_desktop_recognizer_bootstrap_has_fallback_parent_flow(self):
        bootstrap = Path("zotero_sync_recognizer/bootstrap.js").read_text(encoding="utf-8")
        self.assertIn("prepareFallbackParent", bootstrap)
        self.assertIn("saveFallbackParentPair", bootstrap)
        self.assertIn("fallbackParents", bootstrap)

    def test_desktop_recognizer_can_create_fallback_without_metadata_recognition(self):
        bootstrap = Path("zotero_sync_recognizer/bootstrap.js").read_text(encoding="utf-8")
        self.assertIn("payload.autoRecognize !== false", bootstrap)
        self.assertIn("if (autoRecognize && items.length)", bootstrap)
        self.assertIn("let items = [];", bootstrap)
        self.assertIn("return await Zotero.Items.getByLibraryAndKeyAsync(libraryID, key);", bootstrap)
        self.assertIn("return Zotero.Items.getAsync(item.id);", bootstrap)
        self.assertIn("mapWithConcurrency(", bootstrap)
        self.assertIn("getItemsByIDs(", bootstrap)
        self.assertIn("Zotero.DB.executeTransaction", bootstrap)
        self.assertIn("fallbackPending: false", bootstrap)
        self.assertIn("result.fallbackPending = true;", bootstrap)
        self.assertIn("discardStandaloneAttachment", bootstrap)


    def test_sync_item_collections_to_drive_collection_uses_latest_item_version(self):
        class FakeZotero:
            def __init__(self):
                self.updated = []
                self.item_calls = []

            def item(self, key):
                self.item_calls.append(key)
                return {
                    "data": {
                        "key": key,
                        "version": 42,
                        "collections": ["OLDCOL", "FREEFORM"],
                    }
                }

            def update_item(self, item):
                self.updated.append(dict(item))
                if item.get("version") != 42:
                    raise zsync.zotero_errors.PreConditionFailedError("Code: 412 Precondition Failed")
                return True

        zot = FakeZotero()
        stale_item = {"data": {"key": "ITEM1", "version": 41, "collections": ["OLDCOL", "FREEFORM"]}}
        changed = zsync.sync_item_collections_to_drive_collection(
            zot,
            "ITEM1",
            "NEWCOL",
            {"OLDCOL": {}, "NEWCOL": {}},
            item=stale_item,
        )
        self.assertTrue(changed)
        self.assertEqual(zot.item_calls, ["ITEM1"])
        self.assertEqual(stale_item["data"]["collections"], ["FREEFORM", "NEWCOL"])
        self.assertEqual(zot.updated, [
            {
                "key": "ITEM1",
                "version": 41,
                "collections": ["FREEFORM", "NEWCOL"],
            },
            {
                "key": "ITEM1",
                "version": 42,
                "collections": ["FREEFORM", "NEWCOL"],
            },
        ])

    def test_sync_item_collections_to_drive_collection_skips_fetch_when_cached_collections_match(self):
        class FakeZotero:
            def __init__(self):
                self.updated = []
                self.item_calls = []

            def item(self, key):
                self.item_calls.append(key)
                raise AssertionError("zot.item should not be called when cached collections match")

            def update_item(self, item):
                self.updated.append(item)

        zot = FakeZotero()
        aligned_item = {"data": {"key": "ITEM1", "version": 41, "collections": ["FREEFORM", "NEWCOL"]}}
        changed = zsync.sync_item_collections_to_drive_collection(
            zot,
            "ITEM1",
            "NEWCOL",
            {"OLDCOL": {}, "NEWCOL": {}},
            item=aligned_item,
        )
        self.assertFalse(changed)
        self.assertEqual(zot.item_calls, [])
        self.assertEqual(zot.updated, [])

    def test_sync_item_collections_to_drive_collection_skips_fetch_when_cached_item_is_trashed(self):
        class FakeZotero:
            def __init__(self):
                self.updated = []
                self.item_calls = []

            def item(self, key):
                self.item_calls.append(key)
                raise AssertionError("zot.item should not be called for cached trashed item")

            def update_item(self, item):
                self.updated.append(item)

        zot = FakeZotero()
        trashed_item = {"data": {"key": "ITEM1", "version": 9, "deleted": 1, "collections": ["OLDCOL"]}}
        changed = zsync.sync_item_collections_to_drive_collection(
            zot,
            "ITEM1",
            "NEWCOL",
            {"OLDCOL": {}, "NEWCOL": {}},
            item=trashed_item,
        )
        self.assertFalse(changed)
        self.assertEqual(zot.item_calls, [])
        self.assertEqual(zot.updated, [])

    def test_sync_item_collections_to_drive_collection_fetches_when_cached_item_lacks_data(self):
        class FakeZotero:
            def __init__(self):
                self.updated = []
                self.item_calls = []

            def item(self, key):
                self.item_calls.append(key)
                return {
                    "data": {
                        "key": key,
                        "version": 10,
                        "collections": ["NEWCOL"],
                    }
                }

            def update_item(self, item):
                self.updated.append(item)

        zot = FakeZotero()
        changed = zsync.sync_item_collections_to_drive_collection(
            zot,
            "ITEM1",
            "NEWCOL",
            {"OLDCOL": {}, "NEWCOL": {}},
            item={"key": "ITEM1"},
        )
        self.assertFalse(changed)
        self.assertEqual(zot.item_calls, ["ITEM1"])
        self.assertEqual(zot.updated, [])


    def test_collect_nonempty_directory_paths_ignores_notes_and_hidden_dirs(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            (root / "blank").mkdir()
            (root / "blank" / "nota.md").write_text("x", encoding="utf-8")
            (root / ".obsidian").mkdir()
            (root / ".obsidian" / "config.pdf").write_bytes(b"x")
            (root / "Colecao").mkdir()
            (root / "Colecao" / "a.PDF").write_bytes(b"x")
            self.assertEqual(zsync.collect_nonempty_directory_paths(root), ["Colecao"])

    def test_find_ambiguous_drive_names_flags_same_pdf_in_two_folders(self):
        root = "/drive"
        paths = [
            "/drive/UNEB 2025.1/Etica/Cartilha avaliação.pdf",
            "/drive/UNEB 2026.2/Avaliacao/Cartilha avaliacao.pdf",
            "/drive/UNEB 2026.2/Avaliacao/Unico.pdf",
            "/drive/UNEB 2026.2/Avaliacao/Unico.pdf",
        ]
        ambiguous = zsync.find_ambiguous_drive_names(paths, root)
        self.assertEqual(ambiguous, {zsync.normalize_aggressive("Cartilha avaliacao.pdf")})

    def test_reconcile_classifies_in_place_pdf_by_its_collection_path(self):
        class FakeZotero:
            def __init__(self):
                self.updated = []

            def item(self, key):
                if key != "PARENT":
                    raise AssertionError(f"unexpected item lookup: {key}")
                return {
                    "data": {
                        "key": key,
                        "version": 42,
                        "collections": ["COLA"],
                    }
                }

            def update_item(self, item):
                self.updated.append(item)

        with tempfile.TemporaryDirectory() as temp_dir:
            drive = Path(temp_dir) / "drive"
            pdf = drive / "B" / "Doc - Silva 2024.pdf"
            pdf.parent.mkdir(parents=True)
            pdf.write_bytes(b"same")
            local = Path(temp_dir) / "local.pdf"
            local.write_bytes(b"same")
            parent = make_item(
                "PARENT",
                "Doc",
                date="2024",
                creators=[{"creatorType": "author", "lastName": "Silva"}],
            )
            parent["data"]["collections"] = ["COLA"]
            attachment = {"key": "ATT1", "data": {
                "key": "ATT1",
                "itemType": "attachment",
                "parentItem": "PARENT",
                "filename": "Doc - Silva 2024.pdf",
                "contentType": "application/pdf",
            }}
            collections = {
                "COLA": {"relative_path": "A", "name": "A"},
                "COLB": {"relative_path": "B", "name": "B"},
            }
            name = zsync.normalize_filename("Doc - Silva 2024.pdf")
            aggressive = zsync.normalize_aggressive("Doc - Silva 2024.pdf")
            stats = {"renamed_webdav": 0, "errors": 0}
            original_target = zsync.TARGET_FOLDER
            zsync.TARGET_FOLDER = str(drive)
            try:
                zsync.reconcile_drive_collection_paths(
                    FakeZotero(), [attachment], {"PARENT": parent}, collections,
                    {"a": "COLA", "b": "COLB"},
                    {name: str(pdf)}, {aggressive: str(pdf)},
                    {"ATT1": str(local)}, stats, set(),
                )
            finally:
                zsync.TARGET_FOLDER = original_target

            self.assertTrue(pdf.exists())
            self.assertEqual(pdf.read_bytes(), b"same")
            self.assertEqual(stats["drive_authoritative_collection_updates"], 1)
            self.assertEqual(parent["data"]["collections"], ["COLB"])

    def test_reconcile_does_not_flip_collection_for_ambiguous_name(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            drive = Path(temp_dir) / "drive"
            (drive / "B").mkdir(parents=True)
            pdf = drive / "B" / "Doc.pdf"
            pdf.write_bytes(b"same")
            local = Path(temp_dir) / "local.pdf"
            local.write_bytes(b"same")

            class NoWriteZotero:
                def item(self, key):
                    raise AssertionError("coleção não deve ser consultada nem alterada")

            attachment = {"key": "ATT1", "data": {
                "key": "ATT1", "filename": "Doc.pdf", "contentType": "application/pdf",
                "collections": ["COLA"],
            }}
            collections = {
                "COLA": {"relative_path": "A", "name": "A"},
                "COLB": {"relative_path": "B", "name": "B"},
            }
            name = zsync.normalize_filename("Doc.pdf")
            aggressive = zsync.normalize_aggressive("Doc.pdf")
            stats = {"renamed_webdav": 0, "errors": 0}
            original_target = zsync.TARGET_FOLDER
            zsync.TARGET_FOLDER = str(drive)
            try:
                zsync.reconcile_drive_collection_paths(
                    NoWriteZotero(), [attachment], {}, collections,
                    {"a": "COLA", "b": "COLB"},
                    {name: str(pdf)}, {aggressive: str(pdf)},
                    {"ATT1": str(local)}, stats, {aggressive},
                )
            finally:
                zsync.TARGET_FOLDER = original_target
            self.assertEqual(stats.get("drive_authoritative_collection_updates", 0), 0)

    def test_sanitize_folder_name_keeps_leading_dot(self):
        self.assertEqual(zsync.sanitize_obsidian_folder_name(".obsidian", "fb"), ".obsidian")
        self.assertEqual(zsync.sanitize_obsidian_folder_name("a/b.", "fb"), "a_b")

    def test_collect_nonempty_directory_paths_ignores_empty_dirs(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            (root / "UNEB Psicologia 2026.1" / "Disciplina").mkdir(parents=True)
            (root / "UNEB Psicologia 2026.1" / "Disciplina" / "texto.pdf").write_bytes(b"x")
            (root / "UNEB Psicologia 2026.1" / "Vazia").mkdir(parents=True)
            discovered = zsync.collect_nonempty_directory_paths(root)
            self.assertEqual(discovered, ["UNEB Psicologia 2026.1/Disciplina"])

    def test_ensure_drive_content_collections_creates_missing_chain(self):
        class FakeZotero:
            def __init__(self):
                self.calls = []
                self.next_id = 0

            def create_collection(self, payload):
                self.next_id += 1
                key = f"COL{self.next_id}"
                entry = payload[0]
                self.calls.append((entry["name"], entry.get("parentCollection") or None))
                return {"successful": {"0": {"key": key}}}
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            (root / "UNEB Psicologia 2026.1" / "Nova Disciplina").mkdir(parents=True)
            (root / "UNEB Psicologia 2026.1" / "Nova Disciplina" / "texto.pdf").write_bytes(b"x")
            zot = FakeZotero()
            collection_by_key = {}
            collection_path_to_key = {}
            stats = {"renamed_webdav": 0, "errors": 0}
            changed = zsync.ensure_drive_content_collections(
                zot,
                str(root),
                collection_by_key,
                collection_path_to_key,
                stats,
            )
            self.assertTrue(changed)
            self.assertEqual(
                zot.calls,
                [("UNEB Psicologia 2026.1", None), ("Nova Disciplina", "COL1")],
            )
            self.assertEqual(
                collection_path_to_key["uneb psicologia 2026.1/nova disciplina"],
                "COL2",
            )
            self.assertEqual(stats["created_zotero_collections_from_drive"], 2)

    def test_institutional_header_guard_distinguishes_weak_scrapes_from_valid_metadata(self):
        self.assertTrue(
            zsync.is_institutional_header_title(
                "UNIVERSIDADE DO ESTADO DA BAHIA BACHARELADO EM PSICOLOGIA"
            )
        )
        self.assertTrue(
            zsync.is_institutional_header_title("Docente: Larissa Ornellas.")
        )
        self.assertTrue(
            zsync.is_institutional_header_title(
                "Direitos reservados desta edição: Universidade Federal do Rio Grande do Sul"
            )
        )
        self.assertFalse(
            zsync.is_institutional_header_title(
                "Universidade Federal da Bahia: história e memória"
            )
        )
        weak_parent = {
            "key": "PAR1",
            "version": 10,
            "data": {
                "key": "PAR1",
                "version": 10,
                "itemType": "journalArticle",
                "title": "UNIVERSIDADE DO ESTADO DA BAHIA BACHARELADO EM PSICOLOGIA",
                "libraryCatalog": "Zotero",
                "DOI": "",
                "publicationTitle": "",
            },
        }
        self.assertTrue(
            zsync.should_preserve_original_title_over_parent(
                weak_parent,
                "Imagens sobre a fase adulta na velhice",
            )
        )
        self.assertFalse(
            zsync.should_preserve_original_title_over_parent(weak_parent, "scan001")
        )
        strong_parent = {
            "key": "PAR2",
            "version": 11,
            "data": {
                "key": "PAR2",
                "version": 11,
                "itemType": "journalArticle",
                "title": "Universidade Federal da Bahia",
                "libraryCatalog": "DOI.org (Crossref)",
                "DOI": "10.1234/example",
            },
        }
        self.assertFalse(
            zsync.should_preserve_original_title_over_parent(
                strong_parent,
                "Imagens sobre a fase adulta na velhice",
            )
        )

    def test_reconcile_post_recognition_institutional_title_restores_parent_and_attachment(self):
        class FakeZotero:
            def __init__(self, items):
                self.items = items
                self.updated = []

            def item(self, key):
                return self.items[key]

            def update_item(self, payload):
                self.updated.append(dict(payload))
                key = payload["key"]
                self.items[key]["data"] = dict(payload)
                return True

        with tempfile.TemporaryDirectory() as temp_dir:
            storage_dir = Path(temp_dir) / "storage"
            att_dir = storage_dir / "ATT1"
            att_dir.mkdir(parents=True)
            bad_pdf = att_dir / "UNIVERSIDADE DO ESTADO DA BAHIA BACHARELADO EM PSICOLOGIA - Reis 2026.pdf"
            bad_pdf.write_bytes(b"%PDF-1.4")

            fake_zot = FakeZotero(
                {
                    "PAR1": {
                        "key": "PAR1",
                        "version": 10,
                        "data": {
                            "key": "PAR1",
                            "version": 10,
                            "itemType": "journalArticle",
                            "title": "UNIVERSIDADE DO ESTADO DA BAHIA BACHARELADO EM PSICOLOGIA",
                            "creators": [{"creatorType": "author", "firstName": "Giulia", "lastName": "Reis"}],
                            "date": "2026",
                            "libraryCatalog": "Zotero",
                            "dateAdded": "2026-12-17T20:00:00Z",
                        },
                    },
                    "ATT1": {
                        "key": "ATT1",
                        "version": 11,
                        "data": {
                            "key": "ATT1",
                            "version": 11,
                            "parentItem": "PAR1",
                            "itemType": "attachment",
                            "linkMode": "imported_file",
                            "title": bad_pdf.name,
                            "filename": bad_pdf.name,
                            "contentType": "application/pdf",
                        },
                    },
                }
            )
            with unittest.mock.patch.object(zsync, "LOCAL_COPY_DIR", str(storage_dir)):
                restored, final_name = zsync.reconcile_post_recognition_institutional_title(
                    fake_zot,
                    "ATT1",
                    "PAR1",
                    "Imagens sobre a fase adulta na velhice.pdf",
                    "UNIVERSIDADE DO ESTADO DA BAHIA BACHARELADO EM PSICOLOGIA",
                )

            self.assertTrue(restored)
            self.assertEqual(final_name, "Imagens sobre a fase adulta na velhice - Reis 2026.pdf")
            self.assertEqual(
                fake_zot.items["PAR1"]["data"]["title"],
                "Imagens sobre a fase adulta na velhice",
            )
            self.assertTrue((att_dir / final_name).exists())
            self.assertFalse(bad_pdf.exists())
            self.assertEqual(
                fake_zot.items["ATT1"]["data"]["filename"],
                final_name,
            )

    def test_enforce_attachment_metadata_filenames_skips_institutional_overwrite(self):
        class NeverUpdateZotero:
            def update_item(self, _payload):
                raise AssertionError("update_item must not overwrite meaningful filename with institutional header")

        parent_items_by_key = {
            "PAR_UNEB": {
                "key": "PAR_UNEB",
                "version": 5,
                "data": {
                    "key": "PAR_UNEB",
                    "version": 5,
                    "itemType": "journalArticle",
                    "title": "UNIVERSIDADE DO ESTADO DA BAHIA - UNEB",
                    "creators": [{"creatorType": "author", "firstName": "Rua Silveira", "lastName": "Martins"}],
                    "date": "2025",
                    "libraryCatalog": "Zotero",
                },
            }
        }
        attachments = [
            {
                "key": "ATT_RES",
                "version": 6,
                "data": {
                    "key": "ATT_RES",
                    "version": 6,
                    "parentItem": "PAR_UNEB",
                    "itemType": "attachment",
                    "linkMode": "imported_file",
                    "title": "Resolução nº 2.252-2024 - Atividades Complementares da UNEB.pdf",
                    "filename": "Resolução nº 2.252-2024 - Atividades Complementares da UNEB.pdf",
                    "contentType": "application/pdf",
                },
            }
        ]
        stats = {}
        changed = zsync.enforce_attachment_metadata_filenames(
            NeverUpdateZotero(),
            attachments,
            parent_items_by_key,
            stats,
        )
        self.assertFalse(changed)
        self.assertEqual(stats["canonical_attachment_names"], 0)

    def test_recognize_standalone_pdf_attachments_restores_institutional_title_via_api(self):
        class FakeZotero:
            def __init__(self):
                self.items = {
                    "PAR_REC": {
                        "key": "PAR_REC",
                        "version": 3,
                        "data": {
                            "key": "PAR_REC",
                            "version": 3,
                            "itemType": "journalArticle",
                            "title": "UNIVERSIDADE FEDERAL DA BAHIA",
                            "libraryCatalog": "Zotero",
                        },
                    },
                    "ATT_SOLO": {
                        "key": "ATT_SOLO",
                        "version": 4,
                        "data": {
                            "key": "ATT_SOLO",
                            "version": 4,
                            "parentItem": "PAR_REC",
                            "itemType": "attachment",
                            "linkMode": "imported_file",
                            "title": "UNIVERSIDADE FEDERAL DA BAHIA.pdf",
                            "filename": "UNIVERSIDADE FEDERAL DA BAHIA.pdf",
                            "contentType": "application/pdf",
                        },
                    },
                }

            def item(self, key):
                return self.items[key]

            def update_item(self, payload):
                self.items[payload["key"]]["data"] = dict(payload)
                return True

        fake_zot = FakeZotero()
        attachments = [
            {
                "key": "ATT_SOLO",
                "data": {
                    "key": "ATT_SOLO",
                    "itemType": "attachment",
                    "contentType": "application/pdf",
                    "filename": "Trabalho sobre políticas públicas.pdf",
                    "title": "Trabalho sobre políticas públicas.pdf",
                },
            }
        ]
        stats = {}
        with unittest.mock.patch.object(zsync, "ensure_desktop_recognizer_available", return_value=True), \
             unittest.mock.patch.object(
                 zsync,
                 "request_local_json",
                 return_value=(
                     200,
                     {
                         "processed": 1,
                         "skipped": 0,
                         "fallbackParents": 0,
                         "createdParents": [
                             {
                                 "attachmentKey": "ATT_SOLO",
                                 "parentKey": "PAR_REC",
                                 "parentTitle": "UNIVERSIDADE FEDERAL DA BAHIA",
                                 "source": "recognized",
                             }
                         ],
                     },
                 ),
             ), \
             unittest.mock.patch.object(zsync, "LOCAL_COPY_DIR", ""):
            changed = zsync.recognize_standalone_pdf_attachments(attachments, stats, zot=fake_zot)

        self.assertTrue(changed)
        self.assertEqual(
            fake_zot.items["PAR_REC"]["data"]["title"],
            "Trabalho sobre políticas públicas",
        )
        self.assertEqual(
            fake_zot.items["ATT_SOLO"]["data"]["filename"],
            "Trabalho sobre políticas públicas.pdf",
        )

    def test_canonical_parent_pdf_filename_avoids_duplicate_institution_suffix(self):
        uneb_item = {
            "data": {
                "title": "Processo de reconhecimento do curso de Psicologia - UNEB",
                "creators": [{"creatorType": "author", "name": "UNEB"}],
                "date": "2015",
            }
        }
        self.assertEqual(
            zsync.canonical_parent_pdf_filename(uneb_item),
            "Processo de reconhecimento do curso de Psicologia - UNEB 2015.pdf",
        )
        no_year_item = {
            "data": {
                "title": "Elaboração de trabalhos acadêmicos - UFRGS",
                "creators": [{"creatorType": "author", "name": "UFRGS"}],
                "date": "",
            }
        }
        self.assertEqual(
            zsync.canonical_parent_pdf_filename(no_year_item),
            "Elaboração de trabalhos acadêmicos - UFRGS.pdf",
        )

    def test_extract_title_candidate_from_pdf_text_skips_cover_headers_and_addresses(self):
        cover_text = (
            "UNIVERSIDADE DO ESTADO DA BAHIA\n"
            "Rua Silveira Martins, 2555\n"
            "CEP: 41.150-000\n"
            "Salvador - BA\n"
            "RELATÓRIO DE PESQUISAS: percepção social,\n"
            "cognição e cooperação para a psicologia\n"
            "2025\n"
        )
        self.assertEqual(
            zsync.extract_title_candidate_from_pdf_text(cover_text),
            "RELATÓRIO DE PESQUISAS percepção social, cognição e cooperação para a psicologia",
        )

    def test_repair_institutional_parent_titles_repairs_from_attachment_and_pdf_fallback(self):
        class FakeZotero:
            def __init__(self):
                self.updated = []

            def update_item(self, payload):
                self.updated.append(dict(payload))
                return True

        parent_items_by_key = {
            "PAR_ATT": {
                "key": "PAR_ATT",
                "version": 10,
                "data": {
                    "key": "PAR_ATT",
                    "version": 10,
                    "itemType": "journalArticle",
                    "title": "UNIVERSIDADE DO ESTADO DA BAHIA - UNEB",
                    "libraryCatalog": "Zotero",
                },
            },
            "PAR_PDF": {
                "key": "PAR_PDF",
                "version": 11,
                "data": {
                    "key": "PAR_PDF",
                    "version": 11,
                    "itemType": "journalArticle",
                    "title": "PROGRAMA DE PÓS-GRADUAÇÃO EM EDUCAÇÃO",
                    "libraryCatalog": "Zotero",
                },
            },
            "PAR_STRONG": {
                "key": "PAR_STRONG",
                "version": 12,
                "data": {
                    "key": "PAR_STRONG",
                    "version": 12,
                    "itemType": "journalArticle",
                    "title": "Universidade Federal da Bahia",
                    "libraryCatalog": "DOI.org (Crossref)",
                    "DOI": "10.1234/real",
                },
            },
        }
        attachments = [
            {
                "key": "ATT1",
                "data": {
                    "key": "ATT1",
                    "parentItem": "PAR_ATT",
                    "itemType": "attachment",
                    "linkMode": "imported_file",
                    "contentType": "application/pdf",
                    "filename": "Resolução nº 2.252-2024 - Atividades Complementares da UNEB.pdf",
                },
            },
            {
                "key": "ATT2",
                "data": {
                    "key": "ATT2",
                    "parentItem": "PAR_PDF",
                    "itemType": "attachment",
                    "linkMode": "imported_file",
                    "contentType": "application/pdf",
                    "filename": "PROGRAMA DE PÓS-GRADUAÇÃO EM EDUCAÇÃO - Checa.pdf",
                },
            },
            {
                "key": "ATT3",
                "data": {
                    "key": "ATT3",
                    "parentItem": "PAR_STRONG",
                    "itemType": "attachment",
                    "linkMode": "imported_file",
                    "contentType": "application/pdf",
                    "filename": "Outro nome qualquer.pdf",
                },
            },
        ]

        # 1. Automatic sync path (include_pdf_fallback=False) repairs PAR_ATT only and skips PAR_STRONG
        fake_zot = FakeZotero()
        stats = {}
        repaired = zsync.repair_institutional_parent_titles(
            fake_zot,
            attachments,
            parent_items_by_key,
            stats,
            apply=True,
            include_pdf_fallback=False,
        )
        self.assertEqual(len(repaired), 1)
        self.assertEqual(repaired[0]["parent_key"], "PAR_ATT")
        self.assertEqual(repaired[0]["source"], "attachment_filename")
        self.assertEqual(
            parent_items_by_key["PAR_ATT"]["data"]["title"],
            "Resolução nº 2.252-2024 - Atividades Complementares da UNEB",
        )
        self.assertEqual(stats["repaired_institutional_titles"], 1)
        self.assertEqual(parent_items_by_key["PAR_STRONG"]["data"]["title"], "Universidade Federal da Bahia")

        # 2. Explicit CLI repair path (include_pdf_fallback=True) repairs PAR_PDF from local PDF
        with tempfile.TemporaryDirectory() as temp_dir:
            storage_dir = Path(temp_dir) / "storage"
            att2_dir = storage_dir / "ATT2"
            att2_dir.mkdir(parents=True)
            (att2_dir / "PROGRAMA DE PÓS-GRADUAÇÃO EM EDUCAÇÃO - Checa.pdf").write_bytes(b"%PDF-1.4")

            with unittest.mock.patch.object(zsync, "LOCAL_COPY_DIR", str(storage_dir)), \
                 unittest.mock.patch.object(
                     zsync,
                     "extract_title_candidate_from_pdf",
                     return_value=("A psicologia diante de demandas escolares", "pdf_first_page"),
                 ):
                # Default (no include_pdf_fallback flag needed) repairs PAR_PDF when apply=False/True
                dry_zot = FakeZotero()
                dry_planned = zsync.repair_institutional_parent_titles(
                    dry_zot,
                    attachments,
                    parent_items_by_key,
                    {},
                    apply=False,
                )
                self.assertEqual(len(dry_planned), 1)
                self.assertEqual(dry_planned[0]["parent_key"], "PAR_PDF")
                self.assertEqual(dry_zot.updated, [])

                # Apply mutates PAR_PDF using the default include_pdf_fallback=True
                apply_zot = FakeZotero()
                apply_stats = {}
                applied = zsync.repair_institutional_parent_titles(
                    apply_zot,
                    attachments,
                    parent_items_by_key,
                    apply_stats,
                    apply=True,
                )
                self.assertEqual(len(applied), 1)
                self.assertEqual(
                    parent_items_by_key["PAR_PDF"]["data"]["title"],
                    "A psicologia diante de demandas escolares",
                )
                self.assertEqual(apply_stats["repaired_institutional_titles"], 1)

    def test_extract_title_candidate_splits_pages_and_rejects_creator_metadata(self):
        text = (
            "ESTUDO COMPARATIVO DE EDUCAÇÃO POPULAR:\n"
            "Brasil e Nicarágua\n"
            "\x0c"
            "LUIZ CARLOS DOS SANTOS\n"
            "IVETE ALVES DO SACRAMENTO\n"
        )
        candidate = zsync.extract_title_candidate_from_pdf_text(
            text,
            rejected_titles=["LUIZ CARLOS DOS SANTOS"],
        )
        self.assertEqual(candidate, "ESTUDO COMPARATIVO DE EDUCAÇÃO POPULAR Brasil e Nicarágua")

        # Even if page 1 contains only the rejected creator name, page 2 is still extracted without merging across \x0c
        text_creator_first = (
            "LUIZ CARLOS DOS SANTOS\n"
            "\x0c"
            "ESTUDO COMPARATIVO DE EDUCAÇÃO POPULAR:\n"
            "Brasil e Nicarágua\n"
        )
        self.assertEqual(
            zsync.extract_title_candidate_from_pdf_text(
                text_creator_first,
                rejected_titles=["Luiz Carlos dos Santos"],
            ),
            "ESTUDO COMPARATIVO DE EDUCAÇÃO POPULAR Brasil e Nicarágua",
        )

        # pdfinfo returns author name in Title: -> rejected, falls back to pdftotext page 1
        with tempfile.TemporaryDirectory() as temp_dir:
            pdf_path = Path(temp_dir) / "LUIZ CARLOS DOS SANTOS.pdf"
            pdf_path.write_bytes(b"%PDF-1.4")

            def fake_run(cmd, **_kwargs):
                exe = Path(cmd[0]).name
                if exe == "pdfinfo":
                    return subprocess.CompletedProcess(cmd, 0, stdout="Title:          LUIZ CARLOS DOS SANTOS\n", stderr="")
                if exe == "pdftotext":
                    return subprocess.CompletedProcess(cmd, 0, stdout=text, stderr="")
                raise AssertionError(f"Unexpected binary: {cmd}")

            with unittest.mock.patch.object(zsync.shutil, "which", side_effect=lambda name: f"/usr/bin/{name}"), \
                 unittest.mock.patch.object(zsync.subprocess, "run", side_effect=fake_run):
                extracted, source = zsync.extract_title_candidate_from_pdf(
                    str(pdf_path),
                    rejected_titles=["LUIZ CARLOS DOS SANTOS"],
                )
        self.assertEqual(extracted, "ESTUDO COMPARATIVO DE EDUCAÇÃO POPULAR Brasil e Nicarágua")
        self.assertEqual(source, "pdf_first_page")

    def test_repair_handles_empty_and_creator_name_titles_but_preserves_verified_books(self):
        parent_items_by_key = {
            "XM6M3UW2": {
                "key": "XM6M3UW2",
                "version": 1,
                "data": {
                    "key": "XM6M3UW2",
                    "version": 1,
                    "itemType": "journalArticle",
                    "title": "",
                    "creators": [{"creatorType": "author", "firstName": "LUIZ CARLOS DOS", "lastName": "SANTOS"}],
                    "libraryCatalog": "Zotero",
                },
            },
            "PAR_AUTHOR": {
                "key": "PAR_AUTHOR",
                "version": 2,
                "data": {
                    "key": "PAR_AUTHOR",
                    "version": 2,
                    "itemType": "journalArticle",
                    "title": "LUIZ CARLOS DOS SANTOS",
                    "creators": [{"creatorType": "author", "firstName": "LUIZ CARLOS DOS", "lastName": "SANTOS"}],
                    "libraryCatalog": "Zotero",
                },
            },
            "LIT5C6NU": {
                "key": "LIT5C6NU",
                "version": 3,
                "data": {
                    "key": "LIT5C6NU",
                    "version": 3,
                    "itemType": "book",
                    "title": "Auguste Comte",
                    "creators": [{"creatorType": "editor", "firstName": "José Arthur", "lastName": "Giannotti"}],
                    "publisher": "Abril Cultural",
                    "libraryCatalog": "Zotero",
                },
            },
        }
        attachments = [
            {
                "key": "PBX3GXH7",
                "data": {
                    "key": "PBX3GXH7",
                    "parentItem": "XM6M3UW2",
                    "itemType": "attachment",
                    "linkMode": "imported_file",
                    "contentType": "application/pdf",
                    "filename": "LUIZ CARLOS DOS SANTOS.pdf",
                },
            },
            {
                "key": "ATT_AUTH",
                "data": {
                    "key": "ATT_AUTH",
                    "parentItem": "PAR_AUTHOR",
                    "itemType": "attachment",
                    "linkMode": "imported_file",
                    "contentType": "application/pdf",
                    "filename": "Estudo sobre educação popular.pdf",
                },
            },
            {
                "key": "ATT_COMTE",
                "data": {
                    "key": "ATT_COMTE",
                    "parentItem": "LIT5C6NU",
                    "itemType": "attachment",
                    "linkMode": "imported_file",
                    "contentType": "application/pdf",
                    "filename": "Auguste Comte.pdf",
                },
            },
        ]

        with tempfile.TemporaryDirectory() as temp_dir:
            storage_dir = Path(temp_dir) / "storage"
            pbx_dir = storage_dir / "PBX3GXH7"
            pbx_dir.mkdir(parents=True)
            (pbx_dir / "LUIZ CARLOS DOS SANTOS.pdf").write_bytes(b"%PDF-1.4")

            seen_rejected = []

            def fake_extract(_path, *, rejected_titles=(), allow_pdf_metadata=True):
                seen_rejected.append(list(rejected_titles))
                return "ESTUDO COMPARATIVO DE EDUCAÇÃO POPULAR: Brasil e Nicarágua", "pdf_first_page"

            with unittest.mock.patch.object(zsync, "LOCAL_COPY_DIR", str(storage_dir)), \
                 unittest.mock.patch.object(zsync, "extract_title_candidate_from_pdf", side_effect=fake_extract):
                planned = zsync.plan_institutional_title_repairs(
                    attachments,
                    parent_items_by_key,
                    include_pdf_fallback=True,
                )

        by_parent = {entry["parent_key"]: entry for entry in planned}
        self.assertEqual(set(by_parent.keys()), {"XM6M3UW2", "PAR_AUTHOR"})
        self.assertEqual(
            by_parent["XM6M3UW2"]["new_title"],
            "ESTUDO COMPARATIVO DE EDUCAÇÃO POPULAR: Brasil e Nicarágua",
        )
        self.assertEqual(by_parent["XM6M3UW2"]["source"], "pdf_first_page")
        self.assertEqual(by_parent["PAR_AUTHOR"]["new_title"], "Estudo sobre educação popular")
        self.assertEqual(by_parent["PAR_AUTHOR"]["source"], "attachment_filename")
        self.assertTrue(any("LUIZ CARLOS DOS SANTOS" in group for group in seen_rejected))

    def test_reconcile_post_recognition_handles_empty_and_author_titles(self):
        class FakeZotero:
            def __init__(self, items):
                self.items = items
                self.updated = []

            def item(self, key):
                return self.items[key]

            def update_item(self, payload):
                self.updated.append(dict(payload))
                self.items[payload["key"]]["data"] = dict(payload)
                return True

        with tempfile.TemporaryDirectory() as temp_dir:
            storage_dir = Path(temp_dir) / "storage"
            att1_dir = storage_dir / "ATT1"
            att1_dir.mkdir(parents=True)
            (att1_dir / "LUIZ CARLOS DOS SANTOS.pdf").write_bytes(b"%PDF-1.4")

            # Case 1: original filename is the author name and parent title is empty -> PDF page 1 fallback
            fake_zot_pdf = FakeZotero(
                {
                    "PAR1": {
                        "key": "PAR1",
                        "version": 1,
                        "data": {
                            "key": "PAR1",
                            "version": 1,
                            "itemType": "journalArticle",
                            "title": "",
                            "creators": [{"creatorType": "author", "firstName": "LUIZ CARLOS DOS", "lastName": "SANTOS"}],
                            "date": "2002",
                            "libraryCatalog": "Zotero",
                        },
                    },
                    "ATT1": {
                        "key": "ATT1",
                        "version": 2,
                        "data": {
                            "key": "ATT1",
                            "version": 2,
                            "parentItem": "PAR1",
                            "itemType": "attachment",
                            "linkMode": "imported_file",
                            "title": "LUIZ CARLOS DOS SANTOS.pdf",
                            "filename": "LUIZ CARLOS DOS SANTOS.pdf",
                            "contentType": "application/pdf",
                        },
                    },
                }
            )
            with unittest.mock.patch.object(zsync, "LOCAL_COPY_DIR", str(storage_dir)), \
                 unittest.mock.patch.object(
                     zsync,
                     "extract_title_candidate_from_pdf",
                     return_value=("ESTUDO COMPARATIVO DE EDUCAÇÃO POPULAR: Brasil e Nicarágua", "pdf_first_page"),
                 ):
                restored, final_name = zsync.reconcile_post_recognition_institutional_title(
                    fake_zot_pdf,
                    "ATT1",
                    "PAR1",
                    "LUIZ CARLOS DOS SANTOS.pdf",
                    "",
                )
            self.assertTrue(restored)
            self.assertEqual(
                fake_zot_pdf.items["PAR1"]["data"]["title"],
                "ESTUDO COMPARATIVO DE EDUCAÇÃO POPULAR: Brasil e Nicarágua",
            )
            self.assertEqual(
                final_name,
                "ESTUDO COMPARATIVO DE EDUCAÇÃO POPULAR Brasil e Nicarágua - SANTOS 2002.pdf",
            )

            # Case 2: parent title equals author name, original filename is meaningful -> preserve original filename
            att2_dir = storage_dir / "ATT2"
            att2_dir.mkdir(parents=True)
            (att2_dir / "LUIZ CARLOS DOS SANTOS - SANTOS 2002.pdf").write_bytes(b"%PDF-1.4")
            fake_zot_orig = FakeZotero(
                {
                    "PAR2": {
                        "key": "PAR2",
                        "version": 1,
                        "data": {
                            "key": "PAR2",
                            "version": 1,
                            "itemType": "journalArticle",
                            "title": "LUIZ CARLOS DOS SANTOS",
                            "creators": [{"creatorType": "author", "firstName": "LUIZ CARLOS DOS", "lastName": "SANTOS"}],
                            "date": "2002",
                            "libraryCatalog": "Zotero",
                        },
                    },
                    "ATT2": {
                        "key": "ATT2",
                        "version": 2,
                        "data": {
                            "key": "ATT2",
                            "version": 2,
                            "parentItem": "PAR2",
                            "itemType": "attachment",
                            "linkMode": "imported_file",
                            "title": "LUIZ CARLOS DOS SANTOS - SANTOS 2002.pdf",
                            "filename": "LUIZ CARLOS DOS SANTOS - SANTOS 2002.pdf",
                            "contentType": "application/pdf",
                        },
                    },
                }
            )
            with unittest.mock.patch.object(zsync, "LOCAL_COPY_DIR", str(storage_dir)):
                restored2, final_name2 = zsync.reconcile_post_recognition_institutional_title(
                    fake_zot_orig,
                    "ATT2",
                    "PAR2",
                    "Educação popular no Brasil.pdf",
                    "LUIZ CARLOS DOS SANTOS",
                )
            self.assertTrue(restored2)
            self.assertEqual(fake_zot_orig.items["PAR2"]["data"]["title"], "Educação popular no Brasil")
            self.assertEqual(final_name2, "Educação popular no Brasil - SANTOS 2002.pdf")

    def test_bibliographic_items_include_untitled_and_noise_skips_student_lines(self):
        fake_zot = unittest.mock.Mock(library_type="user", library_id="1")
        cache = zsync.ZoteroLibraryCache(zot=fake_zot, path="/tmp/unused_snapshot.json")
        cache.items = {
            "UNTITLED": {
                "key": "UNTITLED",
                "version": 1,
                "data": {"key": "UNTITLED", "itemType": "journalArticle", "title": ""},
            },
            "TITLED": {
                "key": "TITLED",
                "version": 2,
                "data": {"key": "TITLED", "itemType": "book", "title": "Educação popular"},
            },
            "NOTE1": {
                "key": "NOTE1",
                "version": 3,
                "data": {"key": "NOTE1", "itemType": "note", "note": "hi"},
            },
        }
        cache._revision = 1
        default_keys = [item["key"] for item in cache.bibliographic_items(read_only=True)]
        self.assertEqual(default_keys, ["TITLED"])
        untitled_keys = {item["key"] for item in cache.bibliographic_items(read_only=True, include_untitled=True)}
        self.assertEqual(untitled_keys, {"TITLED", "UNTITLED"})

        noisy_text = (
            "COMPONENTES CURRICULARES CURSADOS\n"
            "Aluno LUCAS CAMILO CARVALHO\n"
            "Matrícula 224118317\n"
        )
        self.assertEqual(
            zsync.extract_title_candidate_from_pdf_text(noisy_text),
            "COMPONENTES CURRICULARES CURSADOS",
        )

    def test_screen_share_ui_title_detection_and_pdf_guard(self):
        self.assertTrue(
            zsync.is_screen_share_ui_title(
                "Você está visualizando a tela de Bianca - Instituto Cactus Visualizar Opções"
            )
        )
        self.assertTrue(zsync.is_screen_share_ui_title("You are viewing Bianca's screen"))
        self.assertTrue(zsync.is_screen_share_ui_title("Visualizar Opções"))
        self.assertTrue(zsync.is_screen_share_ui_title("Maria está compartilhando a tela"))
        self.assertTrue(zsync.is_screen_share_ui_title("You are presenting"))
        self.assertFalse(zsync.is_screen_share_ui_title("Apresentação propósito e valores Instituto Cactus"))
        self.assertFalse(zsync.is_screen_share_ui_title("Saúde mental de adolescentes e mulheres"))

        screen_share_title = "Você está visualizando a tela de Bianca - Instituto Cactus Visualizar Opções"
        self.assertFalse(zsync.is_meaningful_original_title(screen_share_title))
        self.assertTrue(zsync._is_pdf_title_noise_line(screen_share_title))

        bad_item = {
            "key": "5JHU95IG",
            "version": 1,
            "data": {
                "key": "5JHU95IG",
                "itemType": "journalArticle",
                "title": screen_share_title,
                "libraryCatalog": "Zotero",
            },
        }
        self.assertEqual(zsync.classify_bad_parent_title_reason(bad_item), "screen_share_ui")
        self.assertTrue(zsync.is_unverified_bad_parent_title(bad_item))

        with tempfile.TemporaryDirectory() as temp_dir:
            pdf_path = Path(temp_dir) / "slide.pdf"
            pdf_path.write_bytes(b"%PDF-1.4")

            def fake_run(cmd, **_kwargs):
                if cmd[0].endswith("pdftotext"):
                    return subprocess.CompletedProcess(
                        cmd,
                        0,
                        stdout=(
                            "Lucas Camilo Carvalho\n"
                            "Você está visualizando a tela de Bianca - Instituto Cactus\n"
                            "Visualizar Opções\n"
                        ),
                        stderr="",
                    )
                if cmd[0].endswith("pdfinfo"):
                    return subprocess.CompletedProcess(
                        cmd,
                        0,
                        stdout="Title: Comitê de Jovens - Instituto Cactus\n",
                        stderr="",
                    )
                raise AssertionError(f"Unexpected command: {cmd}")

            with (
                unittest.mock.patch.object(zsync.shutil, "which", side_effect=lambda name: f"/usr/bin/{name}"),
                unittest.mock.patch.object(zsync.subprocess, "run", side_effect=fake_run),
            ):
                candidate, source = zsync.extract_title_candidate_from_pdf(str(pdf_path))
        self.assertIsNone(candidate)
        self.assertEqual(source, "screen_share_manual_review")

    def test_sync_title_review_tags_applies_skips_and_clears_stale_tags(self):
        screen_share_title = "Você está visualizando a tela de Bianca - Instituto Cactus Visualizar Opções"
        parent_items = {
            "5JHU95IG": {
                "key": "5JHU95IG",
                "version": 1,
                "data": {
                    "key": "5JHU95IG",
                    "version": 1,
                    "itemType": "journalArticle",
                    "title": screen_share_title,
                    "tags": [],
                    "libraryCatalog": "Zotero",
                },
            },
            "FIXED1": {
                "key": "FIXED1",
                "version": 2,
                "data": {
                    "key": "FIXED1",
                    "version": 2,
                    "itemType": "journalArticle",
                    "title": "Adolescentes e mulheres na saúde mental",
                    "tags": [{"tag": zsync.REVIEW_TITLE_TAG}],
                    "libraryCatalog": "Zotero",
                },
            },
        }
        attachments = [
            {
                "key": "VFU5392S",
                "data": {
                    "key": "VFU5392S",
                    "parentItem": "5JHU95IG",
                    "itemType": "attachment",
                    "linkMode": "imported_file",
                    "contentType": "application/pdf",
                    "filename": f"{screen_share_title}.pdf",
                },
            },
            {
                "key": "ATTFIX1",
                "data": {
                    "key": "ATTFIX1",
                    "parentItem": "FIXED1",
                    "itemType": "attachment",
                    "linkMode": "imported_file",
                    "contentType": "application/pdf",
                    "filename": "Adolescentes e mulheres na saúde mental.pdf",
                },
            },
        ]

        fake_zot = unittest.mock.Mock()
        captured_batches = []

        def fake_batch(_zot, pending, rebuild_on_conflict=None):
            captured_batches.append([entry["key"] for entry in pending])
            confirmed = {}
            for entry in pending:
                payload = dict(entry["payload"])
                payload["version"] = int(payload.get("version", 0)) + 1
                confirmed[entry["key"]] = {"data": payload, "version": payload["version"]}
            return {"confirmed": confirmed, "failed": {}}

        stats = {}
        with (
            tempfile.TemporaryDirectory() as temp_dir,
            unittest.mock.patch.object(zsync, "TITLE_REVIEW_STATE_FILE", str(Path(temp_dir) / "state.json")),
            unittest.mock.patch.object(zsync, "update_zotero_items_batch", side_effect=fake_batch),
        ):
            reviews = zsync.sync_title_review_tags(fake_zot, attachments, parent_items, stats, apply=True)

            self.assertEqual([r["parent_key"] for r in reviews], ["5JHU95IG"])
            self.assertEqual(stats["title_review_needed"], 1)
            self.assertEqual(stats["title_review_tags_applied"], 1)
            self.assertEqual(stats["title_review_tags_removed"], 1)
            self.assertEqual(captured_batches, [["5JHU95IG"], ["FIXED1"]])
            self.assertTrue(zsync._item_has_tag(parent_items["5JHU95IG"], zsync.REVIEW_TITLE_TAG))
            self.assertFalse(zsync._item_has_tag(parent_items["FIXED1"], zsync.REVIEW_TITLE_TAG))
            self.assertTrue(zsync.has_noteworthy_sync_activity(stats))
            body = zsync.build_completion_notification_body(stats, None)
            self.assertIn(zsync.REVIEW_TITLE_TAG, body)
            self.assertIn("Review titles: 1", body)

            # Second run is idempotent: no redundant batch writes.
            stats2 = {}
            captured_batches.clear()
            zsync.sync_title_review_tags(fake_zot, attachments, parent_items, stats2, apply=True)
            self.assertEqual(captured_batches, [])
            self.assertEqual(stats2["title_review_tags_applied"], 0)
            self.assertEqual(stats2["title_review_tags_removed"], 0)

    def test_reconcile_post_recognition_tags_unrepairable_screen_share_item(self):
        screen_share_title = "Você está visualizando a tela de Bianca - Instituto Cactus Visualizar Opções"
        parent_item = {
            "key": "PAR_SS",
            "version": 1,
            "data": {
                "key": "PAR_SS",
                "version": 1,
                "itemType": "journalArticle",
                "title": screen_share_title,
                "tags": [],
                "libraryCatalog": "Zotero",
            },
        }
        fake_zot = unittest.mock.Mock()
        with (
            tempfile.TemporaryDirectory() as temp_dir,
            unittest.mock.patch.object(zsync, "TITLE_REVIEW_STATE_FILE", str(Path(temp_dir) / "state.json")),
        ):
            restored, final_name = zsync.reconcile_post_recognition_institutional_title(
                fake_zot,
                "ATT_SS",
                "PAR_SS",
                "scan1.pdf",
                screen_share_title,
                parent_item=parent_item,
                attachment_item={"key": "ATT_SS", "data": {"key": "ATT_SS", "linkMode": "imported_file"}},
            )
        self.assertFalse(restored)
        self.assertEqual(final_name, "scan1.pdf")
        fake_zot.update_item.assert_called_once()
        self.assertTrue(zsync._item_has_tag(parent_item, zsync.REVIEW_TITLE_TAG))

        # Meaningful original filename is restored instead of tagging for manual review.
        parent_item_meaningful = {
            "key": "PAR_SS2",
            "version": 1,
            "data": {
                "key": "PAR_SS2",
                "version": 1,
                "itemType": "journalArticle",
                "title": screen_share_title,
                "tags": [],
                "libraryCatalog": "Zotero",
            },
        }
        fake_zot2 = unittest.mock.Mock()
        with unittest.mock.patch.object(zsync, "update_zotero_attachment_filename"):
            restored2, final_name2 = zsync.reconcile_post_recognition_institutional_title(
                fake_zot2,
                "ATT_SS2",
                "PAR_SS2",
                "Apresentação propósito e valores Instituto Cactus.pdf",
                screen_share_title,
                parent_item=parent_item_meaningful,
                attachment_item={
                    "key": "ATT_SS2",
                    "data": {"key": "ATT_SS2", "linkMode": "imported_file", "filename": f"{screen_share_title}.pdf"},
                },
            )
        self.assertTrue(restored2)
        self.assertEqual(
            parent_item_meaningful["data"]["title"],
            "Apresentação propósito e valores Instituto Cactus",
        )
        self.assertFalse(zsync._item_has_tag(parent_item_meaningful, zsync.REVIEW_TITLE_TAG))
        self.assertTrue(final_name2.endswith(".pdf"))

    def test_manual_removal_of_title_review_tag_keeps_title_until_changed(self):
        screen_share_title = "Você está visualizando a tela de Bianca - Instituto Cactus Visualizar Opções"
        parent_items = {
            "5JHU95IG": {
                "key": "5JHU95IG",
                "version": 1,
                "data": {
                    "key": "5JHU95IG",
                    "version": 1,
                    "itemType": "journalArticle",
                    "title": screen_share_title,
                    "tags": [],
                    "libraryCatalog": "Zotero",
                },
            },
        }
        attachments = [
            {
                "key": "VFU5392S",
                "data": {
                    "key": "VFU5392S",
                    "parentItem": "5JHU95IG",
                    "itemType": "attachment",
                    "linkMode": "imported_file",
                    "contentType": "application/pdf",
                    "filename": "Slide propósito e valores.pdf",
                },
            },
        ]

        fake_zot = unittest.mock.Mock()
        captured_batches = []

        def fake_batch(_zot, pending, rebuild_on_conflict=None):
            captured_batches.append([entry["key"] for entry in pending])
            confirmed = {}
            for entry in pending:
                payload = dict(entry["payload"])
                payload["version"] = int(payload.get("version", 0)) + 1
                confirmed[entry["key"]] = {"data": payload, "version": payload["version"]}
            return {"confirmed": confirmed, "failed": {}}

        with tempfile.TemporaryDirectory() as temp_dir:
            state_path = str(Path(temp_dir) / "title_review_state.json")

            # 1. Initial sync tags the item and records it as tagged.
            stats1 = {}
            with unittest.mock.patch.object(zsync, "update_zotero_items_batch", side_effect=fake_batch):
                zsync.sync_title_review_tags(fake_zot, attachments, parent_items, stats1, apply=True, state_path=state_path)
            self.assertEqual(stats1["title_review_tags_applied"], 1)
            self.assertTrue(zsync._item_has_tag(parent_items["5JHU95IG"], zsync.REVIEW_TITLE_TAG))

            # 2. User removes the tag in Zotero while keeping the same title -> treated as keep/dismissed.
            parent_items["5JHU95IG"]["data"]["tags"] = []
            captured_batches.clear()
            stats2 = {}
            with unittest.mock.patch.object(zsync, "update_zotero_items_batch", side_effect=fake_batch):
                reviews2 = zsync.sync_title_review_tags(
                    fake_zot, attachments, parent_items, stats2, apply=True, state_path=state_path,
                )
            self.assertEqual(reviews2, [])
            self.assertEqual(captured_batches, [])
            self.assertEqual(stats2["title_review_needed"], 0)
            self.assertEqual(stats2["title_review_tags_applied"], 0)
            self.assertEqual(stats2["title_review_dismissed"], 1)
            self.assertFalse(zsync._item_has_tag(parent_items["5JHU95IG"], zsync.REVIEW_TITLE_TAG))

            # Auto-repair must also skip the dismissed item.
            loaded = zsync.load_title_review_state(state_path)
            _, dismissed_keys, _ = zsync.reconcile_title_review_dismissals(parent_items, loaded)
            self.assertEqual(dismissed_keys, {"5JHU95IG"})
            self.assertEqual(
                zsync.plan_institutional_title_repairs(
                    attachments, parent_items, include_pdf_fallback=False, dismissed_parent_keys=dismissed_keys,
                ),
                [],
            )

            # 3. Title changes to a different bad title -> flagged again.
            parent_items["5JHU95IG"]["data"]["title"] = "You are viewing Bianca's screen"
            captured_batches.clear()
            stats3 = {}
            with unittest.mock.patch.object(zsync, "update_zotero_items_batch", side_effect=fake_batch):
                reviews3 = zsync.sync_title_review_tags(
                    fake_zot, attachments, parent_items, stats3, apply=True, state_path=state_path,
                )
            self.assertEqual([r["parent_key"] for r in reviews3], ["5JHU95IG"])
            self.assertEqual(stats3["title_review_tags_applied"], 1)

            # 4. Title fixed to a valid title -> both tagged and dismissed state cleared.
            parent_items["5JHU95IG"]["data"]["title"] = "Adolescentes e mulheres na saúde mental"
            stats4 = {}
            with unittest.mock.patch.object(zsync, "update_zotero_items_batch", side_effect=fake_batch):
                zsync.sync_title_review_tags(
                    fake_zot, attachments, parent_items, stats4, apply=True, state_path=state_path,
                )
            self.assertEqual(stats4["title_review_tags_removed"], 1)
            self.assertEqual(zsync.load_title_review_state(state_path), {"tagged": {}, "dismissed": {}})

    def test_domain_title_detection_and_certificate_extraction(self):
        self.assertTrue(zsync.is_domain_or_url_title("e-certificado.com"))
        self.assertTrue(zsync.is_domain_or_url_title("e-certificado.com -  "))
        self.assertTrue(zsync.is_domain_or_url_title("https://even3.com.br/cert/123"))
        self.assertFalse(zsync.is_domain_or_url_title("Certificado - Carreira de Excelência Na Prática"))
        self.assertFalse(zsync.is_meaningful_original_title("e-certificado.com"))
        self.assertTrue(zsync._is_pdf_title_noise_line("e-certificado.com"))

        bad_item = {
            "key": "45GD6U99",
            "version": 1,
            "data": {
                "key": "45GD6U99",
                "itemType": "journalArticle",
                "title": "e-certificado.com",
                "libraryCatalog": "Zotero",
            },
        }
        self.assertEqual(zsync.classify_bad_parent_title_reason(bad_item), "domain_or_url")
        self.assertTrue(zsync.is_unverified_bad_parent_title(bad_item))

        cert_text = (
            "Certificamos que LUCAS CAMILO CARVALHO concluiu o curso Carreira de Excelência\n"
            "Na Prática, executado pela Na Prática, realizado de norte a sul do Brasil, com um módulo\n"
            "presencial no dia 13 de setembro de 2025 e um módulo online no dia 11 de outubro de\n"
            "2025.\n"
            "Código do Certificado: 2712036A2F9E2B5C17564340 · Verifique autenticidade em: e-certificado.com\n"
        )
        self.assertEqual(
            zsync.extract_certificate_title_from_pdf_text(cert_text),
            "Certificado - Carreira de Excelência Na Prática",
        )

        with tempfile.TemporaryDirectory() as temp_dir:
            pdf_path = Path(temp_dir) / "cert.pdf"
            pdf_path.write_bytes(b"%PDF-1.4")

            def fake_run(cmd, **_kwargs):
                if cmd[0].endswith("pdftotext"):
                    return subprocess.CompletedProcess(cmd, 0, stdout=cert_text, stderr="")
                if cmd[0].endswith("pdfinfo"):
                    return subprocess.CompletedProcess(cmd, 0, stdout="Title: e-certificado.com\n", stderr="")
                raise AssertionError(f"Unexpected command: {cmd}")

            with (
                unittest.mock.patch.object(zsync.shutil, "which", side_effect=lambda name: f"/usr/bin/{name}"),
                unittest.mock.patch.object(zsync.subprocess, "run", side_effect=fake_run),
            ):
                candidate, source = zsync.extract_title_candidate_from_pdf(
                    str(pdf_path),
                    rejected_titles=["e-certificado.com"],
                )
        self.assertEqual(candidate, "Certificado - Carreira de Excelência Na Prática")
        self.assertEqual(source, "pdf_first_page")

    def test_enforce_attachment_metadata_filenames_renames_junk_filename_without_author_year(self):
        parent_items = {
            "CERT1": {
                "key": "CERT1",
                "version": 1,
                "data": {
                    "key": "CERT1",
                    "itemType": "journalArticle",
                    "title": "Certificado - Carreira de Excelência Na Prática",
                    "creators": [],
                    "date": "",
                    "libraryCatalog": "Zotero",
                },
            },
            "KEEP1": {
                "key": "KEEP1",
                "version": 1,
                "data": {
                    "key": "KEEP1",
                    "itemType": "document",
                    "title": "Outro documento sem autor",
                    "creators": [],
                    "date": "",
                    "libraryCatalog": "",
                },
            },
        }
        attachments = [
            {
                "key": "ATTC1",
                "data": {
                    "key": "ATTC1",
                    "parentItem": "CERT1",
                    "itemType": "attachment",
                    "linkMode": "imported_file",
                    "contentType": "application/pdf",
                    "filename": "e-certificado.com -  .pdf",
                },
            },
            {
                "key": "ATTK1",
                "data": {
                    "key": "ATTK1",
                    "parentItem": "KEEP1",
                    "itemType": "attachment",
                    "linkMode": "imported_file",
                    "contentType": "application/pdf",
                    "filename": "Nome descritivo existente.pdf",
                },
            },
        ]
        captured = []

        def fake_flush(_zot, candidates):
            captured.extend(candidates)
            return [(c, {"data": {}, "version": 2}, None) for c in candidates]

        stats = {}
        with unittest.mock.patch.object(zsync, "_flush_attachment_filename_renames_batch", side_effect=fake_flush):
            changed = zsync.enforce_attachment_metadata_filenames(
                unittest.mock.Mock(),
                attachments,
                parent_items,
                stats,
            )
        self.assertTrue(changed)
        self.assertEqual(len(captured), 1)
        self.assertEqual(captured[0]["key"], "ATTC1")
        self.assertEqual(
            captured[0]["desired_name"],
            "Certificado - Carreira de Excelência Na Prática.pdf",
        )

    def test_numbered_section_heading_classification_and_noise_filter(self):
        self.assertTrue(zsync.is_numbered_section_heading_title("3. ANTECEDENTES PESSOAIS"))
        self.assertTrue(zsync.is_numbered_section_heading_title("4.1. O surgimento do behaviorismo"))
        self.assertTrue(
            zsync.is_numbered_section_heading_title(
                "3. O DSM-II: O Casamento entre Psicodinâmica e Psiquiatria (1952-1968)"
            )
        )
        self.assertFalse(zsync.is_numbered_section_heading_title("Anamnese caso Davi"))
        self.assertFalse(zsync.is_numbered_section_heading_title("2024: Um estudo"))

        self.assertTrue(zsync._is_pdf_title_noise_line("1. IDENTIFICAÇÃO"))
        self.assertTrue(zsync._is_pdf_title_noise_line("3. ANTECEDENTES PESSOAIS"))
        self.assertTrue(zsync._is_pdf_title_noise_line("4.1. O surgimento do behaviorismo"))

        scraped_item = {
            "key": "UGG47IWH",
            "version": 1,
            "data": {
                "key": "UGG47IWH",
                "itemType": "journalArticle",
                "title": "3. ANTECEDENTES PESSOAIS",
                "libraryCatalog": "Zotero",
                "creators": [
                    {"creatorType": "author", "firstName": "Da", "lastName": "Mãe"},
                    {"creatorType": "author", "firstName": "Do", "lastName": "Pai"},
                ],
            },
        }
        manual_item = {
            "key": "MANUAL1",
            "version": 1,
            "data": {
                "key": "MANUAL1",
                "itemType": "document",
                "title": "2. A produção do fracasso escolar (PARTE I)",
                "libraryCatalog": "",
                "creators": [],
            },
        }
        verified_item = {
            "key": "VERIF1",
            "version": 1,
            "data": {
                "key": "VERIF1",
                "itemType": "journalArticle",
                "title": "3. O DSM-II e sua história",
                "libraryCatalog": "Zotero",
                "DOI": "10.1234/example",
                "creators": [],
            },
        }

        self.assertEqual(zsync.classify_bad_parent_title_reason(scraped_item), "section_heading")
        self.assertEqual(zsync.classify_bad_parent_title_reason(manual_item), "")
        self.assertEqual(zsync.classify_bad_parent_title_reason(verified_item), "")

        self.assertTrue(zsync.has_only_garbage_scraped_creators(scraped_item))
        dsm_item = {
            "key": "TYSTX6CY",
            "version": 1,
            "data": {
                "key": "TYSTX6CY",
                "itemType": "journalArticle",
                "title": "3. O DSM-II: O Casamento entre Psicodinâmica e Psiquiatria (1952-1968)",
                "libraryCatalog": "Zotero",
                "creators": [
                    {"creatorType": "author", "firstName": "A Noção", "lastName": "de"},
                    {"creatorType": "author", "firstName": "de Adolf", "lastName": "Meyer"},
                ],
            },
        }
        self.assertTrue(zsync.has_only_garbage_scraped_creators(dsm_item))

        watson_item = {
            "key": "3PYAPQMV",
            "version": 1,
            "data": {
                "key": "3PYAPQMV",
                "itemType": "journalArticle",
                "title": "4.1. O surgimento do behaviorismo",
                "libraryCatalog": "Zotero",
                "creators": [{"creatorType": "author", "firstName": "John", "lastName": "Watson"}],
            },
        }
        self.assertFalse(zsync.has_only_garbage_scraped_creators(watson_item))
        self.assertFalse(
            zsync.is_garbage_scraped_creator(
                {"creatorType": "author", "firstName": "Maria", "lastName": "de Souza"}
            )
        )
        self.assertFalse(zsync.has_only_garbage_scraped_creators(verified_item))
        self.assertFalse(zsync.should_preserve_original_title_over_parent(dsm_item, "3. O DSM-II - de"))
        self.assertTrue(zsync.should_preserve_original_title_over_parent(scraped_item, "Anamnese caso Davi"))

    def test_reconcile_post_recognition_restores_title_and_clears_garbage_creators(self):
        parent_item = {
            "key": "UGG47IWH",
            "version": 5,
            "data": {
                "key": "UGG47IWH",
                "version": 5,
                "itemType": "journalArticle",
                "title": "3. ANTECEDENTES PESSOAIS",
                "libraryCatalog": "Zotero",
                "creators": [
                    {"creatorType": "author", "firstName": "Da", "lastName": "Mãe"},
                    {"creatorType": "author", "firstName": "Do", "lastName": "Pai"},
                ],
                "tags": [],
            },
        }
        attachment_item = {
            "key": "EQHDMBQ6",
            "version": 3,
            "data": {
                "key": "EQHDMBQ6",
                "version": 3,
                "parentItem": "UGG47IWH",
                "itemType": "attachment",
                "linkMode": "imported_file",
                "contentType": "application/pdf",
                "filename": "3. ANTECEDENTES PESSOAIS - Mãe.pdf",
            },
        }
        updated_payloads = []

        class FakeZotero:
            def update_item(self, payload):
                updated_payloads.append(dict(payload))

        with (
            unittest.mock.patch.object(zsync, "resolve_local_storage_key_dir", return_value=None),
            unittest.mock.patch.object(zsync, "update_zotero_attachment_filename") as mock_rename,
        ):
            restored, restored_name = zsync.reconcile_post_recognition_institutional_title(
                FakeZotero(),
                "EQHDMBQ6",
                "UGG47IWH",
                "Anamnese caso Davi.pdf",
                "3. ANTECEDENTES PESSOAIS",
                parent_item=parent_item,
                attachment_item=attachment_item,
            )

        self.assertTrue(restored)
        self.assertEqual(restored_name, "Anamnese caso Davi.pdf")
        self.assertEqual(len(updated_payloads), 1)
        self.assertEqual(updated_payloads[0]["title"], "Anamnese caso Davi")
        self.assertEqual(updated_payloads[0]["creators"], [])
        mock_rename.assert_called_once()
        self.assertEqual(mock_rename.call_args.args[2], "Anamnese caso Davi.pdf")

    def test_plan_section_heading_repairs_ignores_pdf_metadata_and_tags_ambiguous(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            dsm_pdf = Path(temp_dir) / "dsm.pdf"
            behav_pdf = Path(temp_dir) / "behaviorismo.pdf"
            dsm_pdf.write_bytes(b"%PDF-1.4")
            behav_pdf.write_bytes(b"%PDF-1.4")

            parent_items = {
                "TYSTX6CY": {
                    "key": "TYSTX6CY",
                    "version": 1,
                    "data": {
                        "key": "TYSTX6CY",
                        "itemType": "journalArticle",
                        "title": "3. O DSM-II: O Casamento entre Psicodinâmica e Psiquiatria (1952-1968)",
                        "libraryCatalog": "Zotero",
                        "creators": [
                            {"creatorType": "author", "firstName": "A Noção", "lastName": "de"},
                            {"creatorType": "author", "firstName": "de Adolf", "lastName": "Meyer"},
                        ],
                    },
                },
                "3PYAPQMV": {
                    "key": "3PYAPQMV",
                    "version": 1,
                    "data": {
                        "key": "3PYAPQMV",
                        "itemType": "journalArticle",
                        "title": "4.1. O surgimento do behaviorismo",
                        "libraryCatalog": "Zotero",
                        "creators": [
                            {"creatorType": "author", "firstName": "John", "lastName": "Watson"},
                        ],
                    },
                },
            }
            attachments = [
                {
                    "key": "5B5AP63F",
                    "data": {
                        "key": "5B5AP63F",
                        "parentItem": "TYSTX6CY",
                        "itemType": "attachment",
                        "linkMode": "linked_file",
                        "contentType": "application/pdf",
                        "path": str(dsm_pdf),
                        "filename": "3. O DSM-II O Casamento entre Psicodinâmica e Psiquiatria (1952-1968) - de.pdf",
                    },
                },
                {
                    "key": "6LR8RRNT",
                    "data": {
                        "key": "6LR8RRNT",
                        "parentItem": "3PYAPQMV",
                        "itemType": "attachment",
                        "linkMode": "linked_file",
                        "contentType": "application/pdf",
                        "path": str(behav_pdf),
                        "filename": "4.1. O surgimento do behaviorismo - Watson.pdf",
                    },
                },
            ]

            def fake_run(cmd, **_kwargs):
                target = cmd[-2] if cmd[0].endswith("pdftotext") else cmd[-1]
                if cmd[0].endswith("pdfinfo"):
                    raise AssertionError("pdfinfo should be skipped for section_heading items")
                if target == str(dsm_pdf):
                    text = (
                        "Guia de Estudo: Psicanálise e a Evolução\n"
                        "do DSM — Uma Perspectiva Crítica de\n"
                        "Christian Dunker\n"
                        "1. Introdução\n"
                    )
                    return subprocess.CompletedProcess(cmd, 0, stdout=text, stderr="")
                if target == str(behav_pdf):
                    text = (
                        "4. BEHAVIORISMO\n\n"
                        "profa. Ísis Vasconcelos\n\x0c"
                        "4.1. O surgimento do\n"
                        "behaviorismo\n\n"
                        "John. Watson\n\n"
                        "profa. Ísis Vasconcelos\n"
                    )
                    return subprocess.CompletedProcess(cmd, 0, stdout=text, stderr="")
                raise AssertionError(f"Unexpected command: {cmd}")

            with (
                unittest.mock.patch.object(zsync, "TARGET_FOLDER", temp_dir),
                unittest.mock.patch.object(zsync.shutil, "which", side_effect=lambda name: f"/usr/bin/{name}"),
                unittest.mock.patch.object(zsync.subprocess, "run", side_effect=fake_run),
            ):
                repairs = zsync.plan_institutional_title_repairs(
                    attachments,
                    parent_items,
                    include_pdf_fallback=True,
                )

            self.assertEqual(len(repairs), 1)
            self.assertEqual(repairs[0]["parent_key"], "TYSTX6CY")
            self.assertEqual(
                repairs[0]["new_title"],
                "Guia de Estudo Psicanálise e a Evolução do DSM — Uma Perspectiva Crítica de Christian Dunker",
            )
            self.assertEqual(repairs[0]["source"], "pdf_first_page")
            self.assertTrue(repairs[0]["clear_creators"])

            reviews = zsync.plan_manual_title_reviews(
                attachments,
                parent_items,
                repaired_parent_keys={r["parent_key"] for r in repairs},
            )
            self.assertEqual(len(reviews), 1)
            self.assertEqual(reviews[0]["parent_key"], "3PYAPQMV")
            self.assertEqual(reviews[0]["reason"], "section_heading")

    def test_enforce_attachment_metadata_filenames_renames_section_heading_attachment(self):
        parent_items = {
            "UGG47IWH": {
                "key": "UGG47IWH",
                "version": 6,
                "data": {
                    "key": "UGG47IWH",
                    "itemType": "journalArticle",
                    "title": "Anamnese caso Davi",
                    "creators": [],
                    "date": "",
                    "libraryCatalog": "Zotero",
                },
            },
        }
        attachments = [
            {
                "key": "EQHDMBQ6",
                "data": {
                    "key": "EQHDMBQ6",
                    "parentItem": "UGG47IWH",
                    "itemType": "attachment",
                    "linkMode": "imported_file",
                    "contentType": "application/pdf",
                    "filename": "3. ANTECEDENTES PESSOAIS - Mãe.pdf",
                },
            },
        ]
        captured = []

        def fake_flush(_zot, candidates):
            captured.extend(candidates)
            return [(c, {"data": {}, "version": 4}, None) for c in candidates]

        stats = {}
        with unittest.mock.patch.object(zsync, "_flush_attachment_filename_renames_batch", side_effect=fake_flush):
            changed = zsync.enforce_attachment_metadata_filenames(
                unittest.mock.Mock(),
                attachments,
                parent_items,
                stats,
            )

        self.assertTrue(changed)
        self.assertEqual(len(captured), 1)
        self.assertEqual(captured[0]["key"], "EQHDMBQ6")
        self.assertEqual(captured[0]["desired_name"], "Anamnese caso Davi.pdf")

    def _make_batch_zotero_double(
        self,
        items_by_key: dict[str, dict],
        *,
        fail_update_keys: set[str] | None = None,
        conflict_once_keys: set[str] | None = None,
    ):
        fail_keys = set(fail_update_keys or ())
        conflict_keys = set(conflict_once_keys or ())

        class BatchFakeZotero:
            def __init__(self, store: dict[str, dict]):
                self.store = store
                self.items_calls: list[list[str]] = []
                self.item_calls: list[str] = []
                self.update_items_calls: list[list[str]] = []
                self.update_item_calls: list[str] = []
                self.request = None
                self.version_counter = 100

            def items(self, **kwargs):
                raw_keys = str(kwargs.get("itemKey") or "")
                keys = [k for k in raw_keys.split(",") if k]
                self.items_calls.append(keys)
                return [self.store[k] for k in keys if k in self.store]

            def item(self, key: str):
                self.item_calls.append(key)
                return self.store[key]

            def update_items(self, payloads: list[dict]):
                self.update_items_calls.append([p["key"] for p in payloads])
                successful: dict[str, dict] = {}
                failed: dict[str, dict] = {}
                for idx, payload in enumerate(payloads):
                    key = payload["key"]
                    if key in fail_keys:
                        failed[str(idx)] = {"code": 400, "message": "Rejected in test"}
                        continue
                    if key in conflict_keys:
                        conflict_keys.remove(key)
                        failed[str(idx)] = {"code": 412, "message": "Precondition Failed"}
                        continue
                    self.version_counter += 1
                    updated = dict(payload)
                    updated["version"] = self.version_counter
                    self.store[key]["version"] = self.version_counter
                    self.store[key]["data"] = updated
                    successful[str(idx)] = {"key": key, "version": self.version_counter, "data": updated}

                class FakeResp:
                    def __init__(self, body: dict, ver: int):
                        self._body = body
                        self.headers = {"Last-Modified-Version": str(ver)}

                    def json(self):
                        return self._body

                self.request = FakeResp(
                    {"successful": successful, "unchanged": {}, "failed": failed},
                    self.version_counter,
                )
                return True

            def update_item(self, payload: dict):
                key = payload["key"]
                self.update_item_calls.append(key)
                if key in fail_keys:
                    return False
                self.version_counter += 1
                updated = dict(payload)
                updated["version"] = self.version_counter
                self.store[key]["version"] = self.version_counter
                self.store[key]["data"] = updated

                class FakeResp:
                    def __init__(self, ver: int):
                        self.headers = {"Last-Modified-Version": str(ver)}

                self.request = FakeResp(self.version_counter)
                return True

        return BatchFakeZotero(items_by_key)

    def test_recognize_standalone_batch_valid_titles_only_fetches_parents_in_chunks(self):
        count = 65
        store: dict[str, dict] = {}
        attachments: list[dict] = []
        created_parents: list[dict] = []

        for idx in range(count):
            att_key = f"ATT{idx:05d}"
            par_key = f"PAR{idx:05d}"
            title = f"Estudo empírico sobre educação pública {idx}"
            store[par_key] = {
                "key": par_key,
                "version": 1,
                "data": {
                    "key": par_key,
                    "version": 1,
                    "itemType": "journalArticle",
                    "title": title,
                    "libraryCatalog": "Zotero",
                },
            }
            store[att_key] = {
                "key": att_key,
                "version": 1,
                "data": {
                    "key": att_key,
                    "version": 1,
                    "parentItem": par_key,
                    "itemType": "attachment",
                    "linkMode": "imported_file",
                    "title": f"{title}.pdf",
                    "filename": f"{title}.pdf",
                    "contentType": "application/pdf",
                },
            }
            attachments.append(
                {
                    "key": att_key,
                    "data": {
                        "key": att_key,
                        "itemType": "attachment",
                        "contentType": "application/pdf",
                        "filename": f"{title}.pdf",
                        "title": f"{title}.pdf",
                    },
                }
            )
            created_parents.append(
                {
                    "attachmentKey": att_key,
                    "parentKey": par_key,
                    "parentTitle": title,
                    "source": "recognized",
                }
            )

        fake_zot = self._make_batch_zotero_double(store)
        stats: dict = {}
        with unittest.mock.patch.object(zsync, "ensure_desktop_recognizer_available", return_value=True), \
             unittest.mock.patch.object(
                 zsync,
                 "request_local_json",
                 return_value=(200, {"processed": count, "skipped": 0, "fallbackParents": 0, "createdParents": created_parents}),
             ), \
             unittest.mock.patch.object(zsync, "load_title_review_state") as load_state_mock, \
             unittest.mock.patch.object(zsync, "save_title_review_state") as save_state_mock, \
             unittest.mock.patch.object(zsync, "LOCAL_COPY_DIR", ""):
            changed = zsync.recognize_standalone_pdf_attachments(attachments, stats, zot=fake_zot)

        self.assertTrue(changed)
        self.assertEqual(len(fake_zot.items_calls), 2)
        self.assertEqual([len(c) for c in fake_zot.items_calls], [50, 15])
        self.assertEqual(fake_zot.item_calls, [])
        self.assertEqual(fake_zot.update_items_calls, [])
        self.assertEqual(fake_zot.update_item_calls, [])
        load_state_mock.assert_not_called()
        save_state_mock.assert_not_called()

    def test_recognize_standalone_batch_filename_repairs_over_50_and_skips_failed_parent_rename(self):
        count = 60
        fail_parent = "PAR00005"
        store: dict[str, dict] = {}
        attachments: list[dict] = []
        created_parents: list[dict] = []

        for idx in range(count):
            att_key = f"ATT{idx:05d}"
            par_key = f"PAR{idx:05d}"
            orig_title = f"Análise de políticas públicas municipais {idx}"
            orig_filename = f"{orig_title}.pdf"
            store[par_key] = {
                "key": par_key,
                "version": 2,
                "data": {
                    "key": par_key,
                    "version": 2,
                    "itemType": "journalArticle",
                    "title": "UNIVERSIDADE FEDERAL DA BAHIA",
                    "libraryCatalog": "Zotero",
                },
            }
            store[att_key] = {
                "key": att_key,
                "version": 2,
                "data": {
                    "key": att_key,
                    "version": 2,
                    "parentItem": par_key,
                    "itemType": "attachment",
                    "linkMode": "imported_file",
                    "title": "UNIVERSIDADE FEDERAL DA BAHIA.pdf",
                    "filename": "UNIVERSIDADE FEDERAL DA BAHIA.pdf",
                    "contentType": "application/pdf",
                },
            }
            attachments.append(
                {
                    "key": att_key,
                    "data": {
                        "key": att_key,
                        "itemType": "attachment",
                        "contentType": "application/pdf",
                        "filename": orig_filename,
                        "title": orig_filename,
                    },
                }
            )
            created_parents.append(
                {
                    "attachmentKey": att_key,
                    "parentKey": par_key,
                    "parentTitle": "UNIVERSIDADE FEDERAL DA BAHIA",
                    "source": "recognized",
                }
            )

        fake_zot = self._make_batch_zotero_double(store, fail_update_keys={fail_parent})
        stats: dict = {}
        with unittest.mock.patch.object(zsync, "ensure_desktop_recognizer_available", return_value=True), \
             unittest.mock.patch.object(
                 zsync,
                 "request_local_json",
                 return_value=(200, {"processed": count, "skipped": 0, "fallbackParents": 0, "createdParents": created_parents}),
             ), \
             unittest.mock.patch.object(zsync, "LOCAL_COPY_DIR", ""):
            changed = zsync.recognize_standalone_pdf_attachments(attachments, stats, zot=fake_zot)

        self.assertTrue(changed)
        # 2 parent GETs + 2 attachment GETs = 4 batched GETs
        self.assertEqual([len(c) for c in fake_zot.items_calls], [50, 10, 50, 10])
        # 2 parent POSTs (50 + 10) + 2 attachment rename POSTs (50 + 9 confirmed) = 4 batched POSTs
        self.assertEqual([len(c) for c in fake_zot.update_items_calls], [50, 10, 50, 9])
        self.assertEqual(fake_zot.item_calls, [])
        self.assertEqual(fake_zot.update_item_calls, [])

        # Failed parent was NOT updated and its attachment was NOT renamed
        self.assertEqual(store[fail_parent]["data"]["title"], "UNIVERSIDADE FEDERAL DA BAHIA")
        self.assertEqual(store["ATT00005"]["data"]["filename"], "UNIVERSIDADE FEDERAL DA BAHIA.pdf")

        # Confirmed parents and attachments were updated
        self.assertEqual(store["PAR00000"]["data"]["title"], "Análise de políticas públicas municipais 0")
        self.assertEqual(store["ATT00000"]["data"]["filename"], "Análise de políticas públicas municipais 0.pdf")
        self.assertEqual(store["PAR00059"]["data"]["title"], "Análise de políticas públicas municipais 59")
        self.assertEqual(store["ATT00059"]["data"]["filename"], "Análise de políticas públicas municipais 59.pdf")

    def test_recognize_standalone_batch_mixed_pdf_repair_review_tags_state_once_and_412_conflict(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            state_path = os.path.join(tmpdir, "title_review_state.json")
            storage_dir = os.path.join(tmpdir, "storage")
            pdf_dir = os.path.join(storage_dir, "ATTPDF01")
            os.makedirs(pdf_dir, exist_ok=True)
            pdf_file = os.path.join(pdf_dir, "UNIVERSIDADE DO ESTADO DA BAHIA.pdf")
            with open(pdf_file, "wb") as fh:
                fh.write(b"%PDF-1.4\n")

            store: dict[str, dict] = {
                # 1. Valid title (must not be fetched as attachment or updated)
                "PARVAL01": {
                    "key": "PARVAL01",
                    "version": 1,
                    "data": {
                        "key": "PARVAL01",
                        "version": 1,
                        "itemType": "journalArticle",
                        "title": "A psicologia social contemporânea no Brasil",
                        "libraryCatalog": "Zotero",
                    },
                },
                # 2. PDF-extracted title repair (hits 412 once on batch update, rebuilt on conflict)
                "PARPDF01": {
                    "key": "PARPDF01",
                    "version": 2,
                    "data": {
                        "key": "PARPDF01",
                        "version": 2,
                        "itemType": "journalArticle",
                        "title": "UNIVERSIDADE DO ESTADO DA BAHIA",
                        "creators": [{"creatorType": "author", "lastName": "Silva"}],
                        "date": "2025",
                        "libraryCatalog": "Zotero",
                    },
                },
                "ATTPDF01": {
                    "key": "ATTPDF01",
                    "version": 2,
                    "data": {
                        "key": "ATTPDF01",
                        "version": 2,
                        "parentItem": "PARPDF01",
                        "itemType": "attachment",
                        "linkMode": "imported_file",
                        "title": "UNIVERSIDADE DO ESTADO DA BAHIA.pdf",
                        "filename": "UNIVERSIDADE DO ESTADO DA BAHIA.pdf",
                        "contentType": "application/pdf",
                    },
                },
                # 3. Unrepairable bad title #1 (confirmed tag)
                "PARREV01": {
                    "key": "PARREV01",
                    "version": 3,
                    "data": {
                        "key": "PARREV01",
                        "version": 3,
                        "itemType": "journalArticle",
                        "title": "Você está visualizando a tela de Bianca - Instituto Cactus Visualizar Opções",
                        "tags": [],
                        "libraryCatalog": "Zotero",
                    },
                },
                "ATTREV01": {
                    "key": "ATTREV01",
                    "version": 3,
                    "data": {
                        "key": "ATTREV01",
                        "version": 3,
                        "parentItem": "PARREV01",
                        "itemType": "attachment",
                        "linkMode": "imported_file",
                        "title": "doc1.pdf",
                        "filename": "doc1.pdf",
                        "contentType": "application/pdf",
                    },
                },
                # 4. Unrepairable bad title #2 (confirmed tag; proves single state write for multiple tags)
                "PARREV02": {
                    "key": "PARREV02",
                    "version": 4,
                    "data": {
                        "key": "PARREV02",
                        "version": 4,
                        "itemType": "journalArticle",
                        "title": "Você está visualizando a tela de Lucas - Projeto Visualizar Opções",
                        "tags": [],
                        "libraryCatalog": "Zotero",
                    },
                },
                "ATTREV02": {
                    "key": "ATTREV02",
                    "version": 4,
                    "data": {
                        "key": "ATTREV02",
                        "version": 4,
                        "parentItem": "PARREV02",
                        "itemType": "attachment",
                        "linkMode": "imported_file",
                        "title": "doc2.pdf",
                        "filename": "doc2.pdf",
                        "contentType": "application/pdf",
                    },
                },
                # 5. Unrepairable bad title #3 (tag update fails -> must NOT be recorded in state)
                "PARREV03": {
                    "key": "PARREV03",
                    "version": 5,
                    "data": {
                        "key": "PARREV03",
                        "version": 5,
                        "itemType": "journalArticle",
                        "title": "Você está visualizando a tela de Maria - Equipe Visualizar Opções",
                        "tags": [],
                        "libraryCatalog": "Zotero",
                    },
                },
                "ATTREV03": {
                    "key": "ATTREV03",
                    "version": 5,
                    "data": {
                        "key": "ATTREV03",
                        "version": 5,
                        "parentItem": "PARREV03",
                        "itemType": "attachment",
                        "linkMode": "imported_file",
                        "title": "doc3.pdf",
                        "filename": "doc3.pdf",
                        "contentType": "application/pdf",
                    },
                },
            }

            attachments = [
                {
                    "key": "ATTVAL01",
                    "data": {"key": "ATTVAL01", "itemType": "attachment", "contentType": "application/pdf", "filename": "A psicologia social contemporânea no Brasil.pdf"},
                },
                {
                    "key": "ATTPDF01",
                    "data": {"key": "ATTPDF01", "itemType": "attachment", "contentType": "application/pdf", "filename": "UNIVERSIDADE DO ESTADO DA BAHIA.pdf"},
                },
                {
                    "key": "ATTREV01",
                    "data": {"key": "ATTREV01", "itemType": "attachment", "contentType": "application/pdf", "filename": "doc1.pdf"},
                },
                {
                    "key": "ATTREV02",
                    "data": {"key": "ATTREV02", "itemType": "attachment", "contentType": "application/pdf", "filename": "doc2.pdf"},
                },
                {
                    "key": "ATTREV03",
                    "data": {"key": "ATTREV03", "itemType": "attachment", "contentType": "application/pdf", "filename": "doc3.pdf"},
                },
            ]
            created_parents = [
                {"attachmentKey": "ATTVAL01", "parentKey": "PARVAL01", "parentTitle": "A psicologia social contemporânea no Brasil", "source": "recognized"},
                {"attachmentKey": "ATTPDF01", "parentKey": "PARPDF01", "parentTitle": "UNIVERSIDADE DO ESTADO DA BAHIA", "source": "recognized"},
                {"attachmentKey": "ATTREV01", "parentKey": "PARREV01", "parentTitle": "Você está visualizando a tela de Bianca - Instituto Cactus Visualizar Opções", "source": "recognized"},
                {"attachmentKey": "ATTREV02", "parentKey": "PARREV02", "parentTitle": "Você está visualizando a tela de Lucas - Projeto Visualizar Opções", "source": "recognized"},
                {"attachmentKey": "ATTREV03", "parentKey": "PARREV03", "parentTitle": "Você está visualizando a tela de Maria - Equipe Visualizar Opções", "source": "recognized"},
            ]

            fake_zot = self._make_batch_zotero_double(
                store,
                fail_update_keys={"PARREV03"},
                conflict_once_keys={"PARPDF01"},
            )
            stats: dict = {}
            with unittest.mock.patch.object(zsync, "ensure_desktop_recognizer_available", return_value=True), \
                 unittest.mock.patch.object(
                     zsync,
                     "request_local_json",
                     return_value=(200, {"processed": 5, "skipped": 0, "fallbackParents": 0, "createdParents": created_parents}),
                 ), \
                 unittest.mock.patch.object(zsync, "LOCAL_COPY_DIR", storage_dir), \
                 unittest.mock.patch.object(zsync, "TITLE_REVIEW_STATE_FILE", state_path), \
                 unittest.mock.patch.object(
                     zsync,
                     "extract_title_candidate_from_pdf",
                     return_value=("Relatório de pesquisa em psicologia comunitária", "pdf_first_page"),
                 ), \
                 unittest.mock.patch.object(zsync, "load_title_review_state", wraps=zsync.load_title_review_state) as load_spy, \
                 unittest.mock.patch.object(zsync, "save_title_review_state", wraps=zsync.save_title_review_state) as save_spy:
                changed = zsync.recognize_standalone_pdf_attachments(attachments, stats, zot=fake_zot)

            self.assertTrue(changed)
            # Parent fetch (5 keys) + attachment fetch (only 4 bad-title attachments, NOT ATTVAL01)
            self.assertEqual(len(fake_zot.items_calls), 2)
            self.assertEqual(fake_zot.items_calls[1], ["ATTPDF01", "ATTREV01", "ATTREV02", "ATTREV03"])
            # 1 combined parent batch update (4 items) + 1 attachment rename batch (1 item)
            self.assertEqual(len(fake_zot.update_items_calls), 2)
            self.assertEqual(fake_zot.update_items_calls[0], ["PARPDF01", "PARREV01", "PARREV02", "PARREV03"])
            self.assertEqual(fake_zot.update_items_calls[1], ["ATTPDF01"])
            # Only PARPDF01 triggered 412 conflict reload + single retry
            self.assertEqual(fake_zot.item_calls, ["PARPDF01"])
            self.assertEqual(fake_zot.update_item_calls, ["PARPDF01"])

            # PDF repair applied after 412 retry and attachment renamed both on disk and in Zotero
            expected_pdf_name = "Relatório de pesquisa em psicologia comunitária - Silva 2025.pdf"
            self.assertEqual(store["PARPDF01"]["data"]["title"], "Relatório de pesquisa em psicologia comunitária")
            self.assertEqual(store["ATTPDF01"]["data"]["filename"], expected_pdf_name)
            self.assertTrue(os.path.exists(os.path.join(pdf_dir, expected_pdf_name)))

            # State file read and written exactly ONCE for both confirmed review tags
            self.assertEqual(load_spy.call_count, 1)
            self.assertEqual(save_spy.call_count, 1)
            saved_state = zsync.load_title_review_state(state_path)
            self.assertIn("PARREV01", saved_state["tagged"])
            self.assertIn("PARREV02", saved_state["tagged"])
            self.assertNotIn("PARREV03", saved_state["tagged"])

    def test_pdf_title_cache_skips_subprocesses_and_which_on_repeat_scans(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            storage_dir = Path(temp_dir) / "storage"
            cache_path = str(Path(temp_dir) / "pdf_title_cache.json")

            att1_dir = storage_dir / "ATTPOS01"
            att1_dir.mkdir(parents=True)
            pdf_pos = att1_dir / "UNIVERSIDADE FEDERAL DA BAHIA.pdf"
            pdf_pos.write_bytes(b"%PDF-1.4 positive")

            att2_dir = storage_dir / "ATTNEG02"
            att2_dir.mkdir(parents=True)
            pdf_neg = att2_dir / "UNIVERSIDADE FEDERAL DA BAHIA.pdf"
            pdf_neg.write_bytes(b"%PDF-1.4 negative")

            parent_items = {
                "PARPOS01": {
                    "key": "PARPOS01",
                    "version": 1,
                    "data": {
                        "key": "PARPOS01",
                        "itemType": "journalArticle",
                        "title": "UNIVERSIDADE FEDERAL DA BAHIA",
                        "libraryCatalog": "Zotero",
                    },
                },
                "PARNEG02": {
                    "key": "PARNEG02",
                    "version": 1,
                    "data": {
                        "key": "PARNEG02",
                        "itemType": "journalArticle",
                        "title": "UNIVERSIDADE FEDERAL DA BAHIA",
                        "libraryCatalog": "Zotero",
                    },
                },
            }
            attachments = [
                {
                    "key": "ATTPOS01",
                    "data": {
                        "key": "ATTPOS01",
                        "parentItem": "PARPOS01",
                        "itemType": "attachment",
                        "linkMode": "imported_file",
                        "contentType": "application/pdf",
                        "filename": "UNIVERSIDADE FEDERAL DA BAHIA.pdf",
                    },
                },
                {
                    "key": "ATTNEG02",
                    "data": {
                        "key": "ATTNEG02",
                        "parentItem": "PARNEG02",
                        "itemType": "attachment",
                        "linkMode": "imported_file",
                        "contentType": "application/pdf",
                        "filename": "UNIVERSIDADE FEDERAL DA BAHIA.pdf",
                    },
                },
            ]

            which_calls: list[str] = []
            run_calls: list[list[str]] = []

            def fake_which(name):
                which_calls.append(name)
                return f"/usr/bin/{name}"

            def fake_run(cmd, **_kwargs):
                run_calls.append(list(cmd))
                exe = Path(cmd[0]).name
                target = cmd[-2] if exe == "pdftotext" else cmd[-1]
                if exe == "pdftotext":
                    if target == str(pdf_pos):
                        return subprocess.CompletedProcess(
                            cmd,
                            0,
                            stdout="UNIVERSIDADE FEDERAL DA BAHIA\nPsicologia social e políticas públicas\n",
                            stderr="",
                        )
                    return subprocess.CompletedProcess(cmd, 0, stdout="UNIVERSIDADE FEDERAL DA BAHIA\n", stderr="")
                if exe == "pdfinfo":
                    return subprocess.CompletedProcess(cmd, 0, stdout="Title: \n", stderr="")
                raise AssertionError(f"Unexpected binary: {cmd}")

            # Run 1: cold cache -> populates both positive and negative outcomes with 1 which() per binary.
            cache_run1 = zsync.load_pdf_title_cache(cache_path)
            self.assertEqual(cache_run1, {})
            with (
                unittest.mock.patch.object(zsync, "LOCAL_COPY_DIR", str(storage_dir)),
                unittest.mock.patch.object(zsync.shutil, "which", side_effect=fake_which),
                unittest.mock.patch.object(zsync.subprocess, "run", side_effect=fake_run),
            ):
                planned1 = zsync.repair_institutional_parent_titles(
                    None,
                    attachments,
                    parent_items,
                    {},
                    apply=False,
                    include_pdf_fallback=True,
                    pdf_title_cache=cache_run1,
                    pdf_title_cache_path=cache_path,
                )

            self.assertEqual(len(planned1), 1)
            self.assertEqual(planned1[0]["parent_key"], "PARPOS01")
            self.assertEqual(planned1[0]["new_title"], "Psicologia social e políticas públicas")
            self.assertEqual(which_calls, ["pdftotext", "pdfinfo"])
            self.assertEqual(len(run_calls), 4)
            self.assertTrue(os.path.exists(cache_path))

            # Run 2: reload cache from disk -> zero subprocesses, zero which(), and no redundant save.
            which_calls.clear()
            run_calls.clear()
            cache_run2 = zsync.load_pdf_title_cache(cache_path)
            self.assertEqual(len(cache_run2), 2)
            with (
                unittest.mock.patch.object(zsync, "LOCAL_COPY_DIR", str(storage_dir)),
                unittest.mock.patch.object(zsync.shutil, "which", side_effect=fake_which),
                unittest.mock.patch.object(zsync.subprocess, "run", side_effect=fake_run),
                unittest.mock.patch.object(zsync, "save_pdf_title_cache") as mock_save,
            ):
                planned2 = zsync.repair_institutional_parent_titles(
                    None,
                    attachments,
                    parent_items,
                    {},
                    apply=False,
                    include_pdf_fallback=True,
                    pdf_title_cache=cache_run2,
                    pdf_title_cache_path=cache_path,
                )

            self.assertEqual(planned2, planned1)
            self.assertEqual(which_calls, [])
            self.assertEqual(run_calls, [])
            mock_save.assert_not_called()

    def test_pdf_title_cache_invalidates_on_file_rejected_titles_and_metadata_flag_changes(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            pdf_path = Path(temp_dir) / "doc.pdf"
            pdf_path.write_bytes(b"%PDF-1.4 v1")
            cache: dict[str, dict] = {}
            run_calls: list[list[str]] = []
            current_text = ["UNIVERSIDADE FEDERAL\nTítulo Inicial do Artigo\n"]
            current_meta = ["Title: Título Metadado\n"]

            def fake_run(cmd, **_kwargs):
                run_calls.append(list(cmd))
                exe = Path(cmd[0]).name
                if exe == "pdftotext":
                    return subprocess.CompletedProcess(cmd, 0, stdout=current_text[0], stderr="")
                if exe == "pdfinfo":
                    return subprocess.CompletedProcess(cmd, 0, stdout=current_meta[0], stderr="")
                raise AssertionError(f"Unexpected binary: {cmd}")

            with (
                unittest.mock.patch.object(zsync.shutil, "which", side_effect=lambda name: f"/usr/bin/{name}"),
                unittest.mock.patch.object(zsync.subprocess, "run", side_effect=fake_run),
            ):
                # 1. Cold call populates cache
                title1, source1 = zsync.extract_title_candidate_from_pdf(
                    str(pdf_path),
                    rejected_titles=["Autor Um"],
                    allow_pdf_metadata=True,
                    pdf_title_cache=cache,
                )
                self.assertEqual((title1, source1), ("Título Metadado", "pdf_metadata"))
                self.assertEqual(len(run_calls), 2)

                # 2. Same inputs (even with differently ordered/cased rejected_titles) -> cache hit
                run_calls.clear()
                title2, source2 = zsync.extract_title_candidate_from_pdf(
                    str(pdf_path),
                    rejected_titles=["  autor um  "],
                    allow_pdf_metadata=True,
                    pdf_title_cache=cache,
                )
                self.assertEqual((title2, source2), ("Título Metadado", "pdf_metadata"))
                self.assertEqual(run_calls, [])

                # 3. rejected_titles changes -> cache miss, falls back to first page
                title3, source3 = zsync.extract_title_candidate_from_pdf(
                    str(pdf_path),
                    rejected_titles=["Autor Um", "Título Metadado"],
                    allow_pdf_metadata=True,
                    pdf_title_cache=cache,
                )
                self.assertEqual((title3, source3), ("Título Inicial do Artigo", "pdf_first_page"))
                self.assertEqual(len(run_calls), 2)

                # 4. allow_pdf_metadata changes -> cache miss
                run_calls.clear()
                title4, source4 = zsync.extract_title_candidate_from_pdf(
                    str(pdf_path),
                    rejected_titles=["Autor Um", "Título Metadado"],
                    allow_pdf_metadata=False,
                    pdf_title_cache=cache,
                )
                self.assertEqual((title4, source4), ("Título Inicial do Artigo", "pdf_first_page"))
                self.assertEqual(len(run_calls), 1)

                # 5. File size/content changes -> cache miss
                run_calls.clear()
                current_text[0] = "UNIVERSIDADE FEDERAL\nNovo Título Atualizado\n"
                pdf_path.write_bytes(b"%PDF-1.4 v2 updated content")
                title5, source5 = zsync.extract_title_candidate_from_pdf(
                    str(pdf_path),
                    rejected_titles=["Autor Um", "Título Metadado"],
                    allow_pdf_metadata=False,
                    pdf_title_cache=cache,
                )
                self.assertEqual((title5, source5), ("Novo Título Atualizado", "pdf_first_page"))
                self.assertEqual(len(run_calls), 1)

                # 6. File mtime changes with same size -> cache miss
                run_calls.clear()
                stat_before = os.stat(pdf_path)
                os.utime(pdf_path, ns=(stat_before.st_atime_ns, stat_before.st_mtime_ns + 1_000_000))
                current_text[0] = "UNIVERSIDADE FEDERAL\nTítulo Após Mtime Novo\n"
                title6, source6 = zsync.extract_title_candidate_from_pdf(
                    str(pdf_path),
                    rejected_titles=["Autor Um", "Título Metadado"],
                    allow_pdf_metadata=False,
                    pdf_title_cache=cache,
                )
                self.assertEqual((title6, source6), ("Título Após Mtime Novo", "pdf_first_page"))
                self.assertEqual(len(run_calls), 1)

    def test_pdf_title_cache_skips_caching_on_timeout_or_missing_binary_and_handles_bad_cache_file(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            pdf_path = Path(temp_dir) / "retry.pdf"
            pdf_path.write_bytes(b"%PDF-1.4")
            cache: dict[str, dict] = {}

            # 1. TimeoutExpired must not be cached -> next call retries and succeeds.
            attempts = {"count": 0}

            def flaky_run(cmd, **_kwargs):
                exe = Path(cmd[0]).name
                if exe == "pdftotext":
                    attempts["count"] += 1
                    if attempts["count"] == 1:
                        raise subprocess.TimeoutExpired(cmd=cmd, timeout=10)
                    return subprocess.CompletedProcess(
                        cmd,
                        0,
                        stdout="UNIVERSIDADE FEDERAL\nEducação crítica e democracia\n",
                        stderr="",
                    )
                if exe == "pdfinfo":
                    return subprocess.CompletedProcess(cmd, 0, stdout="Title: \n", stderr="")
                raise AssertionError(f"Unexpected binary: {cmd}")

            with (
                unittest.mock.patch.object(zsync.shutil, "which", side_effect=lambda name: f"/usr/bin/{name}"),
                unittest.mock.patch.object(zsync.subprocess, "run", side_effect=flaky_run),
            ):
                title_fail, source_fail = zsync.extract_title_candidate_from_pdf(
                    str(pdf_path),
                    pdf_title_cache=cache,
                )
                self.assertEqual((title_fail, source_fail), (None, ""))
                self.assertEqual(cache, {})

                title_ok, source_ok = zsync.extract_title_candidate_from_pdf(
                    str(pdf_path),
                    pdf_title_cache=cache,
                )
                self.assertEqual((title_ok, source_ok), ("Educação crítica e democracia", "pdf_first_page"))
                self.assertEqual(len(cache), 1)

            # 2. Missing binary must not be cached.
            cache_missing: dict[str, dict] = {}
            with unittest.mock.patch.object(zsync.shutil, "which", return_value=None):
                title_missing, source_missing = zsync.extract_title_candidate_from_pdf(
                    str(pdf_path),
                    pdf_title_cache=cache_missing,
                )
            self.assertEqual((title_missing, source_missing), (None, ""))
            self.assertEqual(cache_missing, {})

            # 3. Corrupted or version-mismatched cache file falls back to empty dict.
            bad_json_path = Path(temp_dir) / "corrupt.json"
            bad_json_path.write_text("{not valid json", encoding="utf-8")
            self.assertEqual(zsync.load_pdf_title_cache(str(bad_json_path)), {})

            wrong_version_path = Path(temp_dir) / "old_version.json"
            wrong_version_path.write_text(
                json.dumps({"version": zsync.PDF_TITLE_CACHE_VERSION + 99, "entries": {"a": {}}}),
                encoding="utf-8",
            )
            self.assertEqual(zsync.load_pdf_title_cache(str(wrong_version_path)), {})

    def test_extract_catalog_card_journal_book_manual_thesis_and_rejects_prose(self):
        # 1. Journal issue (spaced 'F ic ha C ata l o g r á f ic a')
        revista_page = (
            "REVISTA\nESTUDOS DE PSICANÁLISE\n"
            "Os artigos são de total responsabilidade dos autores.\n\n"
            "F ic ha C ata l o g r á f ic a\n"
            "ESTUDOS DE PSICANÁLISE. Rio de Janeiro: Círculo Brasileiro de Psicanálise,\n"
            "n. 55, jul. 2021. 266 p.\n"
            "Semestral. ISSN: 0100-3437 – 28 x 21cm\n"
            "1. Psicanálise – periódicos\n"
        )
        rev = zsync.extract_catalog_card_metadata_from_text(revista_page)
        self.assertIsNotNone(rev)
        self.assertEqual(rev["itemType"], "journalArticle")
        self.assertEqual(rev["title"], "Estudos de Psicanálise, n. 55")
        self.assertEqual(rev["publicationTitle"], "Estudos de Psicanálise")
        self.assertEqual(rev["publisher"], "Círculo Brasileiro de Psicanálise")
        self.assertEqual(rev["place"], "Rio de Janeiro")
        self.assertEqual(rev["issue"], "55")
        self.assertEqual(rev["date"], "2021-07")
        self.assertEqual(rev["pages"], "266")
        self.assertEqual(rev["ISSN"], "0100-3437")
        self.assertEqual(rev["libraryCatalog"], "Ficha Catalográfica")

        # 2. Book with bottom CIP footer and Organizadores
        artmed_page = (
            "© Artmed Editora Ltda., 2018.\n"
            "Gerente editorial: Letícia Bispo de Lima\n"
            "Editoração: TIPOS – design editorial e fotografia\n"
            "SAC 0800 703-3444 – www.grupoa.com.br\n"
            "D419\n\n"
            "Avaliação psicológica da inteligência e da personalidade\n"
            "/ [recurso eletrônico] / Organizadores, Claudio Simon Hutz,\n"
            "Bandeira, Denise Ruschel Bandeira, Clarissa Marceli Trentini. – Porto\n"
            "Alegre : Artmed, 2018.\n"
            "Editado também como livro eletrônico em 2018.\n"
            "ISBN 978-85-8271-488-1\n"
            "1. Psicologia – Avaliação. I. Hutz, Claudio\n"
            "Simon. II. Bandeira, Denise Ruschel. III. Trentini, Clarissa\n"
            "Marceli.\n"
            "CDU 159.91\n\n"
            "Catalogação na publicação: Karin Lorien Menoncin – CRB 10/2147\n"
        )
        book_org = zsync.extract_catalog_card_metadata_from_text(artmed_page)
        self.assertIsNotNone(book_org)
        self.assertEqual(book_org["itemType"], "book")
        self.assertEqual(book_org["title"], "Avaliação psicológica da inteligência e da personalidade")
        self.assertEqual(book_org["place"], "Porto Alegre")
        self.assertEqual(book_org["publisher"], "Artmed")
        self.assertEqual(book_org["date"], "2018")
        self.assertEqual(book_org["ISBN"], "978-85-8271-488-1")
        self.assertEqual(len(book_org["creators"]), 3)
        self.assertEqual(book_org["creators"][0]["lastName"], "Hutz")
        self.assertEqual(book_org["creators"][0]["creatorType"], "editor")

        # 3. Classic book with author heading and OCR typo in 'Catologação'
        may_page = (
            "FICHA CATALOGRÁFICA\n"
            "CIP-Brasíl. Catologação-na-fonte.\n"
            "Sindicato Nacional dos Editores de Lívros, RJ.\n"
            "May, Rollo.\n"
            "M42c A Coragem de criar / Rollo May ; tradução de\n"
            "Aulyde Soares Rodrigues. — Rio de Janeiro : Nova Fronteira, 1982.\n"
            "Tradução de: The courage to creste. Bibliografia.\n"
            "I. Criatividade I. Título. CDD — 153.35\n"
            "82-0235\n"
            "CDU — 159.954.433\n"
        )
        may = zsync.extract_catalog_card_metadata_from_text(may_page)
        self.assertIsNotNone(may)
        self.assertEqual(may["itemType"], "book")
        self.assertEqual(may["title"], "A Coragem de criar")
        self.assertEqual(may["creators"], [{"creatorType": "author", "firstName": "Rollo", "lastName": "May"}])
        self.assertEqual(may["place"], "Rio de Janeiro")
        self.assertEqual(may["publisher"], "Nova Fronteira")
        self.assertEqual(may["date"], "1982")

        # 4. Institutional manual (CFP)
        cfp_page = (
            "Dados Internacionais de Catalogação na Publicação (CIP)\n"
            "(BENITEZ Catalogação Ass. Editorial, MS, Brasil)\n"
            "M294\n"
            "1.ed.\n"
            "Manual orientativo de registro e elaboração de\n"
            "documentos psicológicos / [editor, organização\n"
            "e coordenação] Conselho Federal de Psicologia.\n"
            "– 1.ed. – Brasília, DF : Conselho Federal de\n"
            "Psicologia, 2025.\n"
            "ISBN 978-65-84219-04-5\n"
            "1. Laudos psicológicos. I. Conselho Federal de Psicologia.\n"
            "CDD 150.287\n"
        )
        cfp = zsync.extract_catalog_card_metadata_from_text(cfp_page)
        self.assertIsNotNone(cfp)
        self.assertEqual(cfp["itemType"], "book")
        self.assertEqual(cfp["title"], "Manual orientativo de registro e elaboração de documentos psicológicos")
        self.assertEqual(cfp["place"], "Brasília, DF")
        self.assertEqual(cfp["publisher"], "Conselho Federal de Psicologia")
        self.assertEqual(cfp["date"], "2025")
        self.assertEqual(cfp["edition"], "1")
        self.assertEqual(cfp["ISBN"], "978-65-84219-04-5")
        self.assertEqual(cfp["creators"], [{"creatorType": "author", "name": "Conselho Federal de Psicologia"}])

        # 5. Master's thesis
        thesis_page = (
            "Basaglia, Ricardo.\n"
            "Onboarding : a percepção dos profissionais recém-contratados no primeiro\n"
            "ano / Ricardo Basaglia. - 2019.\n"
            "70 f.\n"
            "Orientador: Beatriz Maria Braga.\n"
            "Dissertação (mestrado profissional MPA) – Fundação Getulio Vargas,\n"
            "Escola de Administração de Empresas de São Paulo.\n"
            "1. Cultura organizacional. I. Título.\n"
            "CDU 658.3\n"
            "Ficha Catalográfica elaborada por: Isabele Oliveira CRB SP-010191/O\n"
        )
        thesis = zsync.extract_catalog_card_metadata_from_text(thesis_page)
        self.assertIsNotNone(thesis)
        self.assertEqual(thesis["itemType"], "thesis")
        self.assertEqual(
            thesis["title"],
            "Onboarding: a percepção dos profissionais recém-contratados no primeiro ano",
        )
        self.assertEqual(thesis["creators"], [{"creatorType": "author", "firstName": "Ricardo", "lastName": "Basaglia"}])
        self.assertEqual(thesis["date"], "2019")
        self.assertEqual(thesis["numPages"], "70")
        self.assertIn("Dissertação", thesis["thesisType"])
        self.assertIn("Fundação Getulio Vargas", thesis["university"])

        # 6. Negative: prose article *about* ficha catalográfica
        prose_page = (
            "FICHA CATALOGRÁFICA: um elemento pré-textual\n"
            "Luiz Carlos dos Santos\n\n"
            "A Ficha Catalográfica é um elemento pré-textual obrigatório em monografias,\n"
            "bem como teses e dissertações. Deve ser elaborada por bibliotecário.\n"
            "Cabe ressaltar que a Ficha Catalográfica traz dados como autoria e título.\n"
        )
        self.assertIsNone(zsync.extract_catalog_card_metadata_from_text(prose_page))

    def test_journal_issue_issn_fallback_requires_full_issue_page_count(self):
        issue_text = (
            "Nº 12 - OUTUBRO 2023\x0c\x0c"
            "REVISTA BRASILEIRA DE PSICANÁLISE\n"
            "ISSN 0486-641X\n"
            "n. 12\noutubro 2023\n"
        )
        self.assertIsNone(zsync.extract_journal_issue_metadata_from_pdf_text(issue_text, page_count=14))
        parsed = zsync.extract_journal_issue_metadata_from_pdf_text(issue_text, page_count=120)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed["itemType"], "journalArticle")
        self.assertEqual(parsed["title"], "Revista Brasileira de Psicanálise, n. 12")
        self.assertEqual(parsed["publicationTitle"], "Revista Brasileira de Psicanálise")
        self.assertEqual(parsed["ISSN"], "0486-641X")
        self.assertEqual(parsed["issue"], "12")
        self.assertEqual(parsed["date"], "2023-10")

    def test_apply_catalog_metadata_strips_incompatible_fields_on_type_conversion(self):
        doc_data = {
            "key": "DOC1",
            "version": 2,
            "itemType": "document",
            "type": "Report",
            "title": "revista55",
            "publisher": "OldPub",
            "creators": [],
            "tags": [],
            "collections": ["COL1"],
            "dateModified": "2026-01-01T00:00:00Z",
        }
        thesis_payload = zsync.apply_catalog_metadata_to_item_data(
            doc_data,
            {
                "itemType": "thesis",
                "title": "Tese Teste",
                "thesisType": "Dissertação (mestrado)",
                "university": "UFBA",
                "creators": [{"creatorType": "editor", "firstName": "Ana", "lastName": "Silva"}],
                "libraryCatalog": "Ficha Catalográfica",
            },
        )
        self.assertEqual(thesis_payload["itemType"], "thesis")
        self.assertNotIn("type", thesis_payload)
        self.assertNotIn("publisher", thesis_payload)
        self.assertNotIn("dateModified", thesis_payload)
        self.assertEqual(thesis_payload["university"], "UFBA")
        self.assertEqual(thesis_payload["creators"][0]["creatorType"], "contributor")

    def test_catalog_card_cache_hits_and_invalidates_on_change(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            pdf_path = Path(temp_dir) / "book.pdf"
            pdf_path.write_bytes(b"%PDF-1.4 initial")
            cache_path = str(Path(temp_dir) / "catalog_cache.json")
            cache = zsync.load_catalog_card_cache(cache_path)

            cip_text = (
                "FICHA CATALOGRÁFICA\n"
                "May, Rollo.\n"
                "M42c A Coragem de criar / Rollo May. — Rio de Janeiro : Nova Fronteira, 1982.\n"
                "I. Criatividade I. Título. CDD — 153.35\n"
            )
            calls = []

            def fake_run(cmd, **_kwargs):
                calls.append(cmd)
                return subprocess.CompletedProcess(cmd, 0, stdout=cip_text, stderr="")

            with unittest.mock.patch.object(zsync.subprocess, "run", side_effect=fake_run):
                meta1, src1 = zsync.extract_catalog_card_metadata_from_pdf(
                    str(pdf_path),
                    pdftotext_bin="/usr/bin/pdftotext",
                    pdfinfo_bin="/usr/bin/pdfinfo",
                    catalog_cache=cache,
                )
                self.assertEqual(src1, "ficha_catalografica")
                self.assertEqual(meta1["title"], "A Coragem de criar")
                self.assertEqual(len(calls), 1)

                zsync.save_catalog_card_cache(cache, path=cache_path)
                reloaded = zsync.load_catalog_card_cache(cache_path)
                meta2, src2 = zsync.extract_catalog_card_metadata_from_pdf(
                    str(pdf_path),
                    pdftotext_bin="/usr/bin/pdftotext",
                    pdfinfo_bin="/usr/bin/pdfinfo",
                    catalog_cache=reloaded,
                )
                self.assertEqual(src2, "ficha_catalografica")
                self.assertEqual(meta2["title"], "A Coragem de criar")
                self.assertEqual(len(calls), 1)

                pdf_path.write_bytes(b"%PDF-1.4 modified content longer")
                meta3, src3 = zsync.extract_catalog_card_metadata_from_pdf(
                    str(pdf_path),
                    pdftotext_bin="/usr/bin/pdftotext",
                    pdfinfo_bin="/usr/bin/pdfinfo",
                    catalog_cache=reloaded,
                )
                self.assertEqual(src3, "ficha_catalografica")
                self.assertEqual(meta3["title"], "A Coragem de criar")
                self.assertEqual(len(calls), 2)

    def test_plan_and_enrich_fallback_parents_skip_enriched_and_handle_post_recognition_fallback(self):
        parent_items = {
            "FALL1": {
                "key": "FALL1",
                "version": 1,
                "data": {
                    "key": "FALL1",
                    "itemType": "document",
                    "title": "revista55",
                    "libraryCatalog": "",
                    "creators": [],
                    "date": "",
                    "publisher": "",
                },
            },
            "SKIP_CREATOR": {
                "key": "SKIP_CREATOR",
                "version": 1,
                "data": {
                    "key": "SKIP_CREATOR",
                    "itemType": "document",
                    "title": "Já tem autor",
                    "libraryCatalog": "",
                    "creators": [{"creatorType": "author", "firstName": "João", "lastName": "Silva"}],
                },
            },
        }
        attachments = [
            {
                "key": "ATTF1",
                "data": {
                    "key": "ATTF1",
                    "parentItem": "FALL1",
                    "itemType": "attachment",
                    "linkMode": "imported_file",
                    "contentType": "application/pdf",
                    "filename": "revista55.pdf",
                },
            },
            {
                "key": "ATTS1",
                "data": {
                    "key": "ATTS1",
                    "parentItem": "SKIP_CREATOR",
                    "itemType": "attachment",
                    "linkMode": "imported_file",
                    "contentType": "application/pdf",
                    "filename": "ja_tem_autor.pdf",
                },
            },
        ]
        with tempfile.TemporaryDirectory() as temp_dir:
            storage = Path(temp_dir) / "storage"
            (storage / "ATTF1").mkdir(parents=True)
            (storage / "ATTF1" / "revista55.pdf").write_bytes(b"%PDF-1.4")
            (storage / "ATTS1").mkdir(parents=True)
            (storage / "ATTS1" / "ja_tem_autor.pdf").write_bytes(b"%PDF-1.4")

            sample_meta = {
                "itemType": "journalArticle",
                "title": "Estudos de Psicanálise, n. 55",
                "publicationTitle": "Estudos de Psicanálise",
                "ISSN": "0100-3437",
                "issue": "55",
                "date": "2021-07",
                "libraryCatalog": "Ficha Catalográfica",
            }
            with (
                unittest.mock.patch.object(zsync, "LOCAL_COPY_DIR", str(storage)),
                unittest.mock.patch.object(
                    zsync,
                    "extract_catalog_card_metadata_from_pdf",
                    return_value=(sample_meta, "ficha_catalografica"),
                ),
            ):
                planned = zsync.plan_catalog_card_enrichments(attachments, parent_items)
                self.assertEqual(len(planned), 1)
                self.assertEqual(planned[0]["parent_key"], "FALL1")

                # Verify preventive wiring inside recognize_standalone_pdf_attachments
                fake_zot = unittest.mock.Mock()
                stats = {"renamed_webdav": 0, "errors": 0}
                with (
                    unittest.mock.patch.object(zsync, "ensure_desktop_recognizer_available", return_value=True),
                    unittest.mock.patch.object(
                        zsync,
                        "request_local_json",
                        return_value=(
                            200,
                            {
                                "processed": 0,
                                "skipped": 0,
                                "fallbackParents": 1,
                                "createdParents": [
                                    {
                                        "source": "fallback",
                                        "attachmentKey": "ATTF1",
                                        "parentKey": "FALL1",
                                        "parentTitle": "revista55",
                                    }
                                ],
                            },
                        ),
                    ),
                    unittest.mock.patch.object(
                        zsync,
                        "_enrich_fallback_parents_from_catalog_card_batch",
                        return_value=1,
                    ) as mock_enrich,
                ):
                    changed = zsync.recognize_standalone_pdf_attachments(
                        [
                            {
                                "key": "ATTF1",
                                "data": {
                                    "key": "ATTF1",
                                    "itemType": "attachment",
                                    "contentType": "application/pdf",
                                    "filename": "revista55.pdf",
                                },
                            }
                        ],
                        stats,
                        zot=fake_zot,
                    )
                self.assertTrue(changed)
                mock_enrich.assert_called_once_with(
                    fake_zot,
                    [{"attachment_key": "ATTF1", "parent_key": "FALL1"}],
                )

    def test_catalog_card_real_world_regressions(self):
        # 1. Full revista55.pdf page 4 with 14+ lines BEFORE the spaced cue must NOT be treated as a footer
        revista_full_p4 = (
            "REVISTA\nESTUDOS DE\nPSICANÁLISE\n"
            "Indexada em:\n"
            "CLASE (UNAM – México)\n"
            "IndexPsi Periódicos (BVS – PSI) – www.bvs-psi.org.br\n"
            "Latindex (Sistema Regional de Información en Línea)\n"
            "Diadorim\n"
            "CAPES – Coordenação de Aperfeiçoamento de Pessoal de Nível Superior\n"
            "ANPEPP – Associação Nacional de Pesquisa\n"
            "Classificação Capes/Anppep–B2 - Psicologia\n"
            "Esta revista é encaminhada como doação\n"
            "da Rede Brasileira de Bibliotecas – ReBAP\n"
            "Os artigos são de total responsabilidade dos autores.\n\n"
            "F ic ha C ata l o g r á f ic a\n"
            "ESTUDOS DE PSICANÁLISE. Rio de Janeiro: Círculo Brasileiro de Psicanálise,\n"
            "n. 55, jul. 2021. 266 p.\n"
            "Semestral. ISSN: 0100-3437 – 28 x 21cm\n"
            "1. Psicanálise – periódicos\n"
        )
        rev = zsync.extract_catalog_card_metadata_from_text(revista_full_p4)
        self.assertIsNotNone(rev)
        self.assertEqual(rev["itemType"], "journalArticle")
        self.assertEqual(rev["title"], "Estudos de Psicanálise, n. 55")
        self.assertEqual(rev["publisher"], "Círculo Brasileiro de Psicanálise")
        self.assertEqual(rev["place"], "Rio de Janeiro")
        self.assertEqual(rev["date"], "2021-07")
        self.assertEqual(rev["ISSN"], "0100-3437")
        self.assertEqual(rev["pages"], "266")

        # 2. Walden II: life dates '1904 — 1990' must NOT match imprint or leak into title
        walden = (
            "FICHA CATALOGRÁFICA\n"
            "(Preparada pelo Centro de Catalogação — na — fonte,\n"
            "Câmara Brasileira do Livro, SP)\n\n"
            "Skinner, Burrhus Frederic, 1904 — 1990\n"
            "S639w\n\n"
            "Walden II: uma sociedade do futuro | tradução brasileira\n"
            "de Rachel Moreno e Nelson Raul Saraiva | São Paulo, Herder,\n"
            "1972.\n"
            "1. Ficção científica 2. Utopias\n"
            "CDD-813.5083\n"
        )
        w = zsync.extract_catalog_card_metadata_from_text(walden)
        self.assertIsNotNone(w)
        self.assertEqual(w["title"], "Walden II: uma sociedade do futuro")
        self.assertEqual(w["creators"], [{"creatorType": "author", "firstName": "Burrhus Frederic", "lastName": "Skinner"}])
        self.assertEqual(w["place"], "São Paulo")
        self.assertEqual(w["publisher"], "Herder")
        self.assertEqual(w["date"], "1972")

        # 3. Bottom CIP with library/school header + Cutter C122
        eeusp = (
            "Biblioteca “Wanda de Aguiar Horta”\n"
            "Escola de Enfermagem da Universidade de São Paulo\n"
            "C122\n"
            "Barros, Sônia\n"
            "Atenção psicossocial a crianças e adolescentes negros no SUS: caderno de textos / Sônia Barros. - São Paulo: EEUSP, 2021.\n"
            "120p.\n"
            "1. Assistência à Saúde. I. Título.\n"
            "CDD: 614\n\n"
            "Ficha catalográfica elaborada por Fabiana Gulin Longhi (CRB-8: 7257)\n"
        )
        e = zsync.extract_catalog_card_metadata_from_text(eeusp)
        self.assertIsNotNone(e)
        self.assertEqual(e["title"], "Atenção psicossocial a crianças e adolescentes negros no SUS: caderno de textos")
        self.assertEqual(e["creators"], [{"creatorType": "author", "firstName": "Sônia", "lastName": "Barros"}])

        # 4. Multi-line parenthetical preamble + Cutter B235e
        ufsc = (
            "Ficha Catalográflca\n"
            "(C atalogação na fonte pela B iblioteca U niversitária da\n"
            "U niversidade Federal de Santa Catarina)\n\n"
            "B235e\n\n"
            "Barbetta, Pedro Alberto\n"
            "Estatística aplicada às Ciências Sociais / Pedro Alberto\n"
            "Barbetta. 5. ed. - Florianópolis: Ed. da UFSC, 2002.\n"
            "340p. :il.\n"
            "1. Estatística. 2. Ciências Sociais. 1. Título.\n"
            "CDD: 300:21\n"
        )
        u = zsync.extract_catalog_card_metadata_from_text(ufsc)
        self.assertIsNotNone(u)
        self.assertEqual(u["title"], "Estatística aplicada às Ciências Sociais")
        self.assertEqual(u["creators"], [{"creatorType": "author", "firstName": "Pedro Alberto", "lastName": "Barbetta"}])

        # 5. ALL-CAPS surname with 'et al (Orgs.)'
        orgs = (
            "Dados Internacionais de Catalogação na Publicação (CIP)\n"
            "LUCAS, Doglas Cesar et al (Orgs.)\n"
            "Direitos Humanos e Democracia em tempos de crise: a proteção jurídica das minorias - Volume 3 [recurso eletrônico] /\n"
            "Doglas Cesar Lucas et al (Orgs.) -- Porto Alegre, RS: Editora Fi, 2019.\n"
            "617 p.\n"
            "ISBN - 978-65-81512-16-3\n"
            "1. Direitos Humanos; I. Título.\n"
            "CDD: 340\n"
        )
        o = zsync.extract_catalog_card_metadata_from_text(orgs)
        self.assertIsNotNone(o)
        self.assertEqual(o["title"], "Direitos Humanos e Democracia em tempos de crise: a proteção jurídica das minorias - Volume 3")
        self.assertEqual(o["creators"], [{"creatorType": "editor", "firstName": "Doglas Cesar", "lastName": "Lucas"}])

        # 6. Phone lines + repeated cue + Cutter P816o + institutional corporate author + 'e/ou'
        puc = (
            "3319 4329\n3319 4282\n\n"
            "Ficha catalográfica\n"
            "Elaborada pela Biblioteca da Pontifícia Universidade Católica de Minas Gerais*\n\n"
            "P816o\n\n"
            "Pontifícia Universidade Católica de Minas Gerais. Sistema Integrado de\n"
            "Bibliotecas.\n"
            "Orientações para elaboração de projetos de pesquisa, relatórios técnicos e/ou científicos / elaboração: Fabiana Marques.\n"
            "Belo Horizonte, 2023 - 5. ed.\n"
            "269 p. : il.\n"
            "1. Redação acadêmica. I. Título.\n"
            "CDU: 001.81\n"
        )
        p = zsync.extract_catalog_card_metadata_from_text(puc)
        self.assertIsNotNone(p)
        self.assertEqual(
            p["title"],
            "Orientações para elaboração de projetos de pesquisa, relatórios técnicos e/ou científicos",
        )

        # 7. Placeholder '[s.n.]' publisher is dropped and line starting with 'elaboração do' is preserved
        sn_card = (
            "FICHA CATALOGRÁFICA\n"
            "Santos, Luiz Carlos dos\n"
            "Projeto pedagógico: um instrumento basilar na\n"
            "elaboração do currículo para o ensino superior / Luiz Carlos dos Santos. — Salvador : [s.n.], 2005.\n"
            "118 p.\n"
            "1. Educação. I. Título.\n"
            "CDD 378\n"
        )
        sn = zsync.extract_catalog_card_metadata_from_text(sn_card)
        self.assertIsNotNone(sn)
        self.assertEqual(
            sn["title"],
            "Projeto pedagógico: um instrumento basilar na elaboração do currículo para o ensino superior",
        )
        self.assertNotIn("publisher", sn)
        self.assertEqual(sn["place"], "Salvador")
        self.assertEqual(sn["date"], "2005")

        # 8. Standalone year line '2004.' must NOT be stripped (M8L8SWGJ)
        gaspari = (
            "Dados Internacionais de Catalogação na Publicação (CIP)\n"
            "(Câmara Brasileira do Livro, SP, Brasil)\n"
            "Gaspari, Elio\n"
            "A ditadura encurralada / Elio Gaspari. — São Paulo: Companhia das Letras,\n"
            "2004.\n"
            "Bibliografia.\n"
            "ISBN 85-359-0509-X\n"
            "1. Brasil - História - 1964-1985. I. Título.\n"
            "04-2899\n"
        )
        g = zsync.extract_catalog_card_metadata_from_text(gaspari)
        self.assertIsNotNone(g)
        self.assertEqual(g["place"], "São Paulo")
        self.assertEqual(g["publisher"], "Companhia das Letras")
        self.assertEqual(g["date"], "2004")

        # 9. Proceedings event heading preserved for generic 'Livro de resumos' (HUDVM2FU)
        jornada = (
            "FICHA CATALOGRÁFICA\n"
            "Jornada de Iniciação Científica da UNEB ( 9.: 2005 : Salvador)\n"
            "Livro de resumos / IX Jornada de Iniciação Científica da UNEB,\n"
            "Salvador 19-20 de outubro de 2005. – Salvador : UNEB,\n"
            "2005.\n"
            "236p.\n"
            "1. Pesquisa científica - Congressos – Resumos. I. Título.\n"
            "CDD : 001.42\n"
        )
        j = zsync.extract_catalog_card_metadata_from_text(jornada)
        self.assertIsNotNone(j)
        self.assertEqual(j["title"], "Livro de resumos - Jornada de Iniciação Científica da UNEB")
        self.assertEqual(j["place"], "Salvador")
        self.assertEqual(j["publisher"], "UNEB")
        self.assertEqual(j["date"], "2005")

        # 10. Librarian attribution line 'Elaboração: <name>' stripped cleanly (9IXLWGDC)
        uneb_col = (
            "FICHA CATALOGRÁFICA\n"
            "Elaboração: Neuza Tinôco Melo Nunesmaia\n"
            "Bibliotecária - CRB-5/1229\n"
            "SANTOS, Luiz Carlos dos\n"
            "Artigos técnicos-científicos e textos de opinião: coletânea / Luiz Carlos dos Santos. — Salvador : Editora UNEB, 2004.\n"
            "130 p.\n"
            "1. Artigos científicos. I. Título.\n"
            "CDD 808.02\n"
        )
        uc = zsync.extract_catalog_card_metadata_from_text(uneb_col)
        self.assertIsNotNone(uc)
        self.assertEqual(uc["title"], "Artigos técnicos-científicos e textos de opinião: coletânea")
        self.assertEqual(uc["creators"], [{"creatorType": "author", "firstName": "Luiz Carlos dos", "lastName": "Santos"}])
        self.assertEqual(uc["publisher"], "Editora UNEB")

    def test_url_backed_domain_and_screen_share_titles_bypass_only_url_guard(self):
        webpage_url = {
            "key": "KEWL9Q9Y",
            "version": 1,
            "data": {
                "key": "KEWL9Q9Y",
                "itemType": "webpage",
                "title": "hr.jhu.edu/wp-content/uploads/manager-toolkit-resources.pdf?native-view#",
                "url": "https://hr.jhu.edu/wp-content/uploads/Manager-Toolkit-Resources.pdf?native-view#",
                "creators": [],
            },
        }
        self.assertTrue(zsync.has_strong_bibliographic_metadata(webpage_url))
        self.assertFalse(zsync.has_strong_bibliographic_metadata(webpage_url, include_url=False))
        self.assertEqual(zsync.classify_bad_parent_title_reason(webpage_url), "domain_or_url")

        webpage_screen = {
            "key": "SCR1",
            "version": 1,
            "data": {
                "key": "SCR1",
                "itemType": "webpage",
                "title": "Você está visualizando a tela de Bianca - Visualizar Opções",
                "url": "https://example.org/slide.pdf",
                "creators": [],
            },
        }
        self.assertEqual(zsync.classify_bad_parent_title_reason(webpage_screen), "screen_share_ui")

        verified_with_doi = {
            "key": "VER1",
            "version": 1,
            "data": {
                "key": "VER1",
                "itemType": "journalArticle",
                "title": "example.org/article",
                "url": "https://example.org/article",
                "DOI": "10.1000/xyz",
                "publisher": "Some Press",
            },
        }
        self.assertEqual(zsync.classify_bad_parent_title_reason(verified_with_doi), "")

        pdf_prefixed = {
            "key": "D55WT4JA",
            "version": 1,
            "data": {
                "key": "D55WT4JA",
                "itemType": "journalArticle",
                "title": "(PDF) Introdução ao debate sobre cotas",
                "url": "https://www.researchgate.net/publication/250984328_Introducao_ao_debate_sobre_cotas",
                "libraryCatalog": "www.researchgate.net",
                "publicationTitle": "ResearchGate",
                "DOI": "10.1590/S0104-71832005000100010",
            },
        }
        self.assertEqual(zsync.classify_bad_parent_title_reason(pdf_prefixed), "pdf_title_prefix")
        self.assertEqual(
            zsync.strip_pdf_title_prefix("(PDF) [PDF] Introdução ao debate sobre cotas"),
            "Introdução ao debate sobre cotas",
        )
        self.assertFalse(zsync.has_pdf_title_prefix("(PDF) download"))

        self.assertTrue(
            zsync.is_domain_or_url_title(
                "hr.jhu.edu-wp-content-uploads-manager-toolkit-resources.pdfnative-view# -"
            )
        )
        self.assertTrue(
            zsync.is_domain_or_url_title(
                "web.cs.ucla.edu-classes-spring18-cs130-hw-IBM-design-thinking-field-guide-v3.4.p -"
            )
        )
        self.assertTrue(
            zsync.is_domain_or_url_title(
                "fitech.io-app-uploads-2019-09-learning-design-toolkit-v2.pdfnative-view#page=1& -"
            )
        )

    def test_extract_title_candidate_from_pdf_text_filters_contents_and_copyright_with_url_slug(self):
        # 1. Filters 'Contents' heading so KEWL9Q9Y keeps only the document title
        jhu_text = (
            "Toolkit for Managing Remote Teams - Resources for Working Remotely\n\n"
            "Contents\n"
            "Toolkit for Managing Remote Teams - Resources for Working Remotely ..... 1\n"
        )
        self.assertTrue(zsync._is_pdf_title_noise_line("Contents"))
        self.assertTrue(zsync._is_pdf_title_noise_line("Table of Contents"))
        self.assertTrue(zsync._is_pdf_title_noise_line("© 2016 IBM CORPORATION"))
        self.assertTrue(zsync._is_pdf_title_noise_line("(c) 2016 IBM"))
        self.assertEqual(
            zsync.extract_title_candidate_from_pdf_text(
                jhu_text,
                source_url="https://hr.jhu.edu/wp-content/uploads/Manager-Toolkit-Resources.pdf?native-view#",
            ),
            "Toolkit for Managing Remote Teams - Resources for Working Remotely",
        )

        # 2. Copyright-only graphical cover falls back to URL PDF slug instead of page 2 body text
        ibm_text = (
            "© 2016 IBM CORPORATION\n\n"
            "\x0c"
            "Human-centered\noutcomes at\nspeed and scale\n"
        )
        self.assertEqual(
            zsync.extract_title_candidate_from_pdf_text(
                ibm_text,
                source_url="https://web.cs.ucla.edu/classes/spring18/cs130/hw/IBM-Design-Thinking-Field-Guide-v3.4.pdf?native-view#",
            ),
            "IBM Design Thinking Field Guide v3.4",
        )

        # 3. ALL-CAPS worksheet heading defers to URL PDF slug when slug base appears in PDF text
        learning_text = (
            "LEARNING EXPERIENCE IDEATION\n\n"
            "© 2019 Aalto University.\n"
            "Learning Design Toolkit, by Akseli Huhtanen, Aalto University.\n"
        )
        self.assertEqual(
            zsync.extract_title_candidate_from_pdf_text(
                learning_text,
                source_url="https://fitech.io/app/uploads/2019/09/Learning-Design-Toolkit-v2.pdf?native-view#page=1&zoom=auto,-100,843",
            ),
            "Learning Design Toolkit v2",
        )

        # 4. Generic download slugs are rejected
        self.assertIsNone(zsync.extract_title_candidate_from_pdf_url("https://example.org/download-file.pdf"))
        self.assertIsNone(zsync.extract_title_candidate_from_pdf_url("https://example.org/full_text.pdf"))
        self.assertIsNone(zsync.extract_title_candidate_from_pdf_url("https://example.org/12345.pdf"))

    def test_plan_institutional_title_repairs_handles_url_webpages_and_pdf_prefix(self):
        parent_items = {
            "KEWL9Q9Y": {
                "key": "KEWL9Q9Y",
                "version": 1,
                "data": {
                    "key": "KEWL9Q9Y",
                    "itemType": "webpage",
                    "title": "hr.jhu.edu/wp-content/uploads/manager-toolkit-resources.pdf?native-view#",
                    "url": "https://hr.jhu.edu/wp-content/uploads/Manager-Toolkit-Resources.pdf?native-view#",
                    "creators": [],
                },
            },
            "LQEJ29U8": {
                "key": "LQEJ29U8",
                "version": 1,
                "data": {
                    "key": "LQEJ29U8",
                    "itemType": "webpage",
                    "title": "web.cs.ucla.edu/classes/spring18/cs130/hw/IBM-design-thinking-field-guide-v3.4.pdf?native-view#",
                    "url": "https://web.cs.ucla.edu/classes/spring18/cs130/hw/IBM-Design-Thinking-Field-Guide-v3.4.pdf?native-view#",
                    "creators": [],
                },
            },
            "EYSGJQDP": {
                "key": "EYSGJQDP",
                "version": 1,
                "data": {
                    "key": "EYSGJQDP",
                    "itemType": "webpage",
                    "title": "fitech.io/app/uploads/2019/09/learning-design-toolkit-v2.pdf?native-view#page=1&zoom=auto,-100,843",
                    "url": "https://fitech.io/app/uploads/2019/09/Learning-Design-Toolkit-v2.pdf?native-view#page=1&zoom=auto,-100,843",
                    "creators": [],
                },
            },
            "D55WT4JA": {
                "key": "D55WT4JA",
                "version": 1,
                "data": {
                    "key": "D55WT4JA",
                    "itemType": "journalArticle",
                    "title": "(PDF) Introdução ao debate sobre cotas",
                    "url": "https://www.researchgate.net/publication/250984328_Introducao_ao_debate_sobre_cotas",
                    "libraryCatalog": "www.researchgate.net",
                    "publicationTitle": "ResearchGate",
                    "DOI": "10.1590/S0104-71832005000100010",
                },
            },
        }
        attachments = [
            {
                "key": "ZRVIS2PL",
                "data": {
                    "key": "ZRVIS2PL",
                    "itemType": "attachment",
                    "parentItem": "KEWL9Q9Y",
                    "contentType": "application/pdf",
                    "filename": "hr.jhu.edu-wp-content-uploads-manager-toolkit-resources.pdfnative-view# -  .pdf",
                },
            },
            {
                "key": "J45IJXF6",
                "data": {
                    "key": "J45IJXF6",
                    "itemType": "attachment",
                    "parentItem": "LQEJ29U8",
                    "contentType": "application/pdf",
                    "filename": "web.cs.ucla.edu-classes-spring18-cs130-hw-IBM-design-thinking-field-guide-v3.4.p -  .pdf",
                },
            },
            {
                "key": "MSZ9VJ3W",
                "data": {
                    "key": "MSZ9VJ3W",
                    "itemType": "attachment",
                    "parentItem": "EYSGJQDP",
                    "contentType": "application/pdf",
                    "filename": "fitech.io-app-uploads-2019-09-learning-design-toolkit-v2.pdfnative-view#page=1& -  .pdf",
                },
            },
            {
                "key": "G7D4GVZD",
                "data": {
                    "key": "G7D4GVZD",
                    "itemType": "attachment",
                    "parentItem": "D55WT4JA",
                    "contentType": "application/pdf",
                    "filename": "(PDF) Introdução ao debate sobre cotas - 2025.pdf",
                },
            },
        ]

        with tempfile.TemporaryDirectory() as temp_dir:
            storage_dir = Path(temp_dir)
            texts = {
                "ZRVIS2PL": "Toolkit for Managing Remote Teams - Resources for Working Remotely\n\nContents\n",
                "J45IJXF6": "© 2016 IBM CORPORATION\n\n\x0cHuman-centered outcomes\n",
                "MSZ9VJ3W": "LEARNING EXPERIENCE IDEATION\n\n1\n\n© 2019 Aalto University.\nLearning Design Toolkit, by Akseli Huhtanen.\n",
            }
            pdf_paths = {}
            for att in attachments[:3]:
                att_dir = storage_dir / att["key"]
                att_dir.mkdir(parents=True)
                pdf_file = att_dir / att["data"]["filename"]
                pdf_file.write_bytes(b"%PDF-1.4")
                pdf_paths[str(pdf_file)] = texts[att["key"]]

            def fake_run(cmd, **_kwargs):
                if cmd[0].endswith("pdftotext"):
                    return subprocess.CompletedProcess(cmd, 0, stdout=pdf_paths[cmd[-2]], stderr="")
                if cmd[0].endswith("pdfinfo"):
                    return subprocess.CompletedProcess(cmd, 0, stdout="Pages: 12\n", stderr="")
                raise AssertionError(f"Unexpected command: {cmd}")

            with (
                unittest.mock.patch.object(zsync, "resolve_local_storage_key_dir", side_effect=lambda k: str(storage_dir / k)),
                unittest.mock.patch.object(zsync.shutil, "which", side_effect=lambda name: f"/usr/bin/{name}"),
                unittest.mock.patch.object(zsync.subprocess, "run", side_effect=fake_run),
            ):
                repairs = zsync.plan_institutional_title_repairs(
                    attachments,
                    parent_items,
                    include_pdf_fallback=True,
                )

        by_key = {entry["parent_key"]: entry for entry in repairs}
        self.assertEqual(
            by_key["KEWL9Q9Y"]["new_title"],
            "Toolkit for Managing Remote Teams - Resources for Working Remotely",
        )
        self.assertEqual(by_key["LQEJ29U8"]["new_title"], "IBM Design Thinking Field Guide v3.4")
        self.assertEqual(by_key["EYSGJQDP"]["new_title"], "Learning Design Toolkit v2")
        self.assertEqual(by_key["D55WT4JA"]["new_title"], "Introdução ao debate sobre cotas")
        self.assertEqual(by_key["D55WT4JA"]["source"], "strip_pdf_prefix")

    def test_reconcile_post_recognition_strips_pdf_prefix_and_repairs_url_title(self):
        class FakeZot:
            def __init__(self):
                self.updated = []

            def update_item(self, payload):
                self.updated.append(dict(payload))

        # 1. Strips '(PDF) ' prefix even with DOI / catalog set
        zot1 = FakeZot()
        parent1 = {
            "key": "P1",
            "version": 1,
            "data": {
                "key": "P1",
                "version": 1,
                "itemType": "journalArticle",
                "title": "(PDF) Introdução ao debate sobre cotas",
                "DOI": "10.1590/S0104-71832005000100010",
                "publicationTitle": "ResearchGate",
                "libraryCatalog": "www.researchgate.net",
                "date": "2025-08-07",
                "creators": [],
            },
        }
        changed1, name1 = zsync.reconcile_post_recognition_institutional_title(
            zot1,
            "",
            "P1",
            "(PDF) Introdução ao debate sobre cotas - 2025.pdf",
            parent_item=parent1,
        )
        self.assertTrue(changed1)
        self.assertEqual(zot1.updated[0]["title"], "Introdução ao debate sobre cotas")
        self.assertEqual(name1, "Introdução ao debate sobre cotas - 2025.pdf")

        # 2. Repairs bare URL title on webpage with url populated using URL PDF slug fallback
        zot2 = FakeZot()
        parent2 = {
            "key": "P2",
            "version": 1,
            "data": {
                "key": "P2",
                "version": 1,
                "itemType": "webpage",
                "title": "web.cs.ucla.edu/classes/spring18/cs130/hw/IBM-design-thinking-field-guide-v3.4.pdf?native-view#",
                "url": "https://web.cs.ucla.edu/classes/spring18/cs130/hw/IBM-Design-Thinking-Field-Guide-v3.4.pdf?native-view#",
                "creators": [],
            },
        }
        changed2, name2 = zsync.reconcile_post_recognition_institutional_title(
            zot2,
            "",
            "P2",
            "web.cs.ucla.edu-classes-spring18-cs130-hw-IBM-design-thinking-field-guide-v3.4.p -  .pdf",
            parent_item=parent2,
        )
        self.assertTrue(changed2)
        self.assertEqual(zot2.updated[0]["title"], "IBM Design Thinking Field Guide v3.4")
        self.assertEqual(
            name2,
            "web.cs.ucla.edu-classes-spring18-cs130-hw-IBM-design-thinking-field-guide-v3.4.p -  .pdf",
        )

    def test_is_rerecognizable_fallback_parent(self):
        bare_doc = {
            "key": "DOC1",
            "data": {
                "key": "DOC1",
                "itemType": "document",
                "title": "Scan sem metadados",
                "creators": [],
                "date": "",
            },
        }
        att1 = {"key": "ATT1", "data": {"parentItem": "DOC1"}}
        att2 = {"key": "ATT2", "data": {"parentItem": "DOC1"}}
        self.assertTrue(zsync.is_rerecognizable_fallback_parent(bare_doc, [att1]))
        self.assertTrue(zsync.is_rerecognizable_fallback_parent(bare_doc))
        self.assertFalse(zsync.is_rerecognizable_fallback_parent(bare_doc, [att1, att2]))
        self.assertFalse(zsync.is_rerecognizable_fallback_parent(None, [att1]))

        journal = {"key": "J1", "data": {"itemType": "journalArticle", "title": "Artigo"}}
        self.assertFalse(zsync.is_rerecognizable_fallback_parent(journal, [att1]))

        with_creator = {
            "key": "C1",
            "data": {
                "itemType": "document",
                "title": "Doc",
                "creators": [{"creatorType": "author", "firstName": "A", "lastName": "B"}],
            },
        }
        self.assertFalse(zsync.is_rerecognizable_fallback_parent(with_creator, [att1]))

        with_date = {
            "key": "D1",
            "data": {"itemType": "document", "title": "Doc", "creators": [], "date": "2020"},
        }
        self.assertFalse(zsync.is_rerecognizable_fallback_parent(with_date, [att1]))

        for field, val in (
            ("DOI", "10.1000/xyz"),
            ("ISBN", "978-85-9581-017-4"),
            ("publisher", "Editora X"),
            ("url", "https://example.org/file.pdf"),
        ):
            strong = {
                "key": "S1",
                "data": {"itemType": "document", "title": "Doc", "creators": [], "date": "", field: val},
            }
            self.assertFalse(zsync.is_rerecognizable_fallback_parent(strong, [att1]))

    def test_re_evaluate_updated_content_metadata_desktop_closed_enriches_and_renames(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            drive_dir = root / "drive"
            storage_dir = root / "storage" / "ATTOCR01"
            drive_dir.mkdir(parents=True)
            storage_dir.mkdir(parents=True)
            drive_pdf = drive_dir / "livro_sem_ocr.pdf"
            local_pdf = storage_dir / "livro_sem_ocr.pdf"
            drive_pdf.write_bytes(b"%PDF-1.4 ocr")
            local_pdf.write_bytes(b"%PDF-1.4 ocr")
            drive_hash = zsync.compute_sha256(str(drive_pdf))

            parent_items = {
                "PAROCR01": {
                    "key": "PAROCR01",
                    "version": 1,
                    "data": {
                        "key": "PAROCR01",
                        "version": 1,
                        "itemType": "document",
                        "title": "livro_sem_ocr",
                        "creators": [],
                        "date": "",
                        "tags": [],
                    },
                }
            }
            attachments = [
                {
                    "key": "ATTOCR01",
                    "version": 1,
                    "data": {
                        "key": "ATTOCR01",
                        "version": 1,
                        "itemType": "attachment",
                        "parentItem": "PAROCR01",
                        "linkMode": "imported_file",
                        "contentType": "application/pdf",
                        "filename": "livro_sem_ocr.pdf",
                        "title": "livro_sem_ocr.pdf",
                    },
                }
            ]

            catalog_meta = {
                "itemType": "book",
                "title": "Psicologia Social Moderna",
                "creators": [{"creatorType": "author", "firstName": "Maria", "lastName": "Silva"}],
                "date": "2021",
                "publisher": "Editora Teste",
                "ISBN": "978-85-0000-001-1",
            }
            stats = {"renamed_webdav": 0, "errors": 0}
            fake_zot = unittest.mock.Mock()
            drive_scan = unittest.mock.Mock()

            def fake_batch(_zot, pending, rebuild_on_conflict=None):
                confirmed = {}
                for entry in pending:
                    payload = dict(entry["payload"])
                    payload["version"] = int(payload.get("version", 0)) + 1
                    confirmed[entry["key"]] = {"data": payload, "version": payload["version"]}
                return {"confirmed": confirmed, "failed": {}}

            with (
                unittest.mock.patch.object(zsync, "TARGET_FOLDER", str(drive_dir)),
                unittest.mock.patch.object(zsync, "LOCAL_COPY_DIR", str(root / "storage")),
                unittest.mock.patch.object(zsync, "TITLE_REVIEW_STATE_FILE", str(root / "review.json")),
                unittest.mock.patch.object(zsync, "ensure_desktop_recognizer_available", return_value=False),
                unittest.mock.patch.object(
                    zsync,
                    "extract_catalog_card_metadata_from_pdf",
                    return_value=(catalog_meta, "catalog_card"),
                ),
                unittest.mock.patch.object(zsync, "update_zotero_items_batch", side_effect=fake_batch),
                unittest.mock.patch.object(zsync, "save_catalog_card_cache"),
                unittest.mock.patch.object(zsync, "save_pdf_title_cache"),
                unittest.mock.patch.object(
                    zsync,
                    "enforce_attachment_metadata_filenames",
                    side_effect=lambda _z, atts, _p, _s, **_kw: atts[0]["data"].update(
                        {"filename": "Psicologia Social Moderna - Silva 2021.pdf"}
                    ) or True,
                ),
            ):
                changed = zsync.re_evaluate_updated_content_metadata(
                    fake_zot,
                    ["ATTOCR01"],
                    attachments,
                    parent_items,
                    stats,
                    drive_info_by_att_key={"ATTOCR01": (str(drive_pdf), drive_hash)},
                    drive_scan=drive_scan,
                    pdf_title_cache={},
                    catalog_card_cache={},
                )

            self.assertTrue(changed)
            self.assertEqual(parent_items["PAROCR01"]["data"]["title"], "Psicologia Social Moderna")
            self.assertEqual(parent_items["PAROCR01"]["data"]["itemType"], "book")
            self.assertTrue((drive_dir / "Psicologia Social Moderna - Silva 2021.pdf").exists())
            drive_scan.invalidate.assert_called_once()

    def test_re_evaluate_updated_content_metadata_calls_desktop_rerecognize_and_skips_strong_parent(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            parent_items = {
                "PAR_FB": {
                    "key": "PAR_FB",
                    "version": 1,
                    "data": {
                        "key": "PAR_FB",
                        "version": 1,
                        "itemType": "document",
                        "title": "cap_sem_ocr",
                        "creators": [],
                        "date": "",
                        "tags": [],
                    },
                },
                "HBKD5MNY": {
                    "key": "HBKD5MNY",
                    "version": 1,
                    "data": {
                        "key": "HBKD5MNY",
                        "version": 1,
                        "itemType": "book",
                        "title": "Pós-Verdade",
                        "creators": [{"creatorType": "author", "firstName": "Matthew", "lastName": "D'Ancona"}],
                        "date": "2018",
                        "ISBN": "978-85-9581-017-4",
                        "tags": [],
                    },
                },
            }
            attachments = [
                {
                    "key": "ATT_FB",
                    "version": 1,
                    "data": {
                        "key": "ATT_FB",
                        "version": 1,
                        "itemType": "attachment",
                        "parentItem": "PAR_FB",
                        "contentType": "application/pdf",
                        "filename": "cap_sem_ocr.pdf",
                    },
                },
                {
                    "key": "4XZC9N39",
                    "version": 1,
                    "data": {
                        "key": "4XZC9N39",
                        "version": 1,
                        "itemType": "attachment",
                        "parentItem": "HBKD5MNY",
                        "contentType": "application/pdf",
                        "filename": "Pós-Verdade - D'Ancona 2018.pdf",
                    },
                },
            ]
            refreshed_parent = {
                "key": "PAR_NEW",
                "version": 2,
                "data": {
                    "key": "PAR_NEW",
                    "version": 2,
                    "itemType": "journalArticle",
                    "title": "Artigo Reconhecido",
                    "creators": [{"creatorType": "author", "firstName": "Ana", "lastName": "Lima"}],
                    "date": "2022",
                    "DOI": "10.1000/abc",
                    "tags": [],
                },
            }
            refreshed_att = {
                "key": "ATT_FB",
                "version": 2,
                "data": {
                    "key": "ATT_FB",
                    "version": 2,
                    "itemType": "attachment",
                    "parentItem": "PAR_NEW",
                    "contentType": "application/pdf",
                    "filename": "cap_sem_ocr.pdf",
                },
            }
            fake_zot = unittest.mock.Mock()
            stats = {"renamed_webdav": 0, "errors": 0}
            with (
                unittest.mock.patch.object(zsync, "TITLE_REVIEW_STATE_FILE", str(root / "review.json")),
                unittest.mock.patch.object(zsync, "ensure_desktop_recognizer_available", return_value=True),
                unittest.mock.patch.object(
                    zsync,
                    "request_local_json",
                    return_value=(
                        200,
                        {
                            "requested": 1,
                            "processed": 1,
                            "createdParents": [
                                {
                                    "attachmentKey": "ATT_FB",
                                    "parentKey": "PAR_NEW",
                                    "parentTitle": "Artigo Reconhecido",
                                    "source": "rerecognized",
                                    "replacedParentKey": "PAR_FB",
                                }
                            ],
                        },
                    ),
                ) as mock_req,
                unittest.mock.patch.object(zsync, "_reconcile_post_recognition_titles_batch") as mock_rec,
                unittest.mock.patch.object(
                    zsync,
                    "_fetch_zotero_items_by_keys",
                    side_effect=[{"ATT_FB": refreshed_att}, {"PAR_NEW": refreshed_parent}],
                ),
                unittest.mock.patch.object(zsync, "enforce_attachment_metadata_filenames") as mock_enforce,
            ):
                changed = zsync.re_evaluate_updated_content_metadata(
                    fake_zot,
                    ["ATT_FB", "4XZC9N39"],
                    attachments,
                    parent_items,
                    stats,
                    pdf_title_cache={},
                    catalog_card_cache={},
                )

            self.assertTrue(changed)
            mock_req.assert_called_once()
            sent_payload = mock_req.call_args.kwargs["payload"]
            self.assertEqual(sent_payload, {"itemKeys": ["ATT_FB"], "reRecognize": True})
            mock_rec.assert_called_once()
            mock_enforce.assert_called_once()
            self.assertIn("PAR_NEW", parent_items)

    def test_text_has_usable_ocr_and_pdf_has_ocr_text_two_step_and_cache(self):
        self.assertFalse(zsync.text_has_usable_ocr(""))
        self.assertFalse(zsync.text_has_usable_ocr('1 ! " # $ % & ( ) * + , - . /'))
        self.assertFalse(zsync.text_has_usable_ocr("um dois tres quatro cinco"))
        self.assertTrue(
            zsync.text_has_usable_ocr(
                "Esta frase contem mais de dez palavras reais legiveis extraidas do documento analisado hoje"
            )
        )

        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            pdf_p1 = root / "p1_ok.pdf"
            pdf_p6 = root / "p6_ok.pdf"
            pdf_no = root / "no_ocr.pdf"
            pdf_bad = root / "bad.pdf"
            for p in (pdf_p1, pdf_p6, pdf_no, pdf_bad):
                p.write_bytes(b"%PDF-1.4")

            ok_text = "Esta pagina contem texto suficiente com mais de dez palavras reais para validar OCR agora"
            calls = []

            def fake_run(cmd, **_kwargs):
                page_range = (cmd[2], cmd[4])
                target = Path(cmd[-2]).name
                calls.append((target, page_range))
                if target == "bad.pdf":
                    return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="corrupt")
                if target == "p1_ok.pdf":
                    return subprocess.CompletedProcess(cmd, 0, stdout=ok_text, stderr="")
                if target == "p6_ok.pdf":
                    if page_range == ("1", "5"):
                        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
                    return subprocess.CompletedProcess(cmd, 0, stdout=ok_text, stderr="")
                if target == "no_ocr.pdf":
                    if page_range == ("1", "5"):
                        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
                    return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="last page exceeded")
                raise AssertionError(f"Unexpected call: {cmd}")

            cache = {}
            with unittest.mock.patch.object(zsync.subprocess, "run", side_effect=fake_run):
                # 1. Text on pages 1-5 returns True without probing pages 6-15
                self.assertTrue(zsync.pdf_has_ocr_text(str(pdf_p1), pdftotext_bin="/usr/bin/pdftotext", ocr_cache=cache))
                self.assertEqual(calls, [("p1_ok.pdf", ("1", "5"))])

                # 2. Image-only cover pages 1-5 fall through to pages 6-15 and return True
                calls.clear()
                self.assertTrue(zsync.pdf_has_ocr_text(str(pdf_p6), pdftotext_bin="/usr/bin/pdftotext", ocr_cache=cache))
                self.assertEqual(calls, [("p6_ok.pdf", ("1", "5")), ("p6_ok.pdf", ("6", "15"))])

                # 3. Short PDF with no OCR returns False even when step 2 exits non-zero
                calls.clear()
                self.assertIs(zsync.pdf_has_ocr_text(str(pdf_no), pdftotext_bin="/usr/bin/pdftotext", ocr_cache=cache), False)

                # 4. Unreadable PDF returns None and is NOT cached
                calls.clear()
                self.assertIsNone(zsync.pdf_has_ocr_text(str(pdf_bad), pdftotext_bin="/usr/bin/pdftotext", ocr_cache=cache))
                self.assertNotIn(zsync._normalize_cache_path(str(pdf_bad)), cache)

                # 5. Cache hit avoids invoking pdftotext again
                calls.clear()
                self.assertTrue(zsync.pdf_has_ocr_text(str(pdf_p1), pdftotext_bin="/usr/bin/pdftotext", ocr_cache=cache))
                self.assertIs(zsync.pdf_has_ocr_text(str(pdf_no), pdftotext_bin="/usr/bin/pdftotext", ocr_cache=cache), False)
                self.assertEqual(calls, [])

                # 6. Cache invalidates when file size/content changes
                pdf_no.write_bytes(b"%PDF-1.4 updated with more bytes")
                with unittest.mock.patch.object(
                    zsync.subprocess,
                    "run",
                    return_value=subprocess.CompletedProcess([], 0, stdout=ok_text, stderr=""),
                ):
                    self.assertTrue(zsync.pdf_has_ocr_text(str(pdf_no), pdftotext_bin="/usr/bin/pdftotext", ocr_cache=cache))

    def test_sync_no_ocr_tags_and_notifications(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            storage_dir = root / "storage"
            cache_path = str(root / "ocr_cache.json")
            for k in ("ATTNO001", "ATTST001", "ATTOK001", "ATTBD001"):
                d = storage_dir / k
                d.mkdir(parents=True)
                (d / f"{k}.pdf").write_bytes(b"%PDF-1.4")

            parent_items = {
                "PARNO001": {
                    "key": "PARNO001",
                    "version": 1,
                    "data": {"key": "PARNO001", "version": 1, "itemType": "book", "title": "Scan", "tags": []},
                },
                "PAROK001": {
                    "key": "PAROK001",
                    "version": 1,
                    "data": {
                        "key": "PAROK001",
                        "version": 1,
                        "itemType": "book",
                        "title": "Now OCRd",
                        "tags": [{"tag": zsync.NO_OCR_TAG}],
                    },
                },
                "PARBD001": {
                    "key": "PARBD001",
                    "version": 1,
                    "data": {
                        "key": "PARBD001",
                        "version": 1,
                        "itemType": "book",
                        "title": "Unreadable",
                        "tags": [{"tag": zsync.NO_OCR_TAG}],
                    },
                },
            }
            attachments = [
                {"key": "ATTNO001", "version": 1, "data": {"key": "ATTNO001", "version": 1, "itemType": "attachment", "parentItem": "PARNO001", "contentType": "application/pdf", "filename": "ATTNO001.pdf"}},
                {"key": "ATTST001", "version": 1, "data": {"key": "ATTST001", "version": 1, "itemType": "attachment", "parentItem": None, "contentType": "application/pdf", "filename": "ATTST001.pdf", "tags": []}},
                {"key": "ATTOK001", "version": 1, "data": {"key": "ATTOK001", "version": 1, "itemType": "attachment", "parentItem": "PAROK001", "contentType": "application/pdf", "filename": "ATTOK001.pdf"}},
                {"key": "ATTBD001", "version": 1, "data": {"key": "ATTBD001", "version": 1, "itemType": "attachment", "parentItem": "PARBD001", "contentType": "application/pdf", "filename": "ATTBD001.pdf"}},
            ]
            probe_map = {
                "ATTNO001.pdf": False,
                "ATTST001.pdf": False,
                "ATTOK001.pdf": True,
                "ATTBD001.pdf": None,
            }
            batches = []

            def fake_batch(_zot, pending, rebuild_on_conflict=None):
                batches.append([e["key"] for e in pending])
                confirmed = {}
                for e in pending:
                    payload = dict(e["payload"])
                    payload["version"] = int(payload.get("version", 0)) + 1
                    confirmed[e["key"]] = {"data": payload, "version": payload["version"]}
                return {"confirmed": confirmed, "failed": {}}

            stats = {}
            fake_zot = unittest.mock.Mock()
            with (
                unittest.mock.patch.object(zsync, "LOCAL_COPY_DIR", str(storage_dir)),
                unittest.mock.patch.object(zsync, "pdf_has_ocr_text", side_effect=lambda p, **_kw: probe_map[Path(p).name]),
                unittest.mock.patch.object(zsync, "update_zotero_items_batch", side_effect=fake_batch),
            ):
                entries = zsync.sync_no_ocr_tags(
                    fake_zot,
                    attachments,
                    parent_items,
                    stats,
                    apply=True,
                    ocr_cache_path=cache_path,
                    pdftotext_bin="/usr/bin/pdftotext",
                )

            self.assertEqual(len(entries), 2)
            self.assertEqual(stats["no_ocr_pdfs"], 2)
            self.assertEqual(stats["no_ocr_tags_applied"], 2)
            self.assertEqual(stats["no_ocr_tags_removed"], 1)
            self.assertEqual(batches, [["ATTST001", "PARNO001"], ["PAROK001"]])
            self.assertTrue(zsync._item_has_tag(parent_items["PARNO001"], zsync.NO_OCR_TAG))
            self.assertTrue(zsync._item_has_tag(attachments[1], zsync.NO_OCR_TAG))
            self.assertFalse(zsync._item_has_tag(parent_items["PAROK001"], zsync.NO_OCR_TAG))
            self.assertTrue(zsync._item_has_tag(parent_items["PARBD001"], zsync.NO_OCR_TAG))

            # Second run is idempotent: cached PDFs are not re-probed, only unreadable ATTBD001 is retried, 0 writes
            batches.clear()
            retried = []
            stats2 = {}

            def _retry_probe(p, **_kw):
                name = Path(p).name
                retried.append(name)
                if name != "ATTBD001.pdf":
                    raise AssertionError(f"should use cache for {name}")
                return None

            with (
                unittest.mock.patch.object(zsync, "LOCAL_COPY_DIR", str(storage_dir)),
                unittest.mock.patch.object(zsync, "pdf_has_ocr_text", side_effect=_retry_probe),
                unittest.mock.patch.object(zsync, "update_zotero_items_batch", side_effect=fake_batch),
            ):
                zsync.sync_no_ocr_tags(
                    fake_zot,
                    attachments,
                    parent_items,
                    stats2,
                    apply=True,
                    ocr_cache_path=cache_path,
                    pdftotext_bin="/usr/bin/pdftotext",
                )
            self.assertEqual(retried, ["ATTBD001.pdf"])
            self.assertEqual(batches, [])
            self.assertEqual(stats2["no_ocr_pdfs"], 2)
            self.assertEqual(stats2["no_ocr_tags_applied"], 0)
            self.assertEqual(stats2["no_ocr_tags_removed"], 0)

        # Notification & noteworthy activity behavior
        self.assertFalse(zsync.has_noteworthy_sync_activity({"no_ocr_pdfs": 10}))
        self.assertTrue(zsync.has_noteworthy_sync_activity({"no_ocr_tags_applied": 1}))
        self.assertTrue(zsync.has_noteworthy_sync_activity({"no_ocr_tags_removed": 1}))
        body = zsync.build_completion_notification_body({"added": 0, "skipped": 5, "no_ocr_pdfs": 3}, None)
        self.assertIn("PDFs without OCR: 3", body)
        self.assertIn(zsync.NO_OCR_TAG, body)

    def test_plan_catalog_card_enrichments_parallel_extraction_order_cache_and_warm_cache(self):
        main_thread = threading.current_thread()

        class MainThreadOnlyDict(dict):
            def __setitem__(self, key, value):
                if threading.current_thread() is not main_thread:
                    raise AssertionError("catalog_cache mutated from worker thread")
                super().__setitem__(key, value)

            def update(self, *args, **kwargs):
                if threading.current_thread() is not main_thread:
                    raise AssertionError("catalog_cache updated from worker thread")
                super().update(*args, **kwargs)

        def _cip_text(title: str) -> str:
            return (
                "FICHA CATALOGRÁFICA\n"
                "May, Rollo.\n"
                f"M42c {title} / Rollo May. — Rio de Janeiro : Nova Fronteira, 1982.\n"
                "I. Criatividade I. Título. CDD — 153.35\n"
            )

        with tempfile.TemporaryDirectory() as temp_dir:
            storage = Path(temp_dir) / "storage"
            parent_items = {}
            attachments = []
            expected_titles = {}

            # 6 standard uncached parents + 1 multi-attachment parent + 1 timeout parent
            keys = ["PCAT0000", "PCAT0001", "PCAT0002", "PCAT0003", "PCAT0004", "PCAT0005", "PMULTI01", "PERR0001"]
            for pkey in keys:
                parent_items[pkey] = {
                    "key": pkey,
                    "version": 1,
                    "data": {
                        "key": pkey,
                        "itemType": "document",
                        "title": pkey.lower(),
                        "libraryCatalog": "",
                        "creators": [],
                        "date": "",
                        "publisher": "",
                    },
                }

            pdf_map = {}
            for idx in range(6):
                pkey = f"PCAT000{idx}"
                akey = f"ACAT000{idx}"
                adir = storage / akey
                adir.mkdir(parents=True)
                pdf = adir / f"book_{idx}.pdf"
                pdf.write_bytes(b"%PDF-1.4\n")
                title = f"Livro Paralelo {idx}"
                expected_titles[pkey] = title
                pdf_map[str(pdf)] = (title, 0.04 if idx < 3 else 0.01)
                attachments.append(
                    {
                        "key": akey,
                        "data": {
                            "key": akey,
                            "parentItem": pkey,
                            "itemType": "attachment",
                            "linkMode": "imported_file",
                            "contentType": "application/pdf",
                            "filename": f"book_{idx}.pdf",
                        },
                    }
                )

            # Multi-attachment parent: first attachment matches, second should not be cached
            for suffix, title in [("AMULTI01", "Primeiro Anexo Valido"), ("AMULTI02", "Segundo Anexo Ignorado")]:
                adir = storage / suffix
                adir.mkdir(parents=True)
                pdf = adir / f"{suffix.lower()}.pdf"
                pdf.write_bytes(b"%PDF-1.4\n")
                pdf_map[str(pdf)] = (title, 0.02)
                attachments.append(
                    {
                        "key": suffix,
                        "data": {
                            "key": suffix,
                            "parentItem": "PMULTI01",
                            "itemType": "attachment",
                            "linkMode": "imported_file",
                            "contentType": "application/pdf",
                            "filename": f"{suffix.lower()}.pdf",
                        },
                    }
                )
            expected_titles["PMULTI01"] = "Primeiro Anexo Valido"
            trailing_multi_path = zsync._normalize_cache_path(str(storage / "AMULTI02" / "amulti02.pdf"))

            # Timeout parent: pdftotext fails and must NOT write to catalog_cache
            err_dir = storage / "AERR0001"
            err_dir.mkdir(parents=True)
            err_pdf = err_dir / "broken.pdf"
            err_pdf.write_bytes(b"%PDF-1.4\n")
            err_norm = zsync._normalize_cache_path(str(err_pdf))
            attachments.append(
                {
                    "key": "AERR0001",
                    "data": {
                        "key": "AERR0001",
                        "parentItem": "PERR0001",
                        "itemType": "attachment",
                        "linkMode": "imported_file",
                        "contentType": "application/pdf",
                        "filename": "broken.pdf",
                    },
                }
            )

            lock = threading.Lock()
            in_flight = 0
            max_in_flight = 0

            def fake_run(cmd, **_kwargs):
                nonlocal in_flight, max_in_flight
                with lock:
                    in_flight += 1
                    if in_flight > max_in_flight:
                        max_in_flight = in_flight
                try:
                    pdf_arg = cmd[-2]
                    if pdf_arg == str(err_pdf):
                        time.sleep(0.02)
                        raise subprocess.TimeoutExpired(cmd, 10)
                    title, delay = pdf_map[pdf_arg]
                    time.sleep(delay)
                    return subprocess.CompletedProcess(cmd, 0, stdout=_cip_text(title), stderr="")
                finally:
                    with lock:
                        in_flight -= 1

            cache = MainThreadOnlyDict()
            which_calls = []

            def fake_which(name):
                which_calls.append(name)
                return f"/usr/bin/{name}"

            with (
                unittest.mock.patch.object(zsync, "LOCAL_COPY_DIR", str(storage)),
                unittest.mock.patch.object(zsync.shutil, "which", side_effect=fake_which),
                unittest.mock.patch.object(zsync.subprocess, "run", side_effect=fake_run),
            ):
                plans = zsync.plan_catalog_card_enrichments(
                    attachments,
                    parent_items,
                    catalog_cache=cache,
                )

            self.assertGreater(max_in_flight, 1)
            self.assertLessEqual(max_in_flight, zsync.OCR_SCAN_WORKERS)
            self.assertEqual(which_calls, ["pdftotext", "pdfinfo"])
            self.assertEqual(
                [p["parent_key"] for p in plans],
                ["PCAT0000", "PCAT0001", "PCAT0002", "PCAT0003", "PCAT0004", "PCAT0005", "PMULTI01"],
            )
            for p in plans:
                self.assertEqual(p["new_title"], expected_titles[p["parent_key"]])
            multi_plan = next(p for p in plans if p["parent_key"] == "PMULTI01")
            self.assertEqual(multi_plan["attachment_key"], "AMULTI01")
            self.assertNotIn(trailing_multi_path, cache)
            self.assertNotIn(err_norm, cache)
            self.assertEqual(len(cache), 7)

            # Warm-cache run: zero subprocess calls and zero ThreadPoolExecutor creation
            warm_parents = {k: v for k, v in parent_items.items() if k != "PERR0001"}
            warm_attachments = [a for a in attachments if a["key"] != "AERR0001"]
            with (
                unittest.mock.patch.object(zsync, "LOCAL_COPY_DIR", str(storage)),
                unittest.mock.patch.object(
                    zsync,
                    "ThreadPoolExecutor",
                    side_effect=AssertionError("ThreadPoolExecutor must not be created on warm cache"),
                ),
                unittest.mock.patch.object(
                    zsync.subprocess,
                    "run",
                    side_effect=AssertionError("subprocess.run must not be called on warm cache"),
                ),
            ):
                warm_plans = zsync.plan_catalog_card_enrichments(
                    warm_attachments,
                    warm_parents,
                    catalog_cache=cache,
                )
            self.assertEqual(warm_plans, plans)

    def test_plan_institutional_title_repairs_parallel_extraction_order_cache_and_fallbacks(self):
        main_thread = threading.current_thread()

        class MainThreadOnlyDict(dict):
            def __setitem__(self, key, value):
                if threading.current_thread() is not main_thread:
                    raise AssertionError("pdf_title_cache mutated from worker thread")
                super().__setitem__(key, value)

            def update(self, *args, **kwargs):
                if threading.current_thread() is not main_thread:
                    raise AssertionError("pdf_title_cache updated from worker thread")
                super().update(*args, **kwargs)

        with tempfile.TemporaryDirectory() as temp_dir:
            storage = Path(temp_dir) / "storage"
            parent_items = {}
            attachments = []
            pdf_map = {}

            # 1. Fast-path pdf_title_prefix parent
            parent_items["PPREFIX1"] = {
                "key": "PPREFIX1",
                "version": 1,
                "data": {
                    "key": "PPREFIX1",
                    "itemType": "journalArticle",
                    "title": "(PDF) Prefixo Rapido de Teste",
                    "creators": [],
                },
            }

            # 2. 6 uncached PDF fallback parents
            for idx in range(6):
                pkey = f"PTIT000{idx}"
                akey = f"ATIT000{idx}"
                adir = storage / akey
                adir.mkdir(parents=True)
                pdf = adir / f"example.edu-doc-{idx}.pdf"
                pdf.write_bytes(b"%PDF-1.4\n")
                title = f"Remote Team Management Guide Part {idx}"
                pdf_map[str(pdf)] = (f"{title}\n\nContents\n", 0.04 if idx < 3 else 0.01)
                parent_items[pkey] = {
                    "key": pkey,
                    "version": 1,
                    "data": {
                        "key": pkey,
                        "itemType": "webpage",
                        "title": f"example.edu/uploads/doc-{idx}.pdf?native-view#",
                        "url": f"https://example.edu/uploads/doc-{idx}.pdf?native-view#",
                        "creators": [],
                    },
                }
                attachments.append(
                    {
                        "key": akey,
                        "data": {
                            "key": akey,
                            "parentItem": pkey,
                            "itemType": "attachment",
                            "linkMode": "imported_file",
                            "contentType": "application/pdf",
                            "filename": f"example.edu-doc-{idx}.pdf",
                        },
                    }
                )

            # 3. Multi-attachment parent: first attachment matches, second is trailing and not cached
            parent_items["PMULTI01"] = {
                "key": "PMULTI01",
                "version": 1,
                "data": {
                    "key": "PMULTI01",
                    "itemType": "webpage",
                    "title": "example.edu/uploads/multi-doc.pdf?native-view#",
                    "url": "https://example.edu/uploads/multi-doc.pdf?native-view#",
                    "creators": [],
                },
            }
            for akey, text in [
                ("AMULTI01", "Primary Multi Attachment Study Guide\n\nContents\n"),
                ("AMULTI02", "Secondary Ignored Attachment Guide\n\nContents\n"),
            ]:
                adir = storage / akey
                adir.mkdir(parents=True)
                pdf = adir / f"example.edu-{akey.lower()}.pdf"
                pdf.write_bytes(b"%PDF-1.4\n")
                pdf_map[str(pdf)] = (text, 0.02)
                attachments.append(
                    {
                        "key": akey,
                        "data": {
                            "key": akey,
                            "parentItem": "PMULTI01",
                            "itemType": "attachment",
                            "linkMode": "imported_file",
                            "contentType": "application/pdf",
                            "filename": f"example.edu-{akey.lower()}.pdf",
                        },
                    }
                )
            trailing_multi_path = zsync._normalize_cache_path(
                str(storage / "AMULTI02" / "example.edu-amulti02.pdf")
            )

            # 4. url_pdf_slug fallback when PDF extraction yields no title (e.g. timeout)
            parent_items["PSLUG001"] = {
                "key": "PSLUG001",
                "version": 1,
                "data": {
                    "key": "PSLUG001",
                    "itemType": "webpage",
                    "title": "example.edu/uploads/learning-design-toolkit-v2.pdf?native-view#",
                    "url": "https://example.edu/uploads/Learning-Design-Toolkit-v2.pdf?native-view#",
                    "creators": [],
                },
            }
            slug_dir = storage / "ASLUG001"
            slug_dir.mkdir(parents=True)
            slug_pdf = slug_dir / "example.edu-learning-design.pdf"
            slug_pdf.write_bytes(b"%PDF-1.4\n")
            slug_norm = zsync._normalize_cache_path(str(slug_pdf))
            attachments.append(
                {
                    "key": "ASLUG001",
                    "data": {
                        "key": "ASLUG001",
                        "parentItem": "PSLUG001",
                        "itemType": "attachment",
                        "linkMode": "imported_file",
                        "contentType": "application/pdf",
                        "filename": "example.edu-learning-design.pdf",
                    },
                }
            )

            lock = threading.Lock()
            in_flight = 0
            max_in_flight = 0

            def fake_run(cmd, **_kwargs):
                nonlocal in_flight, max_in_flight
                with lock:
                    in_flight += 1
                    if in_flight > max_in_flight:
                        max_in_flight = in_flight
                try:
                    if cmd[0].endswith("pdftotext"):
                        pdf_arg = cmd[-2]
                        if pdf_arg == str(slug_pdf):
                            time.sleep(0.02)
                            raise subprocess.TimeoutExpired(cmd, 10)
                        text, delay = pdf_map[pdf_arg]
                        time.sleep(delay)
                        return subprocess.CompletedProcess(cmd, 0, stdout=text, stderr="")
                    if cmd[0].endswith("pdfinfo"):
                        pdf_arg = cmd[-1]
                        if pdf_arg == str(slug_pdf):
                            raise subprocess.TimeoutExpired(cmd, 10)
                        return subprocess.CompletedProcess(cmd, 0, stdout="Pages: 10\n", stderr="")
                    raise AssertionError(f"Unexpected command: {cmd}")
                finally:
                    with lock:
                        in_flight -= 1

            cache = MainThreadOnlyDict()
            which_calls = []

            def fake_which(name):
                which_calls.append(name)
                return f"/usr/bin/{name}"

            with (
                unittest.mock.patch.object(zsync, "LOCAL_COPY_DIR", str(storage)),
                unittest.mock.patch.object(zsync.shutil, "which", side_effect=fake_which),
                unittest.mock.patch.object(zsync.subprocess, "run", side_effect=fake_run),
            ):
                repairs = zsync.plan_institutional_title_repairs(
                    attachments,
                    parent_items,
                    include_pdf_fallback=True,
                    pdf_title_cache=cache,
                )

            self.assertGreater(max_in_flight, 1)
            self.assertLessEqual(max_in_flight, zsync.OCR_SCAN_WORKERS)
            self.assertEqual(which_calls, ["pdftotext", "pdfinfo"])
            self.assertEqual(
                [r["parent_key"] for r in repairs],
                ["PPREFIX1", "PTIT0000", "PTIT0001", "PTIT0002", "PTIT0003", "PTIT0004", "PTIT0005", "PMULTI01", "PSLUG001"],
            )
            by_key = {r["parent_key"]: r for r in repairs}
            self.assertEqual(by_key["PPREFIX1"]["source"], "strip_pdf_prefix")
            self.assertEqual(by_key["PMULTI01"]["attachment_key"], "AMULTI01")
            self.assertEqual(by_key["PMULTI01"]["new_title"], "Primary Multi Attachment Study Guide")
            self.assertEqual(by_key["PSLUG001"]["source"], "url_pdf_slug")
            self.assertEqual(by_key["PSLUG001"]["new_title"], "Learning Design Toolkit v2")
            self.assertEqual(by_key["PSLUG001"]["attachment_key"], "ASLUG001")
            self.assertNotIn(trailing_multi_path, cache)
            self.assertNotIn(slug_norm, cache)
            self.assertEqual(len(cache), 7)

            # Warm-cache run: zero subprocess calls and zero ThreadPoolExecutor creation
            warm_parents = {k: v for k, v in parent_items.items() if k != "PSLUG001"}
            warm_attachments = [a for a in attachments if a["key"] != "ASLUG001"]
            with (
                unittest.mock.patch.object(zsync, "LOCAL_COPY_DIR", str(storage)),
                unittest.mock.patch.object(
                    zsync,
                    "ThreadPoolExecutor",
                    side_effect=AssertionError("ThreadPoolExecutor must not be created on warm cache"),
                ),
                unittest.mock.patch.object(
                    zsync.subprocess,
                    "run",
                    side_effect=AssertionError("subprocess.run must not be called on warm cache"),
                ),
            ):
                warm_repairs = zsync.plan_institutional_title_repairs(
                    warm_attachments,
                    warm_parents,
                    include_pdf_fallback=True,
                    pdf_title_cache=cache,
                )
            self.assertEqual(warm_repairs, [r for r in repairs if r["parent_key"] != "PSLUG001"])

    def test_shared_cache_helpers_atomic_write_error_cleanup_and_warning_prefixes(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            cases = [
                (
                    zsync.save_pdf_title_cache,
                    {"/tmp/a.pdf": {"size": 1}},
                    os.path.join(temp_dir, "sub1", "title_cache.json"),
                    "[TITULO-REPARO]",
                ),
                (
                    zsync.save_ocr_status_cache,
                    {"/tmp/a.pdf": {"size": 1, "has_ocr": True}},
                    os.path.join(temp_dir, "sub2", "ocr_cache.json"),
                    "[OCR-AUDIT]",
                ),
                (
                    zsync.save_catalog_card_cache,
                    {"/tmp/a.pdf": {"size": 1, "metadata": None, "source": ""}},
                    os.path.join(temp_dir, "sub3", "catalog_cache.json"),
                    "[FICHA-CAT]",
                ),
                (
                    zsync.save_title_review_state,
                    {"tagged": {"K1": "t"}, "dismissed": {}},
                    os.path.join(temp_dir, "sub4", "review_state.json"),
                    "[TITULO-REVISAO]",
                ),
            ]
            for saver, payload, target, prefix in cases:
                tmp_path = f"{target}.tmp.{os.getpid()}"
                with (
                    unittest.mock.patch.object(zsync.os, "replace", side_effect=OSError("disk full")),
                    self.assertLogs(level="WARNING") as captured,
                ):
                    saver(payload, path=target)
                self.assertFalse(os.path.exists(tmp_path))
                self.assertFalse(os.path.exists(target))
                self.assertTrue(any(prefix in msg and "disk full" in msg for msg in captured.output))

    def test_load_versioned_json_cache_rejects_bool_version_and_filters_entries(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            bool_ver_path = Path(temp_dir) / "bool_ver.json"
            bool_ver_path.write_text(
                json.dumps({"version": True, "entries": {"/tmp/a.pdf": {"has_ocr": True}}}),
                encoding="utf-8",
            )
            self.assertEqual(zsync.load_ocr_status_cache(str(bool_ver_path)), {})

            mixed_entries_path = Path(temp_dir) / "mixed.json"
            mixed_entries_path.write_text(
                json.dumps({
                    "version": zsync.OCR_STATUS_CACHE_VERSION,
                    "entries": {
                        "/tmp/valid.pdf": {"size": 10, "mtime_ns": 1, "has_ocr": True},
                        "/tmp/invalid.pdf": "not-a-dict",
                    },
                }),
                encoding="utf-8",
            )
            self.assertEqual(
                zsync.load_ocr_status_cache(str(mixed_entries_path)),
                {"/tmp/valid.pdf": {"size": 10, "mtime_ns": 1, "has_ocr": True}},
            )

    def test_stat_cache_entry_helpers_and_catalog_metadata_shallow_copy(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            pdf_path = Path(temp_dir) / "sample.pdf"
            pdf_path.write_bytes(b"%PDF-1.4 sample")
            file_stat = os.stat(pdf_path)

            cache: dict[str, dict] = {}
            original_meta = {"title": "Livro Teste"}
            zsync._store_cached_catalog_card(
                cache,
                str(pdf_path),
                file_stat,
                metadata=original_meta,
                source="catalog_card",
            )
            original_meta["title"] = "Mutated"

            hit, (cached_meta, source) = zsync._get_cached_catalog_card(str(pdf_path), cache)
            self.assertTrue(hit)
            self.assertEqual(source, "catalog_card")
            self.assertEqual(cached_meta, {"title": "Livro Teste"})
            cached_meta["title"] = "MutatedAgain"
            hit2, (cached_meta2, _) = zsync._get_cached_catalog_card(str(pdf_path), cache)
            self.assertTrue(hit2)
            self.assertEqual(cached_meta2, {"title": "Livro Teste"})

            pdf_path.write_bytes(b"%PDF-1.4 sample resized")
            self.assertIsNone(zsync._get_stat_matched_cache_entry(str(pdf_path), cache))

    def test_reconcile_post_recognition_titles_batch_all_stages_and_review_tag(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            storage_dir = root / "storage"
            review_state_path = root / "review_state.json"

            # Stage 3a (imported_file): local storage PDF
            att_pdf_dir = storage_dir / "ATTPDF01"
            att_pdf_dir.mkdir(parents=True)
            pdf_storage_path = att_pdf_dir / "LUIZ CARLOS DOS SANTOS.pdf"
            pdf_storage_path.write_bytes(b"%PDF-1.4")

            # Stage 3b (linked_file): linked PDF on disk
            linked_pdf_path = root / "linked_section.pdf"
            linked_pdf_path.write_bytes(b"%PDF-1.4")

            items_by_key = {
                # Stage 1: (PDF) prefix stripping
                "PARPREF1": {
                    "key": "PARPREF1",
                    "version": 1,
                    "data": {
                        "key": "PARPREF1",
                        "version": 1,
                        "itemType": "journalArticle",
                        "title": "(PDF) Introdução ao debate sobre cotas",
                        "DOI": "10.1590/S0104-71832005000100010",
                        "date": "2025",
                        "creators": [],
                    },
                },
                "ATTPREF1": {
                    "key": "ATTPREF1",
                    "version": 1,
                    "data": {
                        "key": "ATTPREF1",
                        "version": 1,
                        "parentItem": "PARPREF1",
                        "itemType": "attachment",
                        "linkMode": "imported_file",
                        "filename": "(PDF) Introdução ao debate sobre cotas - 2025.pdf",
                    },
                },
                # Stage 2: preserve meaningful original filename over author-name parent title
                "PARORIG1": {
                    "key": "PARORIG1",
                    "version": 1,
                    "data": {
                        "key": "PARORIG1",
                        "version": 1,
                        "itemType": "journalArticle",
                        "title": "LUIZ CARLOS DOS SANTOS",
                        "creators": [{"creatorType": "author", "firstName": "LUIZ CARLOS DOS", "lastName": "SANTOS"}],
                        "date": "2002",
                        "libraryCatalog": "Zotero",
                    },
                },
                "ATTORIG1": {
                    "key": "ATTORIG1",
                    "version": 1,
                    "data": {
                        "key": "ATTORIG1",
                        "version": 1,
                        "parentItem": "PARORIG1",
                        "itemType": "attachment",
                        "linkMode": "imported_file",
                        "filename": "LUIZ CARLOS DOS SANTOS - SANTOS 2002.pdf",
                    },
                },
                # Stage 3a: local storage PDF extraction when parent title is empty and filename is author name
                "PARPDF01": {
                    "key": "PARPDF01",
                    "version": 1,
                    "data": {
                        "key": "PARPDF01",
                        "version": 1,
                        "itemType": "journalArticle",
                        "title": "",
                        "creators": [{"creatorType": "author", "firstName": "LUIZ CARLOS DOS", "lastName": "SANTOS"}],
                        "date": "2002",
                        "libraryCatalog": "Zotero",
                    },
                },
                "ATTPDF01": {
                    "key": "ATTPDF01",
                    "version": 1,
                    "data": {
                        "key": "ATTPDF01",
                        "version": 1,
                        "parentItem": "PARPDF01",
                        "itemType": "attachment",
                        "linkMode": "imported_file",
                        "filename": "LUIZ CARLOS DOS SANTOS.pdf",
                    },
                },
                # Stage 3b: linked_file PDF extraction with section_heading (allow_pdf_metadata=False)
                "PARLINK1": {
                    "key": "PARLINK1",
                    "version": 1,
                    "data": {
                        "key": "PARLINK1",
                        "version": 1,
                        "itemType": "journalArticle",
                        "title": "3. ANTECEDENTES PESSOAIS",
                        "libraryCatalog": "Zotero",
                        "creators": [],
                        "date": "2020",
                    },
                },
                "ATTLINK1": {
                    "key": "ATTLINK1",
                    "version": 1,
                    "data": {
                        "key": "ATTLINK1",
                        "version": 1,
                        "parentItem": "PARLINK1",
                        "itemType": "attachment",
                        "linkMode": "linked_file",
                        "path": str(linked_pdf_path),
                        "filename": "12345.pdf",
                    },
                },
                # Stage 4: bare URL title repaired via PDF URL slug fallback
                "PARURL01": {
                    "key": "PARURL01",
                    "version": 1,
                    "data": {
                        "key": "PARURL01",
                        "version": 1,
                        "itemType": "webpage",
                        "title": "web.cs.ucla.edu/classes/spring18/cs130/hw/IBM-design-thinking-field-guide-v3.4.pdf?native-view#",
                        "url": "https://web.cs.ucla.edu/classes/spring18/cs130/hw/IBM-Design-Thinking-Field-Guide-v3.4.pdf?native-view#",
                        "creators": [],
                    },
                },
                "ATTURL01": {
                    "key": "ATTURL01",
                    "version": 1,
                    "data": {
                        "key": "ATTURL01",
                        "version": 1,
                        "parentItem": "PARURL01",
                        "itemType": "attachment",
                        "linkMode": "imported_file",
                        "filename": "web.cs.ucla.edu-classes-spring18-cs130-hw-IBM-design-thinking-field-guide-v3.4.p -  .pdf",
                    },
                },
                # Unrepairable: review tag applied and recorded in review state
                "PARREV01": {
                    "key": "PARREV01",
                    "version": 1,
                    "data": {
                        "key": "PARREV01",
                        "version": 1,
                        "itemType": "journalArticle",
                        "title": "",
                        "creators": [],
                        "tags": [],
                    },
                },
                "ATTREV01": {
                    "key": "ATTREV01",
                    "version": 1,
                    "data": {
                        "key": "ATTREV01",
                        "version": 1,
                        "parentItem": "PARREV01",
                        "itemType": "attachment",
                        "linkMode": "imported_file",
                        "filename": "12345.pdf",
                    },
                },
            }

            class FakeZot:
                def __init__(self, store):
                    self.store = store
                    self.batch_calls = []

                def items(self, itemKey=""):
                    keys = [k for k in str(itemKey).split(",") if k]
                    self.batch_calls.append(keys)
                    return [self.store[k] for k in keys if k in self.store]

            fake_zot = FakeZot(items_by_key)
            extract_calls = []

            # Deliberately omit source_url from signature to verify _EXTRACT_PDF_TITLE_IMPL guard
            def fake_extract_pdf(path, *, rejected_titles=None, allow_pdf_metadata=True):
                extract_calls.append(
                    {
                        "path": path,
                        "rejected_titles": list(rejected_titles or []),
                        "allow_pdf_metadata": allow_pdf_metadata,
                    }
                )
                if Path(path) == pdf_storage_path:
                    return ("ESTUDO COMPARATIVO DE EDUCAÇÃO POPULAR: Brasil e Nicarágua", "pdf_first_page")
                if Path(path) == linked_pdf_path:
                    return ("A Reforma Agrária na América Latina Contemporânea", "pdf_first_page")
                return ("", "")

            recorded_updates = {}
            recorded_renames = []

            def fake_batch_update(_zot, pending, rebuild_on_conflict=None):
                confirmed = {}
                for entry in pending:
                    payload = dict(entry["payload"])
                    payload["version"] = int(payload.get("version", 0)) + 1
                    recorded_updates[entry["key"]] = {
                        "action": entry["action"],
                        "payload": payload,
                    }
                    confirmed[entry["key"]] = {"data": payload, "version": payload["version"]}
                return {"confirmed": confirmed, "failed": {}}

            def fake_flush_renames(_zot, candidates):
                recorded_renames.extend(candidates)

            recognized_entries = [
                {
                    "attachment_key": "ATTPREF1",
                    "parent_key": "PARPREF1",
                    "original_filename": "(PDF) Introdução ao debate sobre cotas - 2025.pdf",
                },
                {
                    "attachment_key": "ATTORIG1",
                    "parent_key": "PARORIG1",
                    "original_filename": "Educação popular no Brasil.pdf",
                },
                {
                    "attachment_key": "ATTPDF01",
                    "parent_key": "PARPDF01",
                    "original_filename": "LUIZ CARLOS DOS SANTOS.pdf",
                },
                {
                    "attachment_key": "ATTLINK1",
                    "parent_key": "PARLINK1",
                    "original_filename": "12345.pdf",
                },
                {
                    "attachment_key": "ATTURL01",
                    "parent_key": "PARURL01",
                    "original_filename": "web.cs.ucla.edu-classes-spring18-cs130-hw-IBM-design-thinking-field-guide-v3.4.p -  .pdf",
                },
                {
                    "attachment_key": "ATTREV01",
                    "parent_key": "PARREV01",
                    "original_filename": "12345.pdf",
                },
            ]

            with (
                unittest.mock.patch.object(zsync, "LOCAL_COPY_DIR", str(storage_dir)),
                unittest.mock.patch.object(zsync, "TITLE_REVIEW_STATE_FILE", str(review_state_path)),
                unittest.mock.patch.object(zsync, "get_attachment_file_path", return_value=str(linked_pdf_path)),
                unittest.mock.patch.object(zsync, "extract_title_candidate_from_pdf", side_effect=fake_extract_pdf),
                unittest.mock.patch.object(zsync, "update_zotero_items_batch", side_effect=fake_batch_update),
                unittest.mock.patch.object(
                    zsync,
                    "_flush_attachment_filename_renames_batch",
                    side_effect=fake_flush_renames,
                ),
            ):
                repaired_count = zsync._reconcile_post_recognition_titles_batch(fake_zot, recognized_entries)

            self.assertEqual(repaired_count, 5)
            # Two batch fetches: parents first, then attachments
            self.assertEqual(len(fake_zot.batch_calls), 2)
            self.assertEqual(recorded_updates["PARPREF1"]["action"], "repair")
            self.assertEqual(recorded_updates["PARPREF1"]["payload"]["title"], "Introdução ao debate sobre cotas")
            self.assertEqual(recorded_updates["PARORIG1"]["action"], "repair")
            self.assertEqual(recorded_updates["PARORIG1"]["payload"]["title"], "Educação popular no Brasil")
            self.assertEqual(recorded_updates["PARPDF01"]["action"], "repair")
            self.assertEqual(
                recorded_updates["PARPDF01"]["payload"]["title"],
                "ESTUDO COMPARATIVO DE EDUCAÇÃO POPULAR: Brasil e Nicarágua",
            )
            self.assertEqual(recorded_updates["PARLINK1"]["action"], "repair")
            self.assertEqual(
                recorded_updates["PARLINK1"]["payload"]["title"],
                "A Reforma Agrária na América Latina Contemporânea",
            )
            self.assertEqual(recorded_updates["PARURL01"]["action"], "repair")
            self.assertEqual(recorded_updates["PARURL01"]["payload"]["title"], "IBM Design Thinking Field Guide v3.4")

            # Verify PDF extraction was only invoked for Stage 3 items (not Stage 1/2/4)
            self.assertEqual(len(extract_calls), 2)
            by_path = {Path(c["path"]): c for c in extract_calls}
            self.assertTrue(by_path[pdf_storage_path]["allow_pdf_metadata"])
            self.assertIn("LUIZ CARLOS DOS SANTOS", by_path[pdf_storage_path]["rejected_titles"])
            self.assertFalse(by_path[linked_pdf_path]["allow_pdf_metadata"])
            self.assertIn("3. ANTECEDENTES PESSOAIS", by_path[linked_pdf_path]["rejected_titles"])

            # Verify unrepairable item received review tag and review state persistence
            self.assertEqual(recorded_updates["PARREV01"]["action"], "tag")
            self.assertIn(
                {"tag": zsync.REVIEW_TITLE_TAG},
                recorded_updates["PARREV01"]["payload"]["tags"],
            )
            saved_state = json.loads(review_state_path.read_text(encoding="utf-8"))
            self.assertIn("PARREV01", saved_state["tagged"])

            # Verify attachment renames were queued for repaired items whose names changed
            renamed_keys = {c["key"] for c in recorded_renames}
            self.assertIn("ATTORIG1", renamed_keys)
            self.assertIn("ATTPDF01", renamed_keys)

    def test_reconcile_post_recognition_pdf_prefix_unmeaningful_skips_attachment_fetch(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            review_state_path = Path(temp_dir) / "review_state.json"
            fake_zot = unittest.mock.Mock()
            fake_zot.update_item.return_value = True
            parent = {
                "key": "PAR_PREF_BAD",
                "version": 1,
                "data": {
                    "key": "PAR_PREF_BAD",
                    "version": 1,
                    "itemType": "journalArticle",
                    "title": "(PDF) 123",
                    "creators": [],
                    "tags": [],
                },
            }
            with unittest.mock.patch.object(zsync, "TITLE_REVIEW_STATE_FILE", str(review_state_path)):
                restored, final_name = zsync.reconcile_post_recognition_institutional_title(
                    fake_zot,
                    "ATT_SHOULD_NOT_FETCH",
                    "PAR_PREF_BAD",
                    "123.pdf",
                    parent_item=parent,
                )
            self.assertFalse(restored)
            self.assertEqual(final_name, "123.pdf")
            fake_zot.item.assert_not_called()

    def test_reconcile_post_recognition_titles_batch_populates_restored_names_and_skips_unmeaningful_pdf_prefix(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            storage_dir = Path(temp_dir) / "storage"
            storage_dir.mkdir()
            review_state_path = Path(temp_dir) / "review_state.json"

            # Item 1: Institutional title repaired from original filename
            par_ok = {
                "key": "PAROK001",
                "version": 1,
                "data": {
                    "key": "PAROK001",
                    "version": 1,
                    "itemType": "journalArticle",
                    "title": "Universidade de São Paulo",
                    "creators": [],
                    "tags": [],
                },
            }
            att_ok = {
                "key": "ATTOK001",
                "version": 1,
                "data": {
                    "key": "ATTOK001",
                    "version": 1,
                    "itemType": "attachment",
                    "parentItem": "PAROK001",
                    "linkMode": "imported_file",
                    "filename": "Universidade de São Paulo.pdf",
                    "title": "Universidade de São Paulo.pdf",
                    "contentType": "application/pdf",
                },
            }
            # Item 2: Unmeaningful (PDF) prefix with URL -> must skip attachment fetch, PDF extraction, and URL slug
            par_pref_bad = {
                "key": "PARPFB01",
                "version": 1,
                "data": {
                    "key": "PARPFB01",
                    "version": 1,
                    "itemType": "journalArticle",
                    "title": "(PDF) 123",
                    "url": "https://example.org/valid-slug-should-not-be-used.pdf",
                    "creators": [],
                    "tags": [],
                },
            }
            att_pref_bad = {
                "key": "ATTPFB01",
                "version": 1,
                "data": {
                    "key": "ATTPFB01",
                    "version": 1,
                    "itemType": "attachment",
                    "parentItem": "PARPFB01",
                    "linkMode": "imported_file",
                    "filename": "123.pdf",
                    "title": "123.pdf",
                    "contentType": "application/pdf",
                },
            }
            (storage_dir / "ATTPFB01").mkdir()
            (storage_dir / "ATTPFB01" / "123.pdf").write_bytes(b"%PDF-1.4\n%%EOF\n")

            items_db = {
                "PAROK001": par_ok,
                "ATTOK001": att_ok,
                "PARPFB01": par_pref_bad,
                "ATTPFB01": att_pref_bad,
            }

            class FakeBatchZot:
                def __init__(self):
                    self.batch_calls = []

                def items(self, itemKey=None, **kwargs):
                    keys = [k.strip() for k in str(itemKey or "").split(",") if k.strip()]
                    self.batch_calls.append(keys)
                    return [items_db[k] for k in keys if k in items_db]

                def item(self, key):
                    raise AssertionError(f"Unexpected single-item GET for {key}")

            fake_zot = FakeBatchZot()
            extract_calls = []
            recorded_updates = {}

            def fake_extract_pdf(path, **kwargs):
                extract_calls.append(path)
                return ("Should Not Extract", "pdf_text")

            def fake_batch_update(zot_client, entries, **kwargs):
                confirmed = {}
                for e in entries:
                    recorded_updates[e["key"]] = e
                    confirmed[e["key"]] = {"data": dict(e["payload"]), "version": 2}
                return {"confirmed": confirmed, "failed": {}}

            recognized_entries = [
                {
                    "attachment_key": "ATTOK001",
                    "parent_key": "PAROK001",
                    "original_filename": "Políticas públicas de saúde no Brasil.pdf",
                },
                {
                    "attachment_key": "ATTPFB01",
                    "parent_key": "PARPFB01",
                    "original_filename": "123.pdf",
                },
            ]
            restored_names: dict[str, str] = {}

            real_classify = zsync.classify_bad_parent_title_reason

            def fake_classify(parent_item):
                if parent_item.get("key") == "PARPFB01":
                    return "pdf_title_prefix"
                return real_classify(parent_item)

            with (
                unittest.mock.patch.object(zsync, "LOCAL_COPY_DIR", str(storage_dir)),
                unittest.mock.patch.object(zsync, "TITLE_REVIEW_STATE_FILE", str(review_state_path)),
                unittest.mock.patch.object(zsync, "classify_bad_parent_title_reason", side_effect=fake_classify),
                unittest.mock.patch.object(zsync, "extract_title_candidate_from_pdf", side_effect=fake_extract_pdf),
                unittest.mock.patch.object(zsync, "update_zotero_items_batch", side_effect=fake_batch_update),
                unittest.mock.patch.object(zsync, "_flush_attachment_filename_renames_batch", return_value=[]),
            ):
                repaired_count = zsync._reconcile_post_recognition_titles_batch(
                    fake_zot,
                    recognized_entries,
                    restored_names_by_attachment=restored_names,
                )

            self.assertEqual(repaired_count, 1)
            self.assertEqual(
                restored_names,
                {"ATTOK001": "Políticas públicas de saúde no Brasil.pdf"},
            )
            self.assertEqual(extract_calls, [])
            # Attachment batch fetch should only request ATTOK001, skipping ATTPFB01
            self.assertEqual(len(fake_zot.batch_calls), 2)
            self.assertEqual(fake_zot.batch_calls[1], ["ATTOK001"])
            self.assertEqual(recorded_updates["PARPFB01"]["action"], "tag")


if __name__ == "__main__":
    unittest.main()
