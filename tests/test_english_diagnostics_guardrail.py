"""CI guardrail enforcing English-only technical diagnostics and contributor docs.

Checks:
1. `zotero_sync_webdav.py`: all `logging.*`, `log_event`, `raise`, and indirect
   diagnostic string literals must be in English.
2. `zotero_sync_recognizer/bootstrap.js`: all `throw` errors, validation
   messages, and debug `log(...)` calls outside `LOCALE_CATALOGS["pt-BR"]` must
   be in English.
3. `AGENTS.md` and `GEMINI.md`: must use canonical English CLI subcommands and
   flags rather than deprecated Portuguese aliases.
"""

from __future__ import annotations

import ast
import re
import unittest
from pathlib import Path

import zotero_sync_webdav as zsync


REPO_ROOT = Path(zsync.__file__).resolve().parent

PT_DIACRITIC_RE = re.compile(r"[áàâãéêíóôõúçÁÀÂÃÉÊÍÓÔÕÚÇ]")

PT_DIAGNOSTIC_WORD_RE = re.compile(
    r"\b(?:"
    r"falha|erro|nenhum|nenhuma|pasta|arquivo|arquivos|caminho|anexo|anexos|"
    r"colecao|duplicata|duplicatas|lixeira|quarentena|renomear|renomeado|"
    r"removido|removida|ignorado|ignorada|mantido|mantida|encontrado|"
    r"encontrada|invalido|invalida|indisponivel|obrigatorio|obrigatoria|"
    r"abortando|tentando|usando|atualizado|atualizada|carregar|salvar|gravar|"
    r"obter|coletar|buscar|criar|apagar|mover|copiar|baixar|rejeitado|"
    r"rejeitada|bloqueado|bloqueada|permitido|permitida|desabilitado|"
    r"desativado|varredura|varrer|mestre|empate|trava|livro|razao|atalho|"
    r"atalhos|iniciando|concluido|concluida|adiado|outra|instancia|execucao|"
    r"processando|ausente|ausentes|fora|limite|teto|somente|descartados|"
    r"revelar|janela|ferramentas|instalado|pendente|pendentes|fila|seguranca|"
    r"seguro|nota|duplicado|filho|filhos|preservado|preservados|desconhecido|"
    r"recarga|lote|verifique|credenciais|recarregando|revertido|conflito|"
    r"destino|origem"
    r")\b",
    re.IGNORECASE,
)

# ASCII uppercase component tags preserved for log-parser / test compatibility.
ALLOWED_TAG_PREFIX_RE = re.compile(r"^\[[A-Z0-9_>-]+\]\s*")

DEPRECATED_DOC_ALIASES: tuple[str, ...] = (
    "diagnostico",
    "remove-duplicatas",
    "duplicatas-relatorio",
    "biblioteca-relatorio",
    "reparar-titulos",
    "--executar",
)

DEPRECATED_DOC_ALIAS_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:"
    + "|".join(re.escape(alias) for alias in DEPRECATED_DOC_ALIASES)
    + r")(?![A-Za-z0-9_-])"
)

LOGGING_METHODS = frozenset(
    {"debug", "info", "warning", "error", "critical", "exception", "log"}
)

INDIRECT_DIAGNOSTIC_KWARGS = frozenset(
    {"error_message", "log_message", "error_label", "log_prefix", "failure_log_format"}
)

PENDING_QUEUE_LOG_FUNCTIONS = frozenset({"update_pending_import_queue_files"})

ZOTERO_BATCH_RETRY_HELPER_FUNCTIONS = frozenset(
    {
        "_retry_single_item_update_after_conflict",
        "_update_single_zotero_item_with_retry",
        "update_zotero_items_batch",
        "_retry_single_item_trash_after_conflict",
        "trash_zotero_items_batch",
    }
)

DUPLICATE_SAFETY_REASON_FUNCTIONS = frozenset(
    {
        "classify_unsafe_duplicate_child",
        "describe_unsafe_duplicate_children",
        "duplicate_item_can_be_deleted",
        "bibliographic_group_auto_delete_block_reason",
    }
)

EMPTY_FOLDER_CLEANUP_FUNCTIONS = frozenset({"execute_empty_drive_folders_cleanup"})

FOLDER_SYNC_AUDIT_FUNCTIONS = frozenset(
    {
        "plan_collection_folder_actions",
        "apply_collection_folder_actions",
    }
)


def _strip_allowed_prefixes(text: str) -> str:
    stripped = text
    while True:
        updated = ALLOWED_TAG_PREFIX_RE.sub("", stripped, count=1)
        if updated == stripped:
            return stripped
        stripped = updated


def looks_portuguese(text: str) -> bool:
    """Return True if a diagnostic prose string contains Portuguese text."""
    candidate = _strip_allowed_prefixes(text)
    return bool(PT_DIACRITIC_RE.search(candidate) or PT_DIAGNOSTIC_WORD_RE.search(candidate))


def _extract_string_fragments(node: ast.AST) -> list[str]:
    """Extract literal string fragments from a Constant or JoinedStr (f-string)."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return [node.value]
    if isinstance(node, ast.JoinedStr):
        fragments: list[str] = []
        for part in node.values:
            if isinstance(part, ast.Constant) and isinstance(part.value, str):
                fragments.append(part.value)
        return fragments
    return []


def _extract_expr_string_fragments(node: ast.AST) -> list[str]:
    """Extract literal string fragments from constants, f-strings, tuples, lists, bool ops, and ternaries."""
    direct = _extract_string_fragments(node)
    if direct:
        return direct
    if isinstance(node, (ast.Tuple, ast.List)):
        fragments: list[str] = []
        for elt in node.elts:
            fragments.extend(_extract_expr_string_fragments(elt))
        return fragments
    if isinstance(node, ast.BoolOp):
        fragments = []
        for value in node.values:
            fragments.extend(_extract_expr_string_fragments(value))
        return fragments
    if isinstance(node, ast.IfExp):
        return _extract_expr_string_fragments(node.body) + _extract_expr_string_fragments(node.orelse)
    if isinstance(node, ast.Dict):
        fragments = []
        for key, value in zip(node.keys, node.values):
            if value is not None and isinstance(key, ast.Constant) and key.value in ("label", "reason"):
                fragments.extend(_extract_expr_string_fragments(value))
        return fragments
    return []


def _is_conflict_dict(node: ast.Dict) -> bool:
    """Return True if an AST Dict literal represents a {'type': 'conflict', ...} entry."""
    for key, value in zip(node.keys, node.values):
        if (
            isinstance(key, ast.Constant)
            and key.value == "type"
            and isinstance(value, ast.Constant)
            and value.value == "conflict"
        ):
            return True
    return False


def _dict_reason_values(node: ast.Dict) -> list[ast.AST]:
    """Return value AST nodes for all literal 'reason' keys in a Dict literal."""
    values: list[ast.AST] = []
    for key, value in zip(node.keys, node.values):
        if isinstance(key, ast.Constant) and key.value == "reason" and value is not None:
            values.append(value)
    return values


def find_python_portuguese_diagnostics(source: str, filename: str = "<string>") -> list[str]:
    """Scan Python source via AST for Portuguese logging.*, log_event, raise, and indirect diagnostics."""
    tree = ast.parse(source, filename=filename)
    violations: list[str] = []

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            # 1. logging.*(...)
            if (
                isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "logging"
                and node.func.attr in LOGGING_METHODS
            ):
                arg_idx = 1 if node.func.attr == "log" else 0
                if len(node.args) > arg_idx:
                    for frag in _extract_string_fragments(node.args[arg_idx]):
                        if looks_portuguese(frag):
                            violations.append(
                                f"{filename}:L{node.lineno} logging.{node.func.attr}: {frag!r}"
                            )

            # 2. log_event(code, message, ...)
            elif isinstance(node.func, ast.Name) and node.func.id == "log_event":
                if len(node.args) >= 2:
                    for frag in _extract_string_fragments(node.args[1]):
                        if looks_portuguese(frag):
                            violations.append(
                                f"{filename}:L{node.lineno} log_event: {frag!r}"
                            )

            # 3. _record_shortcut_error(op, message, ...)
            elif isinstance(node.func, ast.Name) and node.func.id == "_record_shortcut_error":
                if len(node.args) >= 2:
                    for frag in _extract_string_fragments(node.args[1]):
                        if looks_portuguese(frag):
                            violations.append(
                                f"{filename}:L{node.lineno} _record_shortcut_error: {frag!r}"
                            )

            # 4. add_review_tag_to_item(zot, item_key, reason, ...)
            elif isinstance(node.func, ast.Name) and node.func.id == "add_review_tag_to_item":
                reason_nodes: list[ast.AST] = []
                if len(node.args) >= 3:
                    reason_nodes.append(node.args[2])
                for kw in node.keywords:
                    if kw.arg == "reason":
                        reason_nodes.append(kw.value)
                for reason_node in reason_nodes:
                    for frag in _extract_expr_string_fragments(reason_node):
                        if looks_portuguese(frag):
                            violations.append(
                                f"{filename}:L{node.lineno} add_review_tag_to_item: {frag!r}"
                            )

            # 5. Indirect diagnostic keyword arguments (error_message=, log_message=, etc.)
            for kw in node.keywords:
                if kw.arg in INDIRECT_DIAGNOSTIC_KWARGS:
                    for frag in _extract_string_fragments(kw.value):
                        if looks_portuguese(frag):
                            violations.append(
                                f"{filename}:L{node.lineno} {kw.arg}=: {frag!r}"
                            )

        # 6. raise <Exception>(...)
        elif isinstance(node, ast.Raise) and node.exc is not None:
            exc = node.exc
            if isinstance(exc, ast.Call):
                for arg in exc.args:
                    for frag in _extract_string_fragments(arg):
                        if looks_portuguese(frag):
                            violations.append(
                                f"{filename}:L{node.lineno} raise: {frag!r}"
                            )
                for kw in exc.keywords:
                    for frag in _extract_string_fragments(kw.value):
                        if looks_portuguese(frag):
                            violations.append(
                                f"{filename}:L{node.lineno} raise ({kw.arg}=): {frag!r}"
                            )

        # 7. Conflict dictionaries ({'type': 'conflict', ..., 'reason': ...})
        elif isinstance(node, ast.Dict) and _is_conflict_dict(node):
            for reason_val in _dict_reason_values(node):
                for frag in _extract_expr_string_fragments(reason_val):
                    if looks_portuguese(frag):
                        violations.append(
                            f"{filename}:L{reason_val.lineno} conflict reason: {frag!r}"
                        )

        # 8. Function-scoped diagnostic sinks (queue log writes, retry/batch errors, audit/cleanup reasons)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            fn_name = node.name
            if fn_name in PENDING_QUEUE_LOG_FUNCTIONS:
                for sub in ast.walk(node):
                    if (
                        isinstance(sub, ast.Call)
                        and isinstance(sub.func, ast.Attribute)
                        and sub.func.attr == "write"
                    ):
                        for arg in sub.args:
                            for frag in _extract_expr_string_fragments(arg):
                                if looks_portuguese(frag):
                                    violations.append(
                                        f"{filename}:L{sub.lineno} {fn_name}.write: {frag!r}"
                                    )

            elif fn_name in ZOTERO_BATCH_RETRY_HELPER_FUNCTIONS:
                for sub in ast.walk(node):
                    if isinstance(sub, ast.Return) and sub.value is not None:
                        for frag in _extract_expr_string_fragments(sub.value):
                            if looks_portuguese(frag):
                                violations.append(
                                    f"{filename}:L{sub.lineno} {fn_name} return: {frag!r}"
                                )
                    elif isinstance(sub, ast.Assign):
                        is_failed_assign = any(
                            isinstance(t, ast.Subscript)
                            and isinstance(t.value, ast.Name)
                            and t.value.id == "failed"
                            for t in sub.targets
                        )
                        if is_failed_assign:
                            for frag in _extract_expr_string_fragments(sub.value):
                                if looks_portuguese(frag):
                                    violations.append(
                                        f"{filename}:L{sub.lineno} {fn_name} failed[]: {frag!r}"
                                    )

            elif fn_name in DUPLICATE_SAFETY_REASON_FUNCTIONS:
                for sub in ast.walk(node):
                    if isinstance(sub, ast.Return) and sub.value is not None:
                        for frag in _extract_expr_string_fragments(sub.value):
                            if looks_portuguese(frag):
                                violations.append(
                                    f"{filename}:L{sub.lineno} {fn_name} return: {frag!r}"
                                )
                    elif isinstance(sub, ast.Assign):
                        is_label_assign = any(
                            isinstance(t, ast.Name) and t.id == "label"
                            for t in sub.targets
                        )
                        if is_label_assign:
                            for frag in _extract_expr_string_fragments(sub.value):
                                if looks_portuguese(frag):
                                    violations.append(
                                        f"{filename}:L{sub.lineno} {fn_name} label: {frag!r}"
                                    )

            elif fn_name in EMPTY_FOLDER_CLEANUP_FUNCTIONS:
                for sub in ast.walk(node):
                    if isinstance(sub, ast.Assign):
                        is_reason_label = any(
                            isinstance(t, ast.Name) and t.id == "reason_label"
                            for t in sub.targets
                        )
                        if is_reason_label:
                            for frag in _extract_expr_string_fragments(sub.value):
                                if looks_portuguese(frag):
                                    violations.append(
                                        f"{filename}:L{sub.lineno} {fn_name} reason_label: {frag!r}"
                                    )

            elif fn_name in FOLDER_SYNC_AUDIT_FUNCTIONS:
                for sub in ast.walk(node):
                    if isinstance(sub, ast.Dict) and not _is_conflict_dict(sub):
                        for reason_val in _dict_reason_values(sub):
                            for frag in _extract_expr_string_fragments(reason_val):
                                if looks_portuguese(frag):
                                    violations.append(
                                        f"{filename}:L{reason_val.lineno} {fn_name} reason: {frag!r}"
                                    )

    return violations


def _strip_pt_br_locale_catalog(js_source: str) -> str:
    """Replace the LOCALE_CATALOGS['pt-BR'] object body with blank lines to preserve line numbers."""
    lines = js_source.splitlines(keepends=True)
    in_pt_br = False
    brace_depth = 0
    out: list[str] = []

    for line in lines:
        if not in_pt_br:
            if re.search(r'["\']pt-BR["\']\s*:\s*\{', line):
                in_pt_br = True
                brace_depth = line.count("{") - line.count("}")
                out.append("\n")
                if brace_depth <= 0:
                    in_pt_br = False
                continue
            out.append(line)
        else:
            brace_depth += line.count("{") - line.count("}")
            out.append("\n")
            if brace_depth <= 0:
                in_pt_br = False

    return "".join(out)


JS_DIAGNOSTIC_CALL_RE = re.compile(
    r'(?:throw\s+(?:new\s+\w+|createImportValidationError)\s*\(\s*'
    r'|\binvalidPathMessage\s*=\s*'
    r'|\blog\s*\(\s*)'
    r'(["\'`])((?:\\.|(?!\1).)*)\1'
)


def find_js_portuguese_diagnostics(js_source: str, filename: str = "<bootstrap.js>") -> list[str]:
    """Scan bootstrap.js outside LOCALE_CATALOGS['pt-BR'] for Portuguese throws and debug logs."""
    cleaned = _strip_pt_br_locale_catalog(js_source)
    violations: list[str] = []

    for lineno, line in enumerate(cleaned.splitlines(), start=1):
        for match in JS_DIAGNOSTIC_CALL_RE.finditer(line):
            msg = match.group(2)
            if looks_portuguese(msg):
                violations.append(f"{filename}:L{lineno}: {msg!r}")

    return violations


def find_deprecated_doc_aliases(doc_text: str, filename: str = "<doc>") -> list[str]:
    """Scan contributor markdown docs for deprecated Portuguese CLI aliases."""
    violations: list[str] = []
    for lineno, line in enumerate(doc_text.splitlines(), start=1):
        for match in DEPRECATED_DOC_ALIAS_RE.finditer(line):
            violations.append(
                f"{filename}:L{lineno}: deprecated Portuguese CLI alias {match.group(0)!r}"
            )
    return violations


class EnglishDiagnosticsGuardrailTests(unittest.TestCase):
    """Ensure technical diagnostics and contributor guides stay standardized in English."""

    def test_zotero_sync_webdav_has_no_portuguese_diagnostics(self):
        py_path = REPO_ROOT / "zotero_sync_webdav.py"
        violations = find_python_portuguese_diagnostics(
            py_path.read_text(encoding="utf-8"),
            filename=py_path.name,
        )
        self.assertEqual(
            violations,
            [],
            "Found Portuguese technical diagnostics in zotero_sync_webdav.py:\n"
            + "\n".join(violations[:25]),
        )

    def test_bootstrap_js_has_no_portuguese_diagnostics_outside_pt_br_catalog(self):
        js_path = REPO_ROOT / "zotero_sync_recognizer" / "bootstrap.js"
        violations = find_js_portuguese_diagnostics(
            js_path.read_text(encoding="utf-8"),
            filename="zotero_sync_recognizer/bootstrap.js",
        )
        self.assertEqual(
            violations,
            [],
            "Found Portuguese runtime errors/logs outside LOCALE_CATALOGS['pt-BR']:\n"
            + "\n".join(violations[:25]),
        )

    def test_contributor_guides_use_canonical_english_cli_commands(self):
        for doc_name in ("AGENTS.md", "GEMINI.md"):
            doc_path = REPO_ROOT / doc_name
            violations = find_deprecated_doc_aliases(
                doc_path.read_text(encoding="utf-8"),
                filename=doc_name,
            )
            self.assertEqual(
                violations,
                [],
                f"Found deprecated Portuguese CLI aliases in {doc_name}:\n"
                + "\n".join(violations),
            )

    def test_guardrail_catches_sample_portuguese_python_diagnostics(self):
        sample_py = "\n".join(
            [
                'import logging',
                'logging.warning("[SYNC] Falha ao ler pasta alvo: %s", path)',
                'log_event("ZSW-SYS-999", "Outra instância em execução.")',
                'raise ValueError("caminho inválido no vault")',
                'logging.info("[SYNC] Everything is clean in English: %d", 1)',
            ]
        )
        violations = find_python_portuguese_diagnostics(sample_py, filename="sample.py")
        self.assertEqual(len(violations), 3)
        self.assertTrue(any("logging.warning" in v for v in violations))
        self.assertTrue(any("log_event" in v for v in violations))
        self.assertTrue(any("raise" in v for v in violations))

    def test_guardrail_catches_queue_retry_audit_and_review_tag_portuguese_diagnostics(self):
        sample_py = "\n".join(
            [
                'def update_pending_import_queue_files(fh, today, now, pending):',
                '    fh.write(f"# Log diário da fila - {today}\\n")',
                '    fh.write(f"Pendentes: {len(pending)}\\n")',
                '    fh.write(f"Pending: {len(pending)}\\n")',
                '',
                'def _retry_single_item_update_after_conflict(key):',
                '    return False, None, f"Recarga do item {key} após HTTP 412 falhou."',
                '',
                'def update_zotero_items_batch(failed, key, detail):',
                '    failed[key] = detail or "Zotero não confirmou atualização no lote."',
                '',
                'def trash_zotero_items_batch(failed, key, detail):',
                '    failed[key] = detail or "Zotero não confirmou envio à lixeira no lote."',
                '',
                'def duplicate_item_can_be_deleted():',
                '    return True, "seguro"',
                '',
                'def execute_empty_drive_folders_cleanup(entry):',
                '    reason_label = "sem coleção no Zotero" if entry else "Zotero collection is also empty"',
                '    return reason_label',
                '',
                'def plan_collection_folder_actions(key, rel):',
                '    return [{"type": "conflict", "key": key, "reason": f"renomeação ambígua para {rel}"}]',
                '',
                'def apply_collection_folder_actions(record_duplicate_action):',
                '    record_duplicate_action({"action": "folder_rename", "reason": "coleção renomeada no Zotero"})',
                '',
                'def caller(zot, key, file_name):',
                '    add_review_tag_to_item(zot, key, f"candidato ambíguo para anexo bloqueado: {file_name}")',
                '    add_review_tag_to_item(zot, key, f"ambiguous candidate for blocked attachment: {file_name}")',
            ]
        )
        violations = find_python_portuguese_diagnostics(sample_py, filename="sample_extended.py")
        self.assertEqual(len(violations), 11, "\n".join(violations))
        self.assertTrue(any("update_pending_import_queue_files.write" in v for v in violations))
        self.assertTrue(any("_retry_single_item_update_after_conflict return" in v for v in violations))
        self.assertTrue(any("update_zotero_items_batch failed[]" in v for v in violations))
        self.assertTrue(any("trash_zotero_items_batch failed[]" in v for v in violations))
        self.assertTrue(any("duplicate_item_can_be_deleted return" in v for v in violations))
        self.assertTrue(any("execute_empty_drive_folders_cleanup reason_label" in v for v in violations))
        self.assertTrue(any("conflict reason" in v for v in violations))
        self.assertTrue(any("apply_collection_folder_actions reason" in v for v in violations))
        self.assertTrue(any("add_review_tag_to_item" in v for v in violations))

    def test_guardrail_allows_english_in_extended_sinks_and_ignores_non_diagnostic_strings(self):
        sample_py = "\n".join(
            [
                'def update_pending_import_queue_files(fh, today, now, pending):',
                '    fh.write(f"# Daily Zotero-closed pending import queue log - {today}\\n")',
                '    fh.write(f"--- Queue updated: {now.isoformat()} ---\\n")',
                '    fh.write(f"Pending: {len(pending)}\\n")',
                '',
                'def _retry_single_item_update_after_conflict(key):',
                '    return False, None, f"Reload of item {key} after HTTP 412 did not return valid data."',
                '',
                'def update_zotero_items_batch(failed, key, detail):',
                '    failed[key] = detail or "Zotero did not confirm item update in batch."',
                '',
                'def plan_collection_folder_actions(key, rel):',
                '    return [{"type": "conflict", "key": key, "reason": f"ambiguous rename to {rel}"}]',
                '',
                'def apply_collection_folder_actions(record_duplicate_action):',
                '    record_duplicate_action({"action": "folder_rename", "reason": "collection renamed in Zotero"})',
                '',
                'def unrelated_bibliographic_fixture():',
                '    return {"title": "Introdução à Filosofia da Ciência", "note": "não é diagnóstico"}',
            ]
        )
        violations = find_python_portuguese_diagnostics(sample_py, filename="sample_clean.py")
        self.assertEqual(violations, [])

    def test_guardrail_catches_sample_portuguese_js_diagnostics_and_ignores_pt_br_catalog(self):
        sample_js = "\n".join(
            [
                'const LOCALE_CATALOGS = {',
                '  "pt-BR": {',
                '    "status.title": "Sincronização concluída",',
                '  },',
                '};',
                'function bad() {',
                '  log("falha ao abrir janela de status");',
                '  throw new Error("Somente anexos standalone podem ser descartados");',
                '}',
                'function good() {',
                '  log("failed to open status window");',
                '  throw new Error("Only standalone attachments can be discarded");',
                '}',
            ]
        )
        violations = find_js_portuguese_diagnostics(sample_js, filename="sample.js")
        self.assertEqual(len(violations), 2)
        self.assertTrue(any("falha ao abrir janela de status" in v for v in violations))
        self.assertTrue(any("Somente anexos standalone" in v for v in violations))

    def test_guardrail_catches_deprecated_doc_aliases_and_allows_english_commands(self):
        bad_doc = "\n".join(
            [
                "python3 zotero_sync_webdav.py diagnostico",
                "python3 zotero_sync_webdav.py remove-duplicatas --executar",
                "python3 zotero_sync_webdav.py duplicatas-relatorio",
                "python3 zotero_sync_webdav.py reparar-titulos --dry-run",
            ]
        )
        violations = find_deprecated_doc_aliases(bad_doc, filename="BAD.md")
        self.assertEqual(len(violations), 5)

        good_doc = "\n".join(
            [
                "python3 zotero_sync_webdav.py diagnose",
                "python3 zotero_sync_webdav.py remove-duplicates --apply",
                "python3 zotero_sync_webdav.py duplicates-report",
                "python3 zotero_sync_webdav.py repair-titles --dry-run",
            ]
        )
        self.assertEqual(find_deprecated_doc_aliases(good_doc, filename="GOOD.md"), [])


if __name__ == "__main__":
    unittest.main()
