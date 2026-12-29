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
    r"revelar|janela|ferramentas|instalado|pendente|seguranca|verifique|"
    r"credenciais|indisponivel|recarregando|revertido|conflito|destino|origem"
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


def _is_raw_string_expr(node: ast.AST) -> bool:
    """Return True if an AST expression is a raw string literal, f-string, or literal formatting."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return True
    if isinstance(node, ast.JoinedStr):
        return True
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return _is_raw_string_expr(node.left) or _is_raw_string_expr(node.right)
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "format"
        and _is_raw_string_expr(node.func.value)
    ):
        return True
    return False


def find_raw_obsidian_fail_literals(source: str, filename: str = "<string>") -> list[str]:
    """Scan Python source via AST for raw string literals passed directly to obsidian_fail."""
    tree = ast.parse(source, filename=filename)
    violations: list[str] = []

    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "obsidian_fail"
        ):
            msg_node: ast.AST | None = node.args[0] if node.args else None
            if msg_node is None:
                for kw in node.keywords:
                    if kw.arg == "msg":
                        msg_node = kw.value
                        break
            if msg_node is not None and _is_raw_string_expr(msg_node):
                violations.append(
                    f"{filename}:L{node.lineno} obsidian_fail: raw string literal passed directly"
                )

    return violations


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

            # 4. Indirect diagnostic keyword arguments (error_message=, log_message=, etc.)
            for kw in node.keywords:
                if kw.arg in INDIRECT_DIAGNOSTIC_KWARGS:
                    for frag in _extract_string_fragments(kw.value):
                        if looks_portuguese(frag):
                            violations.append(
                                f"{filename}:L{node.lineno} {kw.arg}=: {frag!r}"
                            )

        # 5. raise <Exception>(...)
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

    def test_zotero_sync_webdav_has_no_raw_obsidian_fail_literals(self):
        py_path = REPO_ROOT / "zotero_sync_webdav.py"
        violations = find_raw_obsidian_fail_literals(
            py_path.read_text(encoding="utf-8"),
            filename=py_path.name,
        )
        self.assertEqual(
            violations,
            [],
            "Found raw string literals passed directly to obsidian_fail in zotero_sync_webdav.py:\n"
            + "\n".join(violations[:25]),
        )

    def test_guardrail_catches_raw_obsidian_fail_literals_and_allows_i18n_and_exc(self):
        sample_py = "\n".join(
            [
                'obsidian_fail("Hardcoded English message")',
                'obsidian_fail(f"Hardcoded f-string: {path}")',
                'obsidian_fail(msg="Hardcoded keyword message")',
                'obsidian_fail("Prefix: " + str(path))',
                'obsidian_fail("Formatted: {}".format(path))',
                'obsidian_fail(i18n.t("obsidian.error.bundle_not_found", path=path))',
                'obsidian_fail(str(exc))',
            ]
        )
        violations = find_raw_obsidian_fail_literals(sample_py, filename="sample.py")
        self.assertEqual(len(violations), 5)
        self.assertTrue(all("obsidian_fail" in v for v in violations))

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
