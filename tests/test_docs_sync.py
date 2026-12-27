import ast
import re
import unittest
from pathlib import Path

import zotero_sync_webdav as zsync


REPO_ROOT = Path(zsync.__file__).resolve().parent


def extract_runtime_zotero_env_vars(source_path: Path) -> set[str]:
    """Extract all ZOTERO_* environment variable names read at runtime via AST."""
    tree = ast.parse(source_path.read_text(encoding="utf-8"))
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func_name = ""
            if isinstance(node.func, ast.Name):
                func_name = node.func.id
            elif isinstance(node.func, ast.Attribute):
                func_name = node.func.attr

            if func_name in ("get", "getenv", "get_env_int", "get_env_bool") and node.args:
                arg0 = node.args[0]
                if (
                    isinstance(arg0, ast.Constant)
                    and isinstance(arg0.value, str)
                    and arg0.value.startswith("ZOTERO_")
                ):
                    is_env_call = func_name in ("getenv", "get_env_int", "get_env_bool")
                    if func_name == "get" and isinstance(node.func, ast.Attribute):
                        target = node.func.value
                        if isinstance(target, ast.Attribute) and target.attr == "environ":
                            is_env_call = True
                    if is_env_call:
                        found.add(arg0.value)
        elif isinstance(node, ast.Subscript):
            if isinstance(node.value, ast.Attribute) and node.value.attr == "environ":
                sl = node.slice
                if (
                    isinstance(sl, ast.Constant)
                    and isinstance(sl.value, str)
                    and sl.value.startswith("ZOTERO_")
                ):
                    found.add(sl.value)
    return found


def extract_cli_subcommands() -> set[str]:
    """Return all subcommand names registered in build_cli_parser()."""
    parser = zsync.build_cli_parser()
    subcommands: set[str] = set()
    for action in parser._actions:
        choices = getattr(action, "choices", None)
        if isinstance(choices, dict):
            subcommands.update(str(name) for name in choices.keys())
    return subcommands


class DocumentationSyncTests(unittest.TestCase):
    """Ensure README.md, README.pt-BR.md, docs/REFERENCE.md, .env.example, templates, and LICENSE stay in sync with code."""

    @staticmethod
    def _combined_docs_text() -> str:
        readme_text = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        reference_text = (REPO_ROOT / "docs" / "REFERENCE.md").read_text(encoding="utf-8")
        return f"{readme_text}\n{reference_text}"

    def test_all_cli_subcommands_are_documented_in_readme(self):
        docs_text = self._combined_docs_text()
        subcommands = extract_cli_subcommands()
        self.assertGreaterEqual(len(subcommands), 19)

        missing = sorted(cmd for cmd in subcommands if f"`{cmd}`" not in docs_text)
        self.assertEqual(
            missing,
            [],
            f"CLI subcommands missing from README.md / docs/REFERENCE.md: {missing}",
        )

    def test_all_runtime_zotero_env_vars_are_documented_in_readme_and_env_example(self):
        docs_text = self._combined_docs_text()
        env_example_text = (REPO_ROOT / ".env.example").read_text(encoding="utf-8")
        env_vars = extract_runtime_zotero_env_vars(REPO_ROOT / "zotero_sync_webdav.py")
        self.assertGreaterEqual(len(env_vars), 27)

        missing_in_docs = sorted(var for var in env_vars if var not in docs_text)
        self.assertEqual(
            missing_in_docs,
            [],
            f"Runtime ZOTERO_* env vars missing from README.md / docs/REFERENCE.md: {missing_in_docs}",
        )

        missing_in_env_example = sorted(
            var
            for var in env_vars
            if not re.search(rf"^\s*#?\s*{re.escape(var)}=", env_example_text, re.MULTILINE)
        )
        self.assertEqual(
            missing_in_env_example,
            [],
            f"Runtime ZOTERO_* env vars missing from .env.example: {missing_in_env_example}",
        )

    def test_bilingual_readmes_and_reference_docs_exist_and_cross_link(self):
        readme_en_path = REPO_ROOT / "README.md"
        readme_pt_path = REPO_ROOT / "README.pt-BR.md"
        reference_path = REPO_ROOT / "docs" / "REFERENCE.md"

        for path in (readme_en_path, readme_pt_path, reference_path):
            self.assertTrue(path.is_file(), f"Missing required documentation file: {path}")
            self.assertGreater(path.stat().st_size, 0, f"Documentation file must not be empty: {path}")

        readme_en_text = readme_en_path.read_text(encoding="utf-8")
        readme_pt_text = readme_pt_path.read_text(encoding="utf-8")
        reference_text = reference_path.read_text(encoding="utf-8")

        self.assertIn("README.pt-BR.md", readme_en_text)
        self.assertIn("docs/REFERENCE.md", readme_en_text)
        self.assertIn("README.md", readme_pt_text)
        self.assertIn("docs/REFERENCE.md", readme_pt_text)
        self.assertIn("../README.md", reference_text)
        self.assertIn("../README.pt-BR.md", reference_text)

        en_sections = re.findall(r"^## .+$", readme_en_text, re.MULTILINE)
        pt_sections = re.findall(r"^## .+$", readme_pt_text, re.MULTILINE)
        self.assertEqual(
            len(en_sections),
            len(pt_sections),
            f"README.md ({len(en_sections)}) and README.pt-BR.md ({len(pt_sections)}) must have matching '##' section counts",
        )
        self.assertIn("- [Stitch Loop Context](#stitch-loop-context)", readme_en_text)
        self.assertIn("## Stitch Loop Context", readme_en_text)
        self.assertIn("- [Contexto do Stitch Loop](#contexto-do-stitch-loop)", readme_pt_text)
        self.assertIn("## Contexto do Stitch Loop", readme_pt_text)

    def test_required_templates_and_license_exist_without_secrets_or_personal_paths(self):
        license_path = REPO_ROOT / "LICENSE"
        env_example_path = REPO_ROOT / ".env.example"
        rclone_template_path = REPO_ROOT / "templates" / "rclone-google-drive.service.example"

        for path in (license_path, env_example_path, rclone_template_path):
            self.assertTrue(path.is_file(), f"Missing required repository file: {path}")
            self.assertGreater(path.stat().st_size, 0, f"File must not be empty: {path}")

        license_text = license_path.read_text(encoding="utf-8")
        self.assertIn("MIT License", license_text)

        for template_path in (env_example_path, rclone_template_path):
            text = template_path.read_text(encoding="utf-8")
            self.assertNotIn("10830189", text, f"Personal library ID found in {template_path}")
            self.assertNotIn("/home/", text, f"Hardcoded /home/ path found in {template_path}")

        rclone_text = rclone_template_path.read_text(encoding="utf-8")
        self.assertIn("[Unit]", rclone_text)
        self.assertIn("[Service]", rclone_text)
        self.assertIn("[Install]", rclone_text)
        self.assertIn("rclone mount", rclone_text)


if __name__ == "__main__":
    unittest.main()
