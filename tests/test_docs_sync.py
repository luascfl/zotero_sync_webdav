import ast
import re
import shutil
import subprocess
import tempfile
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

    def test_verify_sh_checks_all_tracked_shell_scripts(self):
        verify_sh = REPO_ROOT / "scripts" / "verify.sh"
        self.assertTrue(verify_sh.is_file())

        discover = subprocess.run(
            [
                "bash",
                "-c",
                'source "$1" && discover_shell_scripts && printf "%s\\0" "${SHELL_SCRIPTS[@]}"',
                "_",
                str(verify_sh),
            ],
            cwd=REPO_ROOT,
            capture_output=True,
            check=False,
        )
        self.assertEqual(
            discover.returncode,
            0,
            f"discover_shell_scripts failed: {discover.stderr.decode('utf-8', errors='replace')}",
        )
        discovered = [
            entry for entry in discover.stdout.decode("utf-8").split("\0") if entry
        ]

        expected_tracked = subprocess.run(
            ["git", "ls-files", "-z", "--", ".githooks/pre-commit", "*.sh"],
            cwd=REPO_ROOT,
            capture_output=True,
            check=True,
        )
        expected = [
            entry
            for entry in expected_tracked.stdout.decode("utf-8").split("\0")
            if entry
        ]

        self.assertIn("scripts/stitch-context.sh", discovered)
        self.assertIn(".githooks/pre-commit", discovered)
        self.assertIn("scripts/verify.sh", discovered)
        self.assertIn("run_sync_until_done.sh", discovered)
        self.assertEqual(sorted(discovered), sorted(expected))

        check_run = subprocess.run(
            ["bash", "-c", 'source "$1" && check_shell_scripts', "_", str(verify_sh)],
            cwd=REPO_ROOT,
            capture_output=True,
            check=False,
        )
        self.assertEqual(
            check_run.returncode,
            0,
            f"check_shell_scripts failed: {check_run.stderr.decode('utf-8', errors='replace')}",
        )

    def test_verify_sh_shell_check_fails_on_syntax_error_and_empty_directory(self):
        verify_sh = REPO_ROOT / "scripts" / "verify.sh"
        stitch_sh = REPO_ROOT / "scripts" / "stitch-context.sh"

        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            scripts_dir = tmp_root / "scripts"
            scripts_dir.mkdir()
            shutil.copy2(stitch_sh, scripts_dir / "stitch-context.sh")
            (scripts_dir / "broken.sh").write_text(
                "#!/usr/bin/env bash\nif then\n",
                encoding="utf-8",
            )

            # Without .git (glob fallback path)
            glob_run = subprocess.run(
                ["bash", "-c", 'source "$1" && check_shell_scripts', "_", str(verify_sh)],
                cwd=tmp_root,
                capture_output=True,
                check=False,
            )
            self.assertNotEqual(
                glob_run.returncode,
                0,
                "Expected non-zero exit code for syntax error in scripts/*.sh (glob fallback)",
            )

            # With .git (git ls-files path)
            subprocess.run(["git", "init", "-q"], cwd=tmp_root, check=True)
            subprocess.run(
                ["git", "add", "scripts/stitch-context.sh", "scripts/broken.sh"],
                cwd=tmp_root,
                check=True,
            )
            git_run = subprocess.run(
                ["bash", "-c", 'source "$1" && check_shell_scripts', "_", str(verify_sh)],
                cwd=tmp_root,
                capture_output=True,
                check=False,
            )
            self.assertNotEqual(
                git_run.returncode,
                0,
                "Expected non-zero exit code for syntax error in tracked scripts/*.sh",
            )

        with tempfile.TemporaryDirectory() as empty_tmp:
            empty_run = subprocess.run(
                ["bash", "-c", 'source "$1" && check_shell_scripts', "_", str(verify_sh)],
                cwd=empty_tmp,
                capture_output=True,
                check=False,
            )
            self.assertNotEqual(
                empty_run.returncode,
                0,
                "Expected non-zero exit code when no shell scripts are discovered",
            )


if __name__ == "__main__":
    unittest.main()
