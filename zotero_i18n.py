#!/usr/bin/env python3
"""Standard-library JSON localization helper for Zotero Sync.

Supports English ("en", default) and Brazilian Portuguese ("pt-BR", also accepting "pt").
Language precedence: explicit CLI --lang > shell ZOTERO_LANG > ZOTERO_ENV_FILE
> ~/.config/zotero_sync_webdav/zotero_sync.env > ./.env > "en".
"""

from __future__ import annotations

import argparse
import functools
import json
import os
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

DEFAULT_LANG = "en"
SUPPORTED_LANGS = ("en", "pt-BR")
LOCALE_DIR = Path(__file__).resolve().parent / "locales"
CONFIG_ENV_RELATIVE_PATH = Path(".config") / "zotero_sync_webdav" / "zotero_sync.env"

_EXPLICIT_LANG: str | None = None


def _unescape_env_value(raw_value: str) -> str:
    """Strip optional outer quotes from a simple .env value."""
    value = raw_value.strip()
    if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
        inner = value[1:-1]
        out: list[str] = []
        i = 0
        n = len(inner)
        while i < n:
            ch = inner[i]
            if ch == "\\" and i + 1 < n and inner[i + 1] in ("\\", '"', "$", "`"):
                out.append(inner[i + 1])
                i += 2
            else:
                out.append(ch)
                i += 1
        return "".join(out)
    if len(value) >= 2 and value[0] == "'" and value[-1] == "'":
        return value[1:-1]
    return value


def _read_lang_from_env_file(path: Path) -> str | None:
    """Read ZOTERO_LANG from a single .env file without mutating os.environ."""
    try:
        if not path.is_file():
            return None
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return None

    found: str | None = None
    for raw_line in lines:
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        if key.startswith("export "):
            key = key[7:].strip()
        if key == "ZOTERO_LANG":
            found = _unescape_env_value(value).strip()
    return found or None


def resolve_lang_from_env_files(
    *,
    env: Mapping[str, str] | None = None,
    home_dir: os.PathLike[str] | str | None = None,
    cwd: os.PathLike[str] | str | None = None,
) -> str | None:
    """Resolve ZOTERO_LANG from config env files without mutating os.environ.

    Checked in deterministic order:
    1. ZOTERO_ENV_FILE (if set in env / os.environ)
    2. ~/.config/zotero_sync_webdav/zotero_sync.env
    3. ./.env
    """
    environ = os.environ if env is None else env
    candidates: list[Path] = []

    explicit_env_raw = str(environ.get("ZOTERO_ENV_FILE", "") or "").strip()
    if explicit_env_raw:
        try:
            candidates.append(Path(explicit_env_raw).expanduser())
        except (OSError, RuntimeError):
            pass

    try:
        resolved_home = Path(home_dir) if home_dir is not None else Path.home()
        candidates.append(resolved_home / CONFIG_ENV_RELATIVE_PATH)
    except (OSError, RuntimeError):
        pass

    try:
        resolved_cwd = Path(cwd) if cwd is not None else Path.cwd()
        candidates.append(resolved_cwd / ".env")
    except (OSError, RuntimeError):
        pass

    for candidate in candidates:
        raw_lang = _read_lang_from_env_file(candidate)
        if raw_lang:
            return normalize_lang(raw_lang)
    return None


def normalize_lang(value: str | None, *, strict: bool = False) -> str:
    """Normalize a language code to 'en' or 'pt-BR'.

    Accepts 'en', 'pt', 'pt-BR', and 'pt_BR' case-insensitively.
    When strict=True, raises ValueError on unrecognized values.
    """
    if value is None:
        return DEFAULT_LANG
    cleaned = str(value).strip().lower().replace("_", "-")
    if not cleaned:
        return DEFAULT_LANG
    if cleaned in ("en", "en-us", "en-gb"):
        return "en"
    if cleaned in ("pt", "pt-br", "pt-pt"):
        return "pt-BR"
    if strict:
        raise ValueError(
            f"Unsupported language '{value}'. Supported values: en, pt, pt-BR."
        )
    return DEFAULT_LANG


def validate_lang_arg(value: str) -> str:
    """Argparse type validator for --lang."""
    try:
        return normalize_lang(value, strict=True)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def resolve_lang(
    cli_lang: str | None = None,
    env: Mapping[str, str] | None = None,
    *,
    include_env_files: bool = False,
    home_dir: os.PathLike[str] | str | None = None,
    cwd: os.PathLike[str] | str | None = None,
) -> str:
    """Resolve active language from CLI flag, shell ZOTERO_LANG, optional env files, or 'en'."""
    if cli_lang is not None and str(cli_lang).strip():
        return normalize_lang(cli_lang)
    environ = os.environ if env is None else env
    env_lang = environ.get("ZOTERO_LANG")
    if env_lang is not None and str(env_lang).strip():
        return normalize_lang(env_lang)
    if include_env_files:
        file_lang = resolve_lang_from_env_files(
            env=environ,
            home_dir=home_dir,
            cwd=cwd,
        )
        if file_lang is not None:
            return file_lang
    return DEFAULT_LANG


def resolve_cli_lang(
    argv: Sequence[str] | None = None,
    *,
    env: Mapping[str, str] | None = None,
    home_dir: os.PathLike[str] | str | None = None,
    cwd: os.PathLike[str] | str | None = None,
) -> str:
    """Resolve language for a CLI invocation before argument parsing.

    Precedence:
    --lang > shell ZOTERO_LANG > ZOTERO_ENV_FILE > ~/.config/zotero_sync_webdav/zotero_sync.env > ./.env > 'en'.
    """
    cli_lang = extract_lang_from_argv(argv)
    return resolve_lang(
        cli_lang,
        env=env,
        include_env_files=True,
        home_dir=home_dir,
        cwd=cwd,
    )


def set_lang(lang: str | None) -> str:
    """Set an explicit active language override (or None to clear override)."""
    global _EXPLICIT_LANG
    if lang is None:
        _EXPLICIT_LANG = None
        return get_lang()
    _EXPLICIT_LANG = normalize_lang(lang)
    return _EXPLICIT_LANG


def get_explicit_lang() -> str | None:
    """Return the explicit language override if set, otherwise None."""
    return _EXPLICIT_LANG


def get_lang() -> str:
    """Return the currently active language ('en' or 'pt-BR')."""
    if _EXPLICIT_LANG is not None:
        return _EXPLICIT_LANG
    return resolve_lang()


def extract_lang_from_argv(argv: Sequence[str] | None) -> str | None:
    """Pre-scan CLI argv for --lang <value> or --lang=<value> before argparse runs."""
    if not argv:
        return None
    tokens = list(argv)
    found: str | None = None
    idx = 0
    while idx < len(tokens):
        token = tokens[idx]
        if token == "--":
            break
        if token == "--lang" and idx + 1 < len(tokens):
            found = tokens[idx + 1]
            idx += 2
            continue
        if token.startswith("--lang="):
            found = token.split("=", 1)[1]
        idx += 1
    if found is None:
        return None
    try:
        return normalize_lang(found, strict=True)
    except ValueError:
        return None


@functools.lru_cache(maxsize=8)
def load_catalog(lang: str) -> dict[str, str]:
    """Load and cache the JSON message catalog for the given language."""
    normalized = normalize_lang(lang)
    path = LOCALE_DIR / f"{normalized}.json"
    if not path.is_file():
        path = LOCALE_DIR / f"{DEFAULT_LANG}.json"
    if not path.is_file():
        return {}
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        return {}
    return {str(k): str(v) for k, v in data.items()}


def clear_catalog_cache() -> None:
    """Clear the cached locale catalogs."""
    load_catalog.cache_clear()


def t(key: str, /, *, lang: str | None = None, **kwargs: Any) -> str:
    """Translate a message key using the active (or specified) locale with English fallback."""
    active = normalize_lang(lang) if lang is not None else get_lang()
    catalog = load_catalog(active)
    template = catalog.get(key)
    if template is None and active != DEFAULT_LANG:
        template = load_catalog(DEFAULT_LANG).get(key)
    if template is None:
        template = key
    if kwargs:
        return template.format(**kwargs)
    return template


def tn(
    one_key: str,
    many_key: str,
    count: int,
    /,
    *,
    lang: str | None = None,
    **kwargs: Any,
) -> str:
    """Translate a singular or plural message key selected by count."""
    key = one_key if count == 1 else many_key
    params = {"count": count, **kwargs}
    return t(key, lang=lang, **params)
