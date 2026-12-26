#!/usr/bin/env python3
"""Standard-library JSON localization helper for Zotero Sync.

Supports English ("en", default) and Brazilian Portuguese ("pt-BR", also accepting "pt").
Language precedence: explicit CLI --lang > ZOTERO_LANG env var > "en".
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

_EXPLICIT_LANG: str | None = None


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
) -> str:
    """Resolve active language from CLI flag, then ZOTERO_LANG, defaulting to 'en'."""
    if cli_lang is not None and str(cli_lang).strip():
        return normalize_lang(cli_lang)
    environ = os.environ if env is None else env
    env_lang = environ.get("ZOTERO_LANG")
    if env_lang is not None and str(env_lang).strip():
        return normalize_lang(env_lang)
    return DEFAULT_LANG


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
