#!/usr/bin/env python3
"""Audit where Zotero attachments likely consume storage space.

Scope:
- Reads the library via the Zotero API.
- Classifies attachments by `linkMode`.
- Estimates consumed space from the known local copy under `~/Zotero/storage`
  or the absolute `linked_file` path when available.
- Reads local Zotero Desktop preferences to identify the configured file sync
  backend (`webdav`, `zotero`, etc.).
- Highlights the largest imported attachments under the configured backend.

Notes:
- `imported_file` and `imported_url` are Zotero-managed attachments.
- When Zotero Desktop is configured for `webdav`, they primarily count against
  the WebDAV backend rather than zotero.org storage quota.
- `linked_file` and `linked_url` are local/external references and are excluded
  from the Zotero-managed attachment total.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections.abc import Iterable, Sequence

import zotero_i18n as i18n
import zotero_sync_webdav as zsync

REMOTE_STORAGE_LINK_MODES = {"imported_file", "imported_url"}


def parse_pref_value(line: str) -> str | None:
    match = re.match(r'user_pref\("[^"]+",\s*(.+)\);$', line.strip())
    if not match:
        return None
    raw = match.group(1).strip()
    if raw.startswith('"') and raw.endswith('"'):
        return raw[1:-1]
    if raw in {'true', 'false'}:
        return raw
    return raw


def get_desktop_storage_settings() -> dict:
    profile_dir = zsync.resolve_zotero_profile_dir()
    prefs_path = profile_dir / 'prefs.js' if profile_dir else None
    settings = {
        'profile_dir': str(profile_dir) if profile_dir else '',
        'prefs_path': str(prefs_path) if prefs_path else '',
        'protocol': 'unknown',
        'url': '',
        'username': '',
        'verified': '',
    }
    if not prefs_path or not prefs_path.exists():
        return settings

    by_key = {}
    for line in prefs_path.read_text(encoding='utf-8', errors='replace').splitlines():
        if 'extensions.zotero.sync.storage.' not in line:
            continue
        m = re.match(r'user_pref\("([^"]+)",', line.strip())
        if not m:
            continue
        key = m.group(1)
        value = parse_pref_value(line)
        if value is not None:
            by_key[key] = value
    settings['protocol'] = str(by_key.get('extensions.zotero.sync.storage.protocol') or 'unknown')
    settings['url'] = str(by_key.get('extensions.zotero.sync.storage.url') or '')
    settings['username'] = str(by_key.get('extensions.zotero.sync.storage.username') or '')
    settings['verified'] = str(by_key.get('extensions.zotero.sync.storage.verified') or '')
    return settings


def managed_attachment_backend(link_mode: str, storage_settings: dict) -> str:
    if link_mode in {'linked_file', 'linked_url'}:
        return 'linked'
    if link_mode not in REMOTE_STORAGE_LINK_MODES:
        return 'other'
    protocol = (storage_settings.get('protocol') or 'unknown').lower()
    if protocol == 'webdav':
        return 'webdav'
    if protocol in {'zotero', 'zotero.org'}:
        return 'zotero'
    return f'managed:{protocol}'


def human_size(num_bytes: int | None) -> str:
    """Format byte counts into a short human-readable string."""
    if num_bytes is None:
        return i18n.t("audit.unknown_size")
    value = float(num_bytes)
    units = ["B", "KB", "MB", "GB", "TB"]
    for unit in units:
        if value < 1024 or unit == units[-1]:
            if unit == "B":
                return f"{int(value)} {unit}"
            return f"{value:.1f} {unit}"
        value /= 1024
    return f"{num_bytes} B"


def attachment_link_mode(item: dict) -> str:
    """Return the normalized linkMode of an attachment."""
    return str(item.get("data", {}).get("linkMode") or "").strip().lower()


def counts_toward_remote_storage(item: dict) -> bool:
    """Return whether the attachment likely counts toward remote Zotero storage."""
    return attachment_link_mode(item) in REMOTE_STORAGE_LINK_MODES


def resolve_attachment_local_path(item: dict) -> str | None:
    """Resolve the local path of an attachment within allowed directories, if it exists."""
    data = item.get("data", {})
    raw_path = str(data.get("path") or "").strip()
    path = zsync.get_attachment_file_path(item)
    if path:
        return path
    if raw_path:
        return None

    key = item.get("key") or data.get("key")
    if key and zsync.attachment_is_pdf(item):
        key_dir = zsync.resolve_local_storage_key_dir(key)
        if not key_dir:
            return None
        latest = zsync.get_latest_pdf_path(key_dir)
        return zsync.resolve_confined_path(key_dir, latest) if latest else None
    return None


def build_attachment_audit_row(item: dict, parent_items_by_key: dict[str, dict], storage_settings: dict) -> dict:
    """Build an auditable row for a single attachment."""
    data = item.get("data", {})
    key = item.get("key") or data.get("key") or ""
    parent_key = data.get("parentItem") or ""
    parent_data = (parent_items_by_key.get(parent_key) or {}).get("data", {})
    link_mode = attachment_link_mode(item)

    local_path = resolve_attachment_local_path(item)
    local_exists = bool(local_path and os.path.exists(local_path))
    size_bytes = os.path.getsize(local_path) if local_exists else None

    return {
        "key": key,
        "link_mode": link_mode,
        "managed_backend": managed_attachment_backend(link_mode, storage_settings),
        "content_type": str(data.get("contentType") or ""),
        "filename": zsync.get_filename_from_item(item),
        "title": str(data.get("title") or ""),
        "parent_key": parent_key,
        "parent_title": str(parent_data.get("title") or ""),
        "collections": list(parent_data.get("collections") or data.get("collections") or []),
        "local_path": local_path,
        "local_exists": local_exists,
        "size_bytes": size_bytes,
        "counts_toward_remote_storage": counts_toward_remote_storage(item),
    }


def summarize_rows(rows: Iterable[dict], storage_settings: dict) -> dict:
    """Summarize the attachment inventory by linkMode and configured backend."""
    rows = list(rows)
    managed_backend_name = managed_attachment_backend("imported_file", storage_settings)
    summary = {
        "attachment_total": len(rows),
        "desktop_storage_settings": storage_settings,
        "managed_backend_name": managed_backend_name,
        "managed_backend_total_bytes": 0,
        "managed_backend_known_size_count": 0,
        "managed_backend_missing_local_count": 0,
        "mode_breakdown": {},
        "backend_breakdown": {},
    }

    for row in rows:
        mode = row["link_mode"] or "<vazio>"
        backend = row["managed_backend"] or "unknown"

        mode_bucket = summary["mode_breakdown"].setdefault(
            mode,
            {
                "count": 0,
                "known_size_count": 0,
                "missing_local_count": 0,
                "total_size_bytes": 0,
                "managed_backend": backend,
            },
        )
        mode_bucket["count"] += 1

        backend_bucket = summary["backend_breakdown"].setdefault(
            backend,
            {
                "count": 0,
                "known_size_count": 0,
                "missing_local_count": 0,
                "total_size_bytes": 0,
            },
        )
        backend_bucket["count"] += 1

        if row["size_bytes"] is not None:
            mode_bucket["known_size_count"] += 1
            mode_bucket["total_size_bytes"] += row["size_bytes"]
            backend_bucket["known_size_count"] += 1
            backend_bucket["total_size_bytes"] += row["size_bytes"]
        else:
            mode_bucket["missing_local_count"] += 1
            backend_bucket["missing_local_count"] += 1

        if row["counts_toward_remote_storage"]:
            if row["size_bytes"] is not None:
                summary["managed_backend_total_bytes"] += row["size_bytes"]
                summary["managed_backend_known_size_count"] += 1
            else:
                summary["managed_backend_missing_local_count"] += 1

    return summary


def top_managed_rows(rows: Iterable[dict], limit: int) -> list[dict]:
    """Return the largest Zotero-managed attachments."""
    eligible = [row for row in rows if row["counts_toward_remote_storage"] and row["size_bytes"] is not None]
    eligible.sort(key=lambda row: row["size_bytes"], reverse=True)
    return eligible[:limit]


def print_human_report(summary: dict, rows: list[dict], top_limit: int) -> None:
    """Print a human-readable terminal report."""
    settings = summary["desktop_storage_settings"]
    url_suffix = f" ({settings['url']})" if settings.get("url") else ""
    print(i18n.t("audit.report.title"))
    print(i18n.t("audit.report.total_attachments", count=summary["attachment_total"]))
    print(
        i18n.t(
            "audit.report.desktop_backend",
            protocol=settings["protocol"],
            url_suffix=url_suffix,
        )
    )
    print(
        i18n.t(
            "audit.report.imported_estimated",
            backend=summary["managed_backend_name"],
            size=human_size(summary["managed_backend_total_bytes"]),
        )
    )
    print(
        i18n.t(
            "audit.report.imported_known",
            count=summary["managed_backend_known_size_count"],
        )
    )
    print(
        i18n.t(
            "audit.report.imported_missing",
            count=summary["managed_backend_missing_local_count"],
        )
    )
    print()
    print(i18n.t("audit.link_mode.header"))
    for mode, bucket in sorted(summary["mode_breakdown"].items()):
        display_mode = i18n.t("audit.empty_mode") if mode == "<vazio>" else mode
        print(
            i18n.t(
                "audit.link_mode.row",
                mode=display_mode,
                count=bucket["count"],
                backend=bucket["managed_backend"],
                known=bucket["known_size_count"],
                missing=bucket["missing_local_count"],
                total=human_size(bucket["total_size_bytes"]),
            )
        )

    print()
    print(i18n.t("audit.backend.header"))
    for backend, bucket in sorted(summary["backend_breakdown"].items()):
        print(
            i18n.t(
                "audit.backend.row",
                backend=backend,
                count=bucket["count"],
                known=bucket["known_size_count"],
                missing=bucket["missing_local_count"],
                total=human_size(bucket["total_size_bytes"]),
            )
        )

    top_rows = top_managed_rows(rows, top_limit)
    if not top_rows:
        print()
        print(i18n.t("audit.no_managed_attachments"))
        return

    print()
    print(i18n.t("audit.top.header", count=len(top_rows)))
    for row in top_rows:
        label = row["parent_title"] or row["title"] or row["filename"] or row["key"]
        print(
            i18n.t(
                "audit.top.row",
                size=human_size(row["size_bytes"]),
                key=row["key"],
                mode=row["link_mode"],
                backend=row["managed_backend"],
                filename=row["filename"] or i18n.t("audit.unnamed"),
                parent=label,
            )
        )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=i18n.t("audit.cli.description")
    )
    parser.add_argument(
        "--lang",
        type=i18n.validate_lang_arg,
        default=None,
        metavar="LANG",
        help=i18n.t("audit.cli.help.lang"),
    )
    parser.add_argument("--top", type=int, default=25, help=i18n.t("audit.cli.help.top"))
    parser.add_argument("--json", action="store_true", help=i18n.t("audit.cli.help.json"))
    return parser


def main(argv: Sequence[str] | None = None) -> None:
    raw_argv = list(sys.argv[1:]) if argv is None else list(argv)
    previous_lang = i18n.get_explicit_lang()
    pre_lang = i18n.extract_lang_from_argv(raw_argv)
    if pre_lang is not None:
        i18n.set_lang(pre_lang)
    try:
        parser = build_parser()
        args = parser.parse_args(raw_argv)
        if args.lang is not None:
            i18n.set_lang(args.lang)

        storage_settings = get_desktop_storage_settings()
        zot = zsync.connect_zotero_client(require_target=False)
        stats: dict = {}
        attachments, _, _ = zsync.collect_all_attachments(zot, stats, read_only=True, include_indexes=False)
        parents = zsync.build_item_by_key(
            zsync.collect_all_bibliographic_items(zot, stats, refresh=False, read_only=True)
        )
        rows = [build_attachment_audit_row(item, parents, storage_settings) for item in attachments]
        summary = summarize_rows(rows, storage_settings)

        if args.json:
            payload = {
                "summary": summary,
                "top_managed_attachments": top_managed_rows(rows, args.top),
            }
            print(json.dumps(payload, ensure_ascii=False, indent=2))
            return

        print_human_report(summary, rows, args.top)
    finally:
        i18n.set_lang(previous_lang)


if __name__ == "__main__":
    main()
