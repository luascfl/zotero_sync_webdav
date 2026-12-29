"""Sincronizador bidirecional assistido entre uma pasta de PDFs no drive montado,
a biblioteca Zotero via API e o storage local em ~/Zotero/storage.

Workflow real deste script:
1. Lê configuração e resolve a pasta alvo montada no sistema de arquivos.
2. Consulta a API do Zotero para descobrir quais anexos já existem e qual chave cada
   nome conhecido aponta no servidor.
3. Indexa o storage local do Zotero em ~/Zotero/storage por hash SHA-256.
   Essa cópia local não é só cache. Ela é a âncora operacional do fluxo:
   - permite comparar conteúdo sem depender apenas do nome,
   - permite detectar renomeações entre drive e Zotero,
   - permite reconstruir a cópia local quando o Zotero conhece o anexo mas o storage
     local ainda não tem o PDF correspondente.
4. Varre os PDFs da pasta montada no drive.
5. Para cada PDF do drive, decide entre cinco caminhos:
   - caso 1: mesmo nome e mesmo conteúdo, então já está sincronizado;
   - caso 2: mesmo nome e conteúdo diferente, então o drive passou a ser a versão
     mais recente e a cópia local do Zotero é atualizada;
   - caso 3: mesmo conteúdo e nomes diferentes, então o nome canônico por metadados
     do item pai vence. Quando não há metadados suficientes, usa-se mtime como
     fallback conservador;
   - caso 4: o arquivo existe no drive, mas não existe no Zotero, então ele é enviado
     ao Zotero, anexado a um pai bibliográfico único quando possível, renomeado pelo
     padrão canônico e também copiado para ~/Zotero/storage;
   - caso 5: o Zotero conhece o anexo, mas a cópia local em ~/Zotero/storage está
     ausente, então a cópia local é recriada a partir do drive.
6. Após a varredura do drive, reconcilia Zotero -> drive: anexos PDF que existem
   no Zotero e não têm correspondente no drive são materializados no drive a partir
   da cópia local ou, se ela faltar, baixados da API do Zotero primeiro.

Regras operacionais definidas pelo usuário para conflitos:
- presença é bidirecional: drive sem Zotero deve ir para o Zotero; Zotero sem drive
  deve ser materializado no drive automaticamente;
- anexos PDF com item bibliográfico pai devem usar o padrão
  "título - sobrenome ano.pdf" no Zotero, no drive e no storage local;
- marcadores de cópia como "Cópia de", "Copy of" e "(1)" não podem vencer como nome
  canônico;
- em hash_match sem metadados bibliográficos suficientes, o lado com mtime mais
  recente vira a fonte de verdade temporária para o título.

Limites atuais importantes:
- a reconciliação bidirecional cobre nomes, hashes, cópia local e materialização de
  PDFs do Zotero para o drive;
- mounts FUSE/rclone podem listar arquivos mas travar na leitura do conteúdo, então o
  script faz probes e usa timeouts para distinguir lentidão de mount quebrado.
"""

from __future__ import annotations

import copy
import argparse
import atexit
import configparser
import getpass
import hashlib
import heapq
import math
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Sequence
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass
from difflib import SequenceMatcher
from operator import itemgetter
import io
import json
import logging
import os
import re
import secrets
import shlex
import shutil
import signal
import stat
import tempfile
import threading
import subprocess
import sys
import time
import unicodedata
import urllib.error
import urllib.request
import zipfile
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path, PureWindowsPath
from typing import TYPE_CHECKING, Any, NoReturn
from urllib.parse import unquote, urlparse, urlsplit

import zotero_i18n as i18n

if TYPE_CHECKING:
    from pyzotero import zotero


def _handle_missing_dependency(package_name: str, exc: ModuleNotFoundError) -> NoReturn:
    """Report a missing Python dependency without an opaque traceback and exit with code 1."""
    print(
        i18n.t("common.missing_dependency", package=package_name),
        file=sys.stderr,
    )
    raise SystemExit(1) from exc


def _require_pyzotero() -> tuple[Any, Any]:
    """Importa pyzotero sob demanda, preservando compatibilidade com patches em globals()."""
    _zotero = globals().get("zotero")
    _zotero_errors = globals().get("zotero_errors")
    if _zotero is not None and _zotero_errors is not None:
        return _zotero, _zotero_errors
    try:
        from pyzotero import zotero as imported_zotero, zotero_errors as imported_zotero_errors
    except ModuleNotFoundError as exc:
        _handle_missing_dependency("pyzotero", exc)
    if _zotero is None:
        globals()["zotero"] = imported_zotero
        _zotero = imported_zotero
    if _zotero_errors is None:
        globals()["zotero_errors"] = imported_zotero_errors
        _zotero_errors = imported_zotero_errors
    return _zotero, _zotero_errors


def _require_tqdm() -> Any:
    """Importa tqdm sob demanda, preservando compatibilidade com patches em globals()."""
    _tqdm = globals().get("tqdm")
    if _tqdm is not None:
        return _tqdm
    try:
        from tqdm import tqdm as imported_tqdm
    except ModuleNotFoundError as exc:
        _handle_missing_dependency("tqdm", exc)
    globals()["tqdm"] = imported_tqdm
    return imported_tqdm


def __getattr__(name: str) -> Any:
    if name in ("zotero", "zotero_errors"):
        _zotero, _zotero_errors = _require_pyzotero()
        return _zotero if name == "zotero" else _zotero_errors
    if name == "tqdm":
        return _require_tqdm()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

SCRIPT_DIR = Path(__file__).resolve().parent

CONFIG_ENV_FILE = Path.home() / ".config" / "zotero_sync_webdav" / "zotero_sync.env"
PROJECT_ENV_FILE = SCRIPT_DIR / ".env"
env_file_from_env = os.environ.get("ZOTERO_ENV_FILE")


def _unescape_env_value(raw_value: str) -> str:
    """Remove aspas externas e desescapa valores de um arquivo .env."""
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


def _iter_env_file_items(env_file: Path) -> Iterator[tuple[str, str]]:
    """Itera pares (chave, valor) válidos de um arquivo .env em ordem de linha."""
    for raw_line in env_file.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        if key:
            yield key, _unescape_env_value(value)


def load_env_file(env_path: os.PathLike[str] | str, override: bool = False) -> None:
    """Carrega variáveis de ambiente a partir de um arquivo .env simples."""
    if not env_path:
        return
    env_file = Path(env_path)
    if not env_file.is_file():
        return
    try:
        for key, value in _iter_env_file_items(env_file):
            if override or key not in os.environ:
                os.environ[key] = value
    except OSError as exc:
        logging.warning("Failed to load variables from file %s: %s", env_file, exc)


def write_secret_env_file(
    env_path: os.PathLike[str] | str,
    content: str,
    *,
    restrict_parent_dir: bool = False,
) -> None:
    """Escreve um arquivo .env com credenciais de forma atômica e modo 0600."""
    target = Path(env_path)
    parent = target.parent
    parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if restrict_parent_dir:
        os.chmod(parent, 0o700)

    fd, tmp_path = tempfile.mkstemp(
        dir=str(parent),
        prefix=f".{target.name}.",
        suffix=".tmp",
    )
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, target)
        os.chmod(target, 0o600)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def _prompt_secret(prompt: str) -> str:
    """Lê um segredo sem eco em TTY interativo, com fallback limpo para stdin não-TTY."""
    if sys.stdin is not None and sys.stdin.isatty():
        return getpass.getpass(prompt)
    return input(prompt)


LIBRARY_ID = ""
LIBRARY_TYPE = "user"
API_KEY = ""
TARGET_FOLDER_RAW = ""
WEB_CACHE_GROUP_ID = ""
WEB_CACHE_BUDGET_BYTES = 270 * 1024 * 1024
# Intentional tail-fill slack: stop lazy candidate scanning once at most 1 MiB
# (~0.37% of the 270 MiB budget) remains, avoiding O(N) scans of older PDFs for
# a tiny tail file. Pass budget_slack_bytes=0 for exact tail-fill.
WEB_CACHE_BUDGET_SLACK_BYTES = 1 * 1024 * 1024
WEB_CACHE_BATCH_SIZE = 50
WEB_CACHE_CREATE_ITEMS_TIMEOUT_SECONDS = 60
WEB_CACHE_UPLOAD_WORKERS_DEFAULT = 4
WEB_CACHE_UPLOAD_WORKERS_MIN = 1
WEB_CACHE_UPLOAD_WORKERS_MAX = 8
WEB_CACHE_UPLOAD_WORKERS = WEB_CACHE_UPLOAD_WORKERS_DEFAULT
MATERIALIZE_DOWNLOAD_WORKERS_DEFAULT = 4
MATERIALIZE_DOWNLOAD_WORKERS_MIN = 1
MATERIALIZE_DOWNLOAD_WORKERS_MAX = 8
MATERIALIZE_DOWNLOAD_WORKERS = MATERIALIZE_DOWNLOAD_WORKERS_DEFAULT

ZOTERO_MOUNT_UNIT = ""

_config_loaded = False


def resolve_default_zotero_storage_dir(
    platform_name: str | None = None,
    home_dir: os.PathLike[str] | str | None = None,
) -> str:
    """Return the OS-standard default Zotero storage directory."""
    home = Path(home_dir).expanduser() if home_dir is not None else Path.home()
    # Zotero defaults to ~/Zotero/storage across Linux, macOS, and Windows.
    return str(home / "Zotero" / "storage")


def resolve_default_zotero_profile_root(
    platform_name: str | None = None,
    home_dir: os.PathLike[str] | str | None = None,
    env: dict[str, str] | None = None,
) -> Path:
    """Return the OS-standard default Zotero profile root directory."""
    plat = (platform_name or sys.platform).lower()
    home = Path(home_dir).expanduser() if home_dir is not None else Path.home()
    if plat == "darwin":
        return home / "Library" / "Application Support" / "Zotero"
    if plat.startswith("win"):
        env_map = env if env is not None else os.environ
        appdata = (env_map.get("APPDATA") or "").strip()
        if appdata:
            return Path(appdata) / "Zotero" / "Zotero"
        return home / "AppData" / "Roaming" / "Zotero" / "Zotero"
    return home / ".zotero" / "zotero"


def resolve_zotero_storage_dir(
    raw_override: str | None = None,
    *,
    platform_name: str | None = None,
    home_dir: os.PathLike[str] | str | None = None,
) -> str:
    """Resolve LOCAL_COPY_DIR honoring ZOTERO_STORAGE_DIR when set."""
    clean = (raw_override or "").strip()
    if clean:
        return os.path.expanduser(clean)
    return resolve_default_zotero_storage_dir(
        platform_name=platform_name,
        home_dir=home_dir,
    )


def resolve_zotero_profile_root(
    raw_override: str | None = None,
    *,
    platform_name: str | None = None,
    home_dir: os.PathLike[str] | str | None = None,
    env: dict[str, str] | None = None,
) -> Path:
    """Resolve ZOTERO_PROFILE_ROOT honoring the ZOTERO_PROFILE_ROOT env var when set."""
    clean = (raw_override or "").strip()
    if clean:
        return Path(os.path.expanduser(clean))
    return resolve_default_zotero_profile_root(
        platform_name=platform_name,
        home_dir=home_dir,
        env=env,
    )


def load_config() -> None:
    global LIBRARY_ID, LIBRARY_TYPE, API_KEY, TARGET_FOLDER_RAW, TARGET_FOLDER
    global LOCAL_COPY_DIR, ZOTERO_PROFILE_ROOT, ZOTERO_MOUNT_UNIT, ZOTERO_DESKTOP_BINARY
    global WEB_CACHE_GROUP_ID, WEB_CACHE_BUDGET_BYTES, WEB_CACHE_UPLOAD_WORKERS
    global MATERIALIZE_DOWNLOAD_WORKERS, _config_loaded
    if _config_loaded:
        return
    
    env_file_from_env = os.environ.get("ZOTERO_ENV_FILE")
    if env_file_from_env:
        load_env_file(env_file_from_env, override=True)
    else:
        load_env_file(CONFIG_ENV_FILE, override=True)
        load_env_file(PROJECT_ENV_FILE, override=False)

    LIBRARY_ID = os.environ.get("ZOTERO_LIBRARY_ID", "")
    LIBRARY_TYPE = os.environ.get("ZOTERO_LIBRARY_TYPE", "user")
    API_KEY = os.environ.get("ZOTERO_API_KEY", "")
    TARGET_FOLDER_RAW = os.environ.get("ZOTERO_SYNC_TARGET_FOLDER", "")
    TARGET_FOLDER = resolve_target_folder(TARGET_FOLDER_RAW)
    LOCAL_COPY_DIR = resolve_zotero_storage_dir(os.environ.get("ZOTERO_STORAGE_DIR"))
    ZOTERO_PROFILE_ROOT = resolve_zotero_profile_root(os.environ.get("ZOTERO_PROFILE_ROOT"))
    ZOTERO_MOUNT_UNIT = os.environ.get("ZOTERO_MOUNT_UNIT", "").replace("\r", "").replace("\n", "").strip()
    ZOTERO_DESKTOP_BINARY = resolve_zotero_desktop_binary(
        os.environ.get("ZOTERO_DESKTOP_BINARY"),
        shutil.which("zotero"),
    )
    WEB_CACHE_GROUP_ID = os.environ.get("ZOTERO_WEB_CACHE_GROUP_ID", "").strip()
    WEB_CACHE_BUDGET_BYTES = get_env_int(
        "ZOTERO_WEB_CACHE_BUDGET_MIB",
        270,
    ) * 1024 * 1024
    WEB_CACHE_UPLOAD_WORKERS = max(
        WEB_CACHE_UPLOAD_WORKERS_MIN,
        min(
            WEB_CACHE_UPLOAD_WORKERS_MAX,
            get_env_int("ZOTERO_WEB_CACHE_UPLOAD_WORKERS", WEB_CACHE_UPLOAD_WORKERS_DEFAULT),
        ),
    )
    MATERIALIZE_DOWNLOAD_WORKERS = max(
        MATERIALIZE_DOWNLOAD_WORKERS_MIN,
        min(
            MATERIALIZE_DOWNLOAD_WORKERS_MAX,
            get_env_int(
                "ZOTERO_MATERIALIZE_DOWNLOAD_WORKERS",
                MATERIALIZE_DOWNLOAD_WORKERS_DEFAULT,
            ),
        ),
    )
    if TARGET_FOLDER_RAW != TARGET_FOLDER:
        logging.info("Configured target folder: %s (original value: %s)", TARGET_FOLDER, TARGET_FOLDER_RAW)
    else:
        logging.info("Configured target folder: %s", TARGET_FOLDER)
    logging.info("Configured Zotero library: %s (%s)", LIBRARY_ID, LIBRARY_TYPE)

    _config_loaded = True

def check_environment_requirements(require_target: bool = True) -> None:
    """Valida a presença das variáveis de ambiente obrigatórias.

    `require_target=False` serve aos modos que só falam com a API, como o relatório de saúde
    da biblioteca no GitHub Actions, que não tem pasta de drive.
    """
    load_config()
    required = {"ZOTERO_LIBRARY_ID": LIBRARY_ID, "ZOTERO_API_KEY": API_KEY}
    if require_target:
        required["ZOTERO_SYNC_TARGET_FOLDER"] = TARGET_FOLDER_RAW
    missing_env = [name for name, value in required.items() if not value]

    if missing_env:
        raise RuntimeError(
            f"Set the required environment variables ({', '.join(missing_env)}). "
            "Use ~/.config/zotero_sync_webdav/zotero_sync.env, a .env file at the project root, "
            "ZOTERO_ENV_FILE, or export them before running."
        )

def resolve_target_folder(raw_path: str | None) -> str:
    """Resolve o caminho da pasta alvo, tentando decodificar espaços/percent-encoding."""
    if not raw_path:
        return ""
    expanded = os.path.expanduser(raw_path)
    candidates = [expanded]

    if "%" in expanded:
        decoded_uri = unquote(expanded)
        if decoded_uri not in candidates:
            candidates.append(decoded_uri)
        decoded_spaces = expanded.replace("%20", " ")
        if decoded_spaces not in candidates:
            candidates.append(decoded_spaces)

    for candidate in candidates:
        if os.path.isdir(candidate):
            return candidate
    return expanded
TARGET_FOLDER = resolve_target_folder(TARGET_FOLDER_RAW)


# Local Zotero attachment storage directory (override via ZOTERO_STORAGE_DIR).
# Required so sync can compare content hashes, restore missing local copies,
# and reconcile renames between the target folder and Zotero.
LOCAL_COPY_DIR = resolve_zotero_storage_dir(os.environ.get("ZOTERO_STORAGE_DIR"))

CACHE_DIR = os.path.join(os.path.expanduser("~"), ".cache", "zotero_sync_webdav")
CACHE_FILE = os.path.join(CACHE_DIR, "hash_cache.json")
CACHE_VERSION = 1

# Duplicatas removidas pelo sync vão para esta quarentena local, com um registro
# JSONL de auditoria, para que uma decisão errada possa ser desfeita.
QUARANTINE_DIR = os.path.join(CACHE_DIR, "quarantine")
DUPLICATE_ACTIONS_LOG = os.path.join(CACHE_DIR, "duplicate_actions.jsonl")
QUARANTINE_RETENTION_DAYS = 30

REVIEW_DUPLICATE_TAG = "zotero-sync: revisar duplicata"
REVIEW_TITLE_TAG = "zotero-sync: revisar titulo"
NO_OCR_TAG = "zotero-sync: sem ocr"
DRIVE_OCR_SHORTCUT_FOLDER_NAME = "OCR"
DRIVE_OCR_SHORTCUT_WORKERS = 4
DRIVE_OCR_SHORTCUT_STATE_VERSION = 1
DRIVE_OCR_SHORTCUT_STATE_FILE = os.path.join(CACHE_DIR, "drive_ocr_shortcuts_state.json")
TITLE_REVIEW_STATE_FILE = os.path.join(CACHE_DIR, "title_review_state.json")
PDF_TITLE_CACHE_FILE = os.path.join(CACHE_DIR, "pdf_title_cache.json")
PDF_TITLE_CACHE_VERSION = 2
OCR_STATUS_CACHE_FILE = os.path.join(CACHE_DIR, "ocr_status_cache.json")
OCR_STATUS_CACHE_VERSION = 1
NO_OCR_MIN_WORDS = 10
OCR_SCAN_WORKERS = 4
OCR_PDFTOTEXT_TIMEOUT_SECONDS = 5
SYNCED_PDF_LEDGER_FILE = os.path.join(CACHE_DIR, "synced_pdfs_ledger.json")
SYNCED_PDF_LEDGER_VERSION = 1
DRIVE_DELETE_MAX_PER_RUN = 20
DRIVE_DELETE_MAX_RATIO = 0.05
DRIVE_DELETE_LEDGER_MAX_AGE_DAYS = 14
LOCAL_UNINDEXED_RECENT_WINDOW_SECONDS = 24 * 3600
CATALOG_CARD_CACHE_FILE = os.path.join(CACHE_DIR, "catalog_card_cache.json")
CATALOG_CARD_CACHE_VERSION = 4
ZOTERO_COMMON_UPDATE_FIELDS = frozenset({
    "key",
    "version",
    "itemType",
    "creators",
    "collections",
    "tags",
    "relations",
    "title",
    "abstractNote",
    "date",
    "shortTitle",
    "language",
    "libraryCatalog",
    "callNumber",
    "rights",
    "extra",
    "url",
    "accessDate",
    "archive",
    "archiveLocation",
    "citationKey",
    "DOI",
})
ZOTERO_ITEM_TYPE_EXTRA_FIELDS = {
    "document": frozenset({"type", "publisher", "place"}),
    "book": frozenset({
        "series",
        "seriesNumber",
        "volume",
        "numberOfVolumes",
        "edition",
        "publisher",
        "place",
        "originalDate",
        "originalPublisher",
        "originalPlace",
        "format",
        "numPages",
        "ISBN",
        "ISSN",
    }),
    "thesis": frozenset({
        "thesisType",
        "university",
        "place",
        "series",
        "seriesNumber",
        "numPages",
        "ISBN",
        "ISSN",
    }),
    "journalArticle": frozenset({
        "publicationTitle",
        "publisher",
        "place",
        "volume",
        "issue",
        "section",
        "partNumber",
        "partTitle",
        "pages",
        "series",
        "seriesTitle",
        "seriesText",
        "journalAbbreviation",
        "PMID",
        "PMCID",
        "ISSN",
    }),
}
ZOTERO_READONLY_UPDATE_FIELDS = {"lastRead", "dateAdded", "dateModified", "library"}
PENDING_QUEUE_NOTIFICATION_SUMMARY = i18n.t("notify.summary.pending_queue")
COMPLETION_NOTIFICATION_SUMMARY = i18n.t("notify.summary.completed")
FAILURE_NOTIFICATION_SUMMARY = i18n.t("notify.summary.failed")
NOTIFICATION_URGENCY_BYTES = {
    "low": 0,
    "normal": 1,
    "critical": 2,
}

LOG_DIR = os.path.join(CACHE_DIR, "logs")
LOG_FILE_NAME = "zotero_sync_today.log"
SYNC_PROGRESS_NOTIFICATION_SUMMARY = i18n.t("notify.summary.progress")
PENDING_IMPORTS_LOG_FILE_NAME = "zotero_pending_imports_today.log"
PENDING_IMPORTS_LOG_DATE_FILE = os.path.join(LOG_DIR, ".last_pending_imports_log_date")
LOG_DATE_FILE = os.path.join(LOG_DIR, ".last_log_date")

SYNC_STATUS_FILE = os.path.join(CACHE_DIR, "sync_status.json")
SYNC_STATUS_SCHEMA_VERSION = 1
SYNC_STATUS_PROGRESS_INTERVAL = 5

WEB_CACHE_TAG = "zotero-sync:web-cache"
WEB_CACHE_SOURCE_EXTRA_PREFIX = "Zotero Sync Web Cache source attachment: "

HASH_CACHE: dict[str, dict] = {}
_DEFAULT_HASH_CACHE = HASH_CACHE
_HASH_CACHE_LOADED = False
_HASH_CACHE_DIRTY = False
_HASH_CACHE_ATEXIT_REGISTERED = False
# Processo que o sync iniciou apenas quando o Zotero Desktop estava fechado.
# Precisa existir também quando o Desktop já estava aberto: a importação decide
# se pede reconhecimento automático com base neste sentinela.
_HEADLESS_ZOTERO_PROC: subprocess.Popen | None = None

# Ativar logs detalhados no console
DEBUG_DETAILED = True
HASH_READ_TIMEOUT_SECONDS_DEFAULT = 30
CONTENT_PROBE_TIMEOUT_SECONDS_DEFAULT = 60
PYZOTERO_UPLOAD_TIMEOUT_SECONDS_DEFAULT = 900


def get_env_int(name: str, default: int) -> int:
    """Lê inteiro de ambiente com fallback seguro."""
    raw_value = os.environ.get(name, "").strip()
    if not raw_value:
        return default
    try:
        value = int(raw_value)
    except ValueError:
        logging.warning("Invalid value for %s=%r. Using %d.", name, raw_value, default)
        return default
    return max(0, value)

def get_env_bool(name: str, default: bool) -> bool:
    """Lê booleano de ambiente com fallback seguro."""
    raw_value = os.environ.get(name)
    if raw_value is None:
        return default
    normalized = raw_value.strip().lower()
    if normalized in {"1", "true", "yes", "on", "sim"}:
        return True
    if normalized in {"0", "false", "no", "off", "nao", "não"}:
        return False
    logging.warning("Invalid value for %s=%r. Using %s.", name, raw_value, default)
    return default


def resolve_desktop_recognizer_plugin_dir(
    script_dir: Path,
    shared_data_dir: Path | None = None,
    configured_dir: str | None = None,
) -> Path:
    """Resolve os assets do plugin tanto no checkout quanto na instalação do usuário."""
    shared_data_dir = shared_data_dir or Path.home() / ".local" / "share" / "zotero_sync_webdav"
    candidates = [
        Path(configured_dir).expanduser() if configured_dir else None,
        script_dir / "zotero_sync_recognizer",
        shared_data_dir / "zotero_sync_recognizer",
    ]
    for candidate in candidates:
        if candidate and candidate.is_dir():
            return candidate
    return script_dir / "zotero_sync_recognizer"


def stage_desktop_recognizer_assets(home_dir: Path | None = None) -> Path | None:
    """Instala os assets do plugin em local estável para uso pelos serviços systemd."""
    source = SCRIPT_DIR / "zotero_sync_recognizer"
    base_home = Path(home_dir) if home_dir is not None else Path.home()
    destination = base_home / ".local" / "share" / "zotero_sync_webdav" / "zotero_sync_recognizer"
    if not source.is_dir():
        return None
    if source.resolve() != destination.resolve():
        shutil.copytree(source, destination, dirs_exist_ok=True)
    return destination


def resolve_zotero_desktop_binary(
    configured_binary: str | None = None,
    path_binary: str | None = None,
    home_dir: Path | None = None,
) -> str:
    """Resolve o binário do Zotero também no PATH reduzido de serviços systemd."""
    clean_configured = (configured_binary or "").strip()
    if clean_configured:
        if home_dir is not None and (
            clean_configured == "~" or clean_configured.startswith(("~/", "~\\"))
        ):
            rel = clean_configured[2:]
            return str(Path(home_dir) / rel) if rel else str(Path(home_dir))
        return os.path.expanduser(clean_configured)
    clean_path = (path_binary or "").strip()
    if clean_path:
        return clean_path
    local_binary = (home_dir or Path.home()) / ".local" / "bin" / "zotero"
    return str(local_binary) if local_binary.is_file() else ""


def _resolve_bootstrap_zotero_binary(
    configured_binary: str | None,
    path_binary: str | None,
    *,
    home_dir: Path,
    which_fn=shutil.which,
) -> tuple[str | None, str | None]:
    """Resolve and validate the Zotero Desktop binary for bootstrap Step 1.

    Returns ``(resolved_path, error_detail)``. When ``resolved_path`` is truthy,
    the dependency is satisfied. Otherwise ``error_detail`` describes why an
    explicit or fallback candidate was rejected (or ``None`` if simply absent).
    """
    clean_configured = (configured_binary or "").strip()
    clean_path = (path_binary or "").strip()
    candidate = resolve_zotero_desktop_binary(
        clean_configured or None,
        clean_path or None,
        home_dir=home_dir,
    )
    if not candidate:
        return None, None
    if not clean_configured and clean_path:
        return clean_path, None

    which_resolved = which_fn(candidate)
    if which_resolved:
        return which_resolved, None

    has_path_sep = os.sep in candidate or (bool(os.altsep) and os.altsep in candidate)
    if has_path_sep:
        candidate_path = Path(candidate)
        if candidate_path.is_dir():
            return None, f"INVALID ({candidate} is a directory)"
        if candidate_path.is_file():
            if os.access(candidate_path, os.X_OK):
                return str(candidate_path), None
            return None, f"NOT EXECUTABLE ({candidate})"
    return None, f"NOT FOUND ({candidate})"




HASH_READ_TIMEOUT_SECONDS = get_env_int(
    "ZOTERO_HASH_TIMEOUT_SECONDS",
    HASH_READ_TIMEOUT_SECONDS_DEFAULT,
)
CONTENT_PROBE_TIMEOUT_SECONDS = get_env_int(
    "ZOTERO_CONTENT_PROBE_TIMEOUT_SECONDS",
    CONTENT_PROBE_TIMEOUT_SECONDS_DEFAULT,
)

# A quarentena de timeout expira e o limite cresce com o tamanho; ver hash_timeout_for_size().
HASH_TIMEOUT_QUARANTINE_MARK = "QUARANTINE_TIMEOUT"
HASH_QUARANTINE_TTL_HOURS = max(1, get_env_int("ZOTERO_HASH_QUARANTINE_TTL_HOURS", 6))
HASH_TIMEOUT_MAX_SECONDS = get_env_int("ZOTERO_HASH_TIMEOUT_MAX_SECONDS", 300)
HASH_MIN_THROUGHPUT_BYTES_PER_SECOND = 768 * 1024
HASH_TIMEOUT_BREAKER = 3
_HASH_RUN_STATE = {"timeouts": 0}

PYZOTERO_UPLOAD_TIMEOUT_SECONDS = get_env_int(
    "ZOTERO_UPLOAD_TIMEOUT_SECONDS",
    PYZOTERO_UPLOAD_TIMEOUT_SECONDS_DEFAULT,
)

ZOTERO_PROFILE_ROOT = resolve_zotero_profile_root(os.environ.get("ZOTERO_PROFILE_ROOT"))
ZOTERO_DESKTOP_BINARY = resolve_zotero_desktop_binary(
    os.environ.get("ZOTERO_DESKTOP_BINARY"),
    shutil.which("zotero"),
)
ZOTERO_DESKTOP_CONNECTOR_URL = os.environ.get(
    "ZOTERO_DESKTOP_CONNECTOR_URL",
    "http://127.0.0.1:23119",
).rstrip("/")
ZOTERO_DESKTOP_RECOGNIZER_PLUGIN_ID = "zotero-sync-recognizer@luascfl.github.io"
ZOTERO_DESKTOP_RECOGNIZER_PLUGIN_DIR = resolve_desktop_recognizer_plugin_dir(
    SCRIPT_DIR,
    configured_dir=os.environ.get("ZOTERO_DESKTOP_RECOGNIZER_PLUGIN_DIR"),
)
ZOTERO_DESKTOP_RECOGNIZER_PING_URL = (
    f"{ZOTERO_DESKTOP_CONNECTOR_URL}/zoteroSyncRecognize/ping"
)
ZOTERO_DESKTOP_RECOGNIZER_RECOGNIZE_URL = (
    f"{ZOTERO_DESKTOP_CONNECTOR_URL}/zoteroSyncRecognize/recognize"
)
ZOTERO_DESKTOP_RECOGNIZER_IMPORT_URL = (
    f"{ZOTERO_DESKTOP_CONNECTOR_URL}/zoteroSyncRecognize/import"
)
PLUGIN_AUTH_HEADER = "X-Zotero-Sync-Token"
PLUGIN_AUTH_TOKEN_FILE = (
    Path.home() / ".config" / "zotero_sync_webdav" / "plugin_auth_token"
)
ZOTERO_DESKTOP_RECOGNITION_ENABLED = get_env_bool(
    "ZOTERO_DESKTOP_RECOGNITION_ENABLED",
    True,
)
ZOTERO_DESKTOP_START_TIMEOUT_SECONDS = get_env_int(
    "ZOTERO_DESKTOP_START_TIMEOUT_SECONDS",
    45,
)
ZOTERO_DESKTOP_RECOGNIZE_TIMEOUT_SECONDS = get_env_int(
    "ZOTERO_DESKTOP_RECOGNIZE_TIMEOUT_SECONDS",
    900,
)


def resolve_pyzotero_upload_timeout(
    timeout_seconds: int | None = None,
) -> int | None:
    """Retorna o timeout de upload nativo do Pyzotero (0 significa sem limite -> None)."""
    effective = (
        PYZOTERO_UPLOAD_TIMEOUT_SECONDS
        if timeout_seconds is None
        else timeout_seconds
    )
    return effective if effective > 0 else None


def probe_pdf_content_read(
    path: str,
    timeout_seconds: int = CONTENT_PROBE_TIMEOUT_SECONDS,
    bytes_to_read: int = 65536,
) -> bool:
    """Testa leitura curta de conteúdo em subprocesso para detectar mount travado."""
    if not path:
        return False
    if timeout_seconds <= 0:
        logging.info("[PROBE] Content probe disabled for '%s'.", path)
        return True

    logging.info(
        "[PROBE] Testing initial read of %d bytes from '%s' (timeout=%ss).",
        bytes_to_read,
        path,
        timeout_seconds,
    )
    probe_code = (
        "import sys\n"
        "path = sys.argv[1]\n"
        "size = int(sys.argv[2])\n"
        "with open(path, 'rb') as handle:\n"
        "    handle.read(size)\n"
    )
    started_at = time.monotonic()
    process: subprocess.Popen[str] | None = None
    try:
        process = subprocess.Popen(
            [sys.executable, "-c", probe_code, path, str(bytes_to_read)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )
        while True:
            return_code = process.poll()
            if return_code is not None:
                break

            elapsed = time.monotonic() - started_at
            if elapsed >= timeout_seconds:
                process.kill()
                logging.error(
                    "[PROBE] Timeout after %.1fs reading '%s'. Child process pid=%s may be stuck on mount I/O; aborting sync.",
                    elapsed,
                    path,
                    process.pid,
                )
                return False

            time.sleep(0.2)

        _, stderr = process.communicate()
        if return_code != 0:
            logging.error(
                "[PROBE] Failed to read content from '%s' (rc=%s): %s",
                path,
                return_code,
                (stderr or "").strip(),
            )
            return False
    except OSError as exc:
        logging.error("[PROBE] Error running content probe for '%s': %s", path, exc)
        return False

    elapsed = time.monotonic() - started_at
    logging.info("[PROBE] Initial read OK for '%s' in %.1fs.", path, elapsed)
    return True


# --- Coded events, run_id, and unified log ---------------------------------------------
#
# Each relevant failure or pending condition has a stable code (ZSW-<AREA>-<NNN>) defined in
# ERROR_CATALOG. `log_event` writes a human-readable line to today's log and a structured line to
# events-YYYY-MM-DD.jsonl, both tagged with the sync run_id, and counts the event for the final
# summary, desktop notification, and exit code. Severities:
#   error   failure that makes the run fail and increments `Errors`;
#   pending unfinished item that will be retried; not an error, but the run is not clean;
#   warning expected or informational situation.

_ERROR_CATALOG_SEVERITIES: dict[str, str] = {
    "ZSW-HASH-001": "error",
    "ZSW-HASH-002": "pending",
    "ZSW-HASH-003": "pending",
    "ZSW-DESK-001": "error",
    "ZSW-SYS-001": "warning",
    "ZSW-SYS-002": "error",
    "ZSW-SYS-003": "warning",
    "ZSW-FOLD-001": "pending",
    "ZSW-FOLD-003": "error",
    "ZSW-COLL-001": "pending",
    "ZSW-COLL-002": "pending",
    "ZSW-DEL-001": "pending",
    "ZSW-OCR-001": "error",
}


class _LocalizedErrorCatalog(Mapping[str, dict[str, str]]):
    """Mapping view over ERROR_CATALOG backed by the active JSON locale catalog."""

    def __getitem__(self, code: str) -> dict[str, str]:
        severity = _ERROR_CATALOG_SEVERITIES[code]
        return {
            "severity": severity,
            "title": i18n.t(f"error.{code}.title"),
            "cause": i18n.t(f"error.{code}.cause"),
            "action": i18n.t(f"error.{code}.action"),
        }

    def __iter__(self):
        return iter(_ERROR_CATALOG_SEVERITIES)

    def __len__(self) -> int:
        return len(_ERROR_CATALOG_SEVERITIES)


ERROR_CATALOG: Mapping[str, dict[str, str]] = _LocalizedErrorCatalog()
_SEVERITY_LEVEL = {"error": logging.ERROR, "pending": logging.WARNING, "warning": logging.WARNING}
_SEVERITY_ORDER = {"error": 0, "pending": 1, "warning": 2}
LOG_RETENTION_DAYS = max(1, get_env_int("ZOTERO_LOG_RETENTION_DAYS", 14))
EVENTS_FILE_PREFIX = "events-"
HASH_TIMEOUT_ERROR_AFTER = 2  # falha do mesmo arquivo que vira erro; a primeira é pendência


class RunEvents:
    """Contagem dos eventos com código do run atual e identificador do run."""

    def __init__(self) -> None:
        self.reset()

    def reset(self) -> None:
        self.run_id = os.urandom(4).hex()
        self.counts: dict[str, int] = {}
        self.in_stats: dict[str, int] = {}
        self.by_severity: dict[tuple[str, str], int] = {}
        self.in_stats_by_severity: dict[tuple[str, str], int] = {}
        self._seen: set[tuple] = set()

    def record(self, code: str, subject: str | None = None, in_stats: bool = False,
               severity: str | None = None) -> bool:
        """Conta o evento. Com `subject`, o mesmo assunto conta uma vez por run."""
        severity = severity or ERROR_CATALOG[code]["severity"]
        if subject is not None:
            key = (code, subject)
            if key in self._seen:
                return False
            self._seen.add(key)
        self.counts[code] = self.counts.get(code, 0) + 1
        self.by_severity[(code, severity)] = self.by_severity.get((code, severity), 0) + 1
        if in_stats:
            self.in_stats[code] = self.in_stats.get(code, 0) + 1
            self.in_stats_by_severity[(code, severity)] = self.in_stats_by_severity.get((code, severity), 0) + 1
        return True

    def total(self, severity: str, only_uncounted: bool = False) -> int:
        """Eventos do run com a gravidade efetiva; `only_uncounted` desconta os já somados em stats."""
        total = 0
        for (code, sev), n in self.by_severity.items():
            if sev != severity:
                continue
            total += n
            if only_uncounted:
                total -= self.in_stats_by_severity.get((code, sev), 0)
        return total


RUN = RunEvents()


class _RunIdFilter(logging.Filter):
    """Põe o run_id em toda linha do log, inclusive de bibliotecas."""

    def filter(self, record: logging.LogRecord) -> bool:
        record.run_id = RUN.run_id
        return True


def events_file_path(day: str | None = None) -> str:
    return os.path.join(LOG_DIR, f"{EVENTS_FILE_PREFIX}{day or datetime.now().strftime('%Y-%m-%d')}.jsonl")


def log_event(
    code: str,
    message: str,
    *args,
    subject: str | None = None,
    in_stats: bool = False,
    **fields,
) -> None:
    """Registra um evento com código no log legível e no log estruturado.

    `subject` agrupa repetições do mesmo assunto (por exemplo um caminho) numa só ocorrência por
    run. `in_stats=True` avisa que o chamador já soma o evento em stats['errors'], para o fim do
    run não contá-lo duas vezes. Um código fora do catálogo é um erro de programação (KeyError).
    """
    entry = ERROR_CATALOG[code]
    severity = fields.pop("severity", None) or entry["severity"]
    if not RUN.record(code, subject, in_stats=in_stats, severity=severity):
        return
    text = message % args if args else message
    logging.log(_SEVERITY_LEVEL[severity], "[%s] %s", code, text)
    record = {
        "ts": datetime.now(UTC).isoformat(),
        "run_id": RUN.run_id,
        "level": logging.getLevelName(_SEVERITY_LEVEL[severity]),
        "severity": severity,
        "code": code,
        "area": code.split("-")[1].lower(),
        "message": text,
        **fields,
    }
    try:
        os.makedirs(LOG_DIR, exist_ok=True)
        with open(events_file_path(), "a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")
    except OSError as exc:
        logging.debug("[LOG] Could not write structured event: %s", exc)


def apply_run_events_to_stats(stats: dict) -> None:
    """Soma os eventos com código ao resultado do run, uma única vez por run."""
    if stats.get("_events_applied"):
        return
    stats["_events_applied"] = True
    coded_errors = RUN.total("error", only_uncounted=True)
    stats["coded_errors"] = coded_errors
    stats["errors"] = int(stats.get("errors", 0) or 0) + coded_errors
    stats["pending"] = RUN.total("pending")
    stats["event_counts"] = dict(RUN.counts)
    stats["run_id"] = RUN.run_id


def render_run_events_summary() -> str:
    """Render the final report block with coded events from the current run, ordered by severity."""
    if not RUN.counts:
        return ""
    lines = [i18n.t("events.summary_header", run_id=RUN.run_id)]
    for code in sorted(RUN.counts, key=lambda c: (_SEVERITY_ORDER[ERROR_CATALOG[c]["severity"]], c)):
        entry = ERROR_CATALOG[code]
        lines.append(f"- {code} x{RUN.counts[code]} [{entry['severity']}] {entry['title']}")
    lines.append(i18n.t("events.summary_footer"))
    return "\n".join(lines)


def purge_old_logs(retention_days: int = LOG_RETENTION_DAYS, today: datetime | None = None) -> int:
    """Apaga logs diários e arquivos de eventos mais antigos que a retenção."""
    if not os.path.isdir(LOG_DIR):
        return 0
    cutoff = (today or datetime.now()).date() - timedelta(days=retention_days)
    pattern = re.compile(rf"(?:zotero_sync_|{re.escape(EVENTS_FILE_PREFIX)})(\d{{4}}-\d{{2}}-\d{{2}})\.(?:log|jsonl)")
    removed = 0
    for name in os.listdir(LOG_DIR):
        match = pattern.fullmatch(name)
        if not match:
            continue
        try:
            day = datetime.strptime(match.group(1), "%Y-%m-%d").date()
        except ValueError:
            continue
        if day >= cutoff:
            continue
        try:
            os.remove(os.path.join(LOG_DIR, name))
            removed += 1
        except OSError as exc:
            logging.warning("[LOG] Could not expire '%s': %s", name, exc)
    return removed


def run_explain_mode(code: str | None) -> None:
    """Print the cause and action for an error code, or list the full catalog."""
    if not code:
        print(i18n.t("explain.catalog_header"))
        for known in sorted(ERROR_CATALOG, key=lambda c: (_SEVERITY_ORDER[ERROR_CATALOG[c]["severity"]], c)):
            entry = ERROR_CATALOG[known]
            print(f"{known}  [{entry['severity']}]  {entry['title']}")
        return
    entry = ERROR_CATALOG.get(code.upper())
    if not entry:
        print(i18n.t("explain.unknown_code", code=code))
        raise SystemExit(1)
    print(f"{code.upper()}  [{entry['severity']}]\n{entry['title']}\n")
    print(i18n.t("explain.cause_label", cause=entry["cause"]))
    print(i18n.t("explain.action_label", action=entry["action"]))


def run_events_mode(code: str | None, run: str | None, days: int, limit: int) -> None:
    """Query the structured event log by code, run ('latest'/'ultimo' for most recent), and window."""
    today = datetime.now().date()
    files = []
    for offset in range(max(1, days)):
        path = events_file_path((today - timedelta(days=offset)).strftime("%Y-%m-%d"))
        if os.path.exists(path):
            files.append(path)
    rows: list[dict] = []
    for path in reversed(files):  # oldest to newest
        with open(path, encoding="utf-8") as handle:
            for line in handle:
                try:
                    rows.append(json.loads(line))
                except ValueError:
                    continue
    if run and run.strip().lower() in ("latest", "ultimo") and rows:
        run = rows[-1]["run_id"]
    selected = [
        row for row in rows
        if (not code or row.get("code") == code.upper()) and (not run or row.get("run_id") == run)
    ]
    for row in selected[-limit:]:
        print(f"{row['ts'][:19]} {row['run_id']} {row['severity']:<7} {row['code']} {row['message']}")
    shown = min(len(selected), limit)
    footer = i18n.tn("events.footer_one", "events.footer_many", len(selected)) + (
        i18n.t("events.footer_run", run_id=run) if run else ""
    )
    print(footer + (i18n.t("events.footer_shown", shown=shown) if shown < len(selected) else ""))


def prepare_daily_log_file() -> str | None:
    """Ensure a single daily log file exists and return its path."""
    try:
        os.makedirs(LOG_DIR, exist_ok=True)
    except OSError as exc:
        print(i18n.t("log.prepare_dir_error", error=exc))
        return None

    today_str = datetime.now().strftime("%Y-%m-%d")
    needs_reset = True
    try:
        last_date = Path(LOG_DATE_FILE).read_text(encoding="utf-8").strip()
        if last_date == today_str and os.path.exists(os.path.join(LOG_DIR, LOG_FILE_NAME)):
            needs_reset = False
    except FileNotFoundError:
        pass
    except OSError:
        pass

    log_path = os.path.join(LOG_DIR, LOG_FILE_NAME)
    if needs_reset and os.path.exists(log_path):
        # Archive yesterday's log as zotero_sync_YYYY-MM-DD.log instead of overwriting;
        # purge_old_logs removes it after LOG_RETENTION_DAYS.
        try:
            previous_day = Path(LOG_DATE_FILE).read_text(encoding="utf-8").strip()
            datetime.strptime(previous_day, "%Y-%m-%d")
            os.replace(log_path, os.path.join(LOG_DIR, f"zotero_sync_{previous_day}.log"))
        except (OSError, ValueError):
            pass
    mode = "w" if needs_reset else "a"
    try:
        with open(log_path, mode, encoding="utf-8") as fh:
            if needs_reset:
                fh.write(i18n.t("log.daily_header", date=today_str))
            fh.write(i18n.t("log.run_started", timestamp=datetime.now().isoformat()))
        Path(LOG_DATE_FILE).write_text(today_str, encoding="utf-8")
    except OSError as exc:
        print(i18n.t("log.init_error", error=exc))
        return None

    return log_path


LOG_FILE_PATH: str | None = None
_RUNTIME_LOGGING_CONFIGURED = False

# Transporte HTTP gera dezenas de linhas por chamada; só entra com ZOTERO_HTTP_DEBUG=1.
NOISY_TRANSPORT_LOGGERS = ("httpcore", "httpx", "hpack")


def configure_transport_logging() -> None:
    level = logging.DEBUG if os.environ.get("ZOTERO_HTTP_DEBUG") == "1" else logging.WARNING
    for name in NOISY_TRANSPORT_LOGGERS:
        logging.getLogger(name).setLevel(level)


def configure_runtime_logging(enable_file_log: bool = True) -> str | None:
    """Configura logging de console e, opcionalmente, o arquivo de log diário em runtime."""
    global LOG_FILE_PATH, _RUNTIME_LOGGING_CONFIGURED

    log_path = prepare_daily_log_file() if enable_file_log else None
    LOG_FILE_PATH = log_path

    root_logger = logging.getLogger()
    if not root_logger.handlers:
        handlers: list[logging.Handler] = [logging.StreamHandler()]
        if log_path:
            try:
                file_handler = logging.FileHandler(log_path, encoding="utf-8")
                handlers.append(file_handler)
            except OSError as exc:
                print(i18n.t("log.file_handler_error", error=exc))
        for handler in handlers:
            handler.addFilter(_RunIdFilter())

        logging.basicConfig(
            level=logging.DEBUG if DEBUG_DETAILED else logging.INFO,
            format='%(asctime)s - %(levelname)s - %(run_id)s - %(message)s',
            handlers=handlers,
        )

    configure_transport_logging()
    _RUNTIME_LOGGING_CONFIGURED = True

    if enable_file_log:
        if log_path:
            logging.info("Daily log: %s", log_path)
        else:
            logging.info("Daily log unavailable (failed to create file).")
    return log_path


def send_desktop_notification_action(
    summary: str,
    body: str,
    icon: str,
    action_name: str,
    action_label: str,
    command: list[str],
    urgency: str | None = None,
) -> bool:
    """Envia uma notificação cujo clique executa o comando fornecido."""
    dunstify = shutil.which("dunstify")
    if not dunstify or not command:
        return False

    resolved_urgency = urgency if urgency in NOTIFICATION_URGENCY_BYTES else "normal"
    action_runner = """\
action="$("$1" -a "$2" -i "$3" -A "$4,$5" -u "$8" --block "$6" "$7" 2>/dev/null || true)"
if [ "$action" = "$4" ]; then
    shift 8
    exec "$@"
fi
"""
    try:
        subprocess.Popen(
            [
                "/bin/sh",
                "-c",
                action_runner,
                "zotero-notification-action",
                dunstify,
                "Zotero Sync",
                icon,
                action_name,
                action_label,
                summary,
                body,
                resolved_urgency,
                *command,
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        return True
    except OSError as exc:
        logging.warning("[NOTIFY] Failed to launch notification action: %s", exc)
        return False


def send_desktop_notification(
    summary: str,
    body: str,
    icon: str = "zotero",
    desktop_hint: str | None = None,
    urgency: str | None = None,
) -> bool:
    """Envia notificação por notify-send, com fallback para gdbus."""
    valid_urgency = urgency if urgency in NOTIFICATION_URGENCY_BYTES else None
    if shutil.which("notify-send"):
        cmd = ["notify-send", "-a", "Zotero Sync", "-i", icon]
        if valid_urgency:
            cmd.extend(["-u", valid_urgency])
        if desktop_hint:
            cmd.extend(["-h", f"string:desktop-entry:{desktop_hint}"])
        cmd.extend([summary, body])
        try:
            result = subprocess.run(cmd, check=False)
            if result.returncode == 0:
                return True
        except Exception as exc:
            logging.warning("[NOTIFY] Failed to send via notify-send: %s", exc)

    if shutil.which("gdbus"):
        hints = (
            f"{{'urgency': <byte {NOTIFICATION_URGENCY_BYTES[valid_urgency]}>}}"
            if valid_urgency
            else "{}"
        )
        cmd = [
            "gdbus",
            "call",
            "--session",
            "--dest",
            "org.freedesktop.Notifications",
            "--object-path",
            "/org/freedesktop/Notifications",
            "--method",
            "org.freedesktop.Notifications.Notify",
            "Zotero Sync",
            "0",
            icon,
            summary,
            body,
            "[]",
            hints,
            "5000",
        ]
        try:
            result = subprocess.run(cmd, check=False)
            if result.returncode == 0:
                return True
        except Exception as exc:
            logging.warning("[NOTIFY] Failed to send via gdbus: %s", exc)

    logging.debug("[NOTIFY] No notification backend available.")
    return False


def build_pending_queue_notification_body(pending_count: int) -> str:
    """Build desktop notification text when Zotero Desktop is closed."""
    if pending_count == 1:
        return i18n.t("notify.body.pending_queue_singular")
    return i18n.t("notify.body.pending_queue_plural", count=pending_count)


def build_first_open_sync_notification_body() -> str:
    """Build desktop notification text for the first sync triggered on opening Zotero."""
    return i18n.t("notify.body.first_open_sync")


def send_sync_progress_notification(body: str) -> None:
    """Send a sync progress desktop notification."""
    send_desktop_notification(i18n.t("notify.summary.progress"), body, icon="zotero")


def update_pending_import_queue_files(pending: list[str]) -> None:
    """Mantém fila pendente em log diário, sem sidecar txt."""
    pending_log = os.path.join(LOG_DIR, PENDING_IMPORTS_LOG_FILE_NAME)
    legacy_pending_file = os.path.join(LOG_DIR, "zotero_pending_imports.txt")
    try:
        os.makedirs(LOG_DIR, exist_ok=True)
        if os.path.exists(legacy_pending_file):
            os.remove(legacy_pending_file)
        if not pending:
            for path in (pending_log, PENDING_IMPORTS_LOG_DATE_FILE):
                if os.path.exists(path):
                    os.remove(path)
            return

        today = datetime.now().strftime("%Y-%m-%d")
        now = datetime.now()
        header_needed = True
        if os.path.exists(PENDING_IMPORTS_LOG_DATE_FILE):
            try:
                header_needed = Path(PENDING_IMPORTS_LOG_DATE_FILE).read_text(encoding="utf-8") != today
            except OSError:
                header_needed = True
        mode = "w" if header_needed else "a"
        with open(pending_log, mode, encoding="utf-8") as fh:
            if header_needed:
                fh.write(f"# Log diário da fila do Zotero fechado - {today}\n")
            fh.write(f"--- Fila atualizada: {now.isoformat()} ---\n")
            fh.write(f"Pendentes: {len(pending)}\n")
            for item in pending:
                fh.write(f"- {item}\n")
        Path(PENDING_IMPORTS_LOG_DATE_FILE).write_text(today, encoding="utf-8")
    except Exception as exc:
        logging.warning("[QUEUE] Error updating pending list: %s", exc)


def build_phase_progress(
    mode: str,
    *,
    completed: int | None = None,
    total: int | None = None,
    label: str | None = None,
    label_key: str | None = None,
    label_params: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Constrói metadados aditivos de progresso da fase atual para sync_status.json."""
    normalized_mode = "determinate" if mode == "determinate" else "indeterminate"
    payload: dict[str, Any] = {"mode": normalized_mode}
    if normalized_mode == "determinate":
        payload["completed"] = max(0, int(completed or 0))
        payload["total"] = max(0, int(total or 0))
    if label:
        payload["label"] = str(label)
    if label_key:
        payload["labelKey"] = str(label_key)
    if isinstance(label_params, dict) and label_params:
        payload["labelParams"] = dict(label_params)
    return payload


def should_publish_progress_update(
    completed: int,
    total: int,
    interval: int = SYNC_STATUS_PROGRESS_INTERVAL,
) -> bool:
    """Controla a frequência de publicação de progresso determinado (1º, intervalo, último)."""
    if total <= 0 or completed <= 0:
        return False
    effective_interval = max(1, int(interval or 1))
    return completed == 1 or completed >= total or (completed % effective_interval == 0)


def build_sync_status_snapshot(
    stats: dict,
    state: str,
    stage: str,
    completed_at: str | None = None,
    *,
    phase: str | None = None,
    phase_progress: dict | None = None,
    stage_key: str | None = None,
    stage_params: dict[str, Any] | None = None,
) -> dict:
    """Constrói o contrato local consumido pelo painel da extensão Zotero."""
    total = int(stats.get("folder_total_pdfs", 0) or 0)
    processed = int(stats.get("processed", 0) or 0)
    review_count = max(
        int(stats.get("review_tags_applied", 0) or 0),
        int(stats.get("auto_duplicate_cleanup_skipped", 0) or 0),
    )
    title_review_count = max(
        int(stats.get("title_review_tags_applied", 0) or 0),
        int(stats.get("title_review_needed", 0) or 0),
    )
    snapshot = {
        "schemaVersion": SYNC_STATUS_SCHEMA_VERSION,
        "state": state,
        "stage": stage,
        "updatedAt": datetime.now(UTC).isoformat(),
        "startedAt": stats.get("sync_started_at"),
        "progress": {
            "processed": processed,
            "total": total,
        },
        "counts": {
            "added": int(stats.get("added", 0) or 0),
            "existing": int(stats.get("skipped", 0) or 0),
            "errors": int(stats.get("errors", 0) or 0),
            "duplicateBlocks": int(stats.get("blocked_duplicate_risk", 0) or 0),
            "duplicateGroups": int(stats.get("bibliographic_duplicate_groups", 0) or 0),
            "duplicateReview": review_count,
            "titleReview": title_review_count,
            "noOcr": int(stats.get("no_ocr_pdfs", 0) or 0),
            "noOcrShortcuts": int(stats.get("no_ocr_shortcuts_total", 0) or 0),
            "pendingImports": len(stats.get("pending_desktop_imports", [])),
            "pending": int(stats.get("pending", 0) or 0),
            "driveDeletedTrashed": int(stats.get("drive_deleted_trashed_zotero", 0) or 0),
            "driveDeleteBlocked": int(stats.get("drive_deleted_blocked_safety_cap", 0) or 0),
        },
    }
    if stage_key:
        snapshot["stageKey"] = str(stage_key)
    if isinstance(stage_params, dict) and stage_params:
        snapshot["stageParams"] = dict(stage_params)
    if phase:
        snapshot["phase"] = str(phase)
    if isinstance(phase_progress, dict):
        snapshot["phaseProgress"] = build_phase_progress(
            str(phase_progress.get("mode", "indeterminate")),
            completed=phase_progress.get("completed"),
            total=phase_progress.get("total"),
            label=phase_progress.get("label"),
            label_key=phase_progress.get("labelKey"),
            label_params=phase_progress.get("labelParams"),
        )
    if stats.get("last_error"):
        snapshot["lastError"] = str(stats["last_error"])
    if completed_at:
        snapshot["completedAt"] = completed_at
    return snapshot


def publish_sync_status(
    stats: dict,
    state: str,
    stage: str,
    completed_at: str | None = None,
    *,
    phase: str | None = None,
    phase_progress: dict | None = None,
    stage_key: str | None = None,
    stage_params: dict[str, Any] | None = None,
) -> None:
    """Publica status local por troca atômica, sem afetar o fluxo da sync."""
    snapshot = build_sync_status_snapshot(
        stats,
        state,
        stage,
        completed_at,
        phase=phase,
        phase_progress=phase_progress,
        stage_key=stage_key,
        stage_params=stage_params,
    )
    target = Path(SYNC_STATUS_FILE)
    temporary = target.with_name(f".{target.name}.tmp")
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        temporary.write_text(
            json.dumps(snapshot, ensure_ascii=False, separators=(",", ":")),
            encoding="utf-8",
        )
        os.replace(temporary, target)
    except OSError as exc:
        logging.warning("[STATUS] Could not publish sync status: %s", exc)


@dataclass(frozen=True)
class SyncOutcome:
    """Contrato unificado de resultado terminal de uma execução do sync."""

    terminal_state: str
    exit_code: int
    stage: str
    error_message: str | None = None
    notification_urgency: str = "normal"
    stage_key: str | None = None
    stage_params: dict[str, Any] | None = None


class SyncAbortError(Exception):
    """Falha fatal que interrompe o ciclo de sync e exige encerramento com erro."""

    def __init__(
        self,
        error_message: str,
        *,
        stage: str | None = None,
        stage_key: str | None = None,
        stage_params: dict[str, Any] | None = None,
        exit_code: int = 1,
        terminal_state: str = "failed",
        notification_urgency: str = "critical",
    ) -> None:
        super().__init__(error_message)
        self.error_message = error_message
        self.stage = stage if stage is not None else i18n.t("sync.stage.failed")
        self.stage_key = stage_key if stage_key is not None else ("stage.failed" if stage is None else None)
        self.stage_params = dict(stage_params) if isinstance(stage_params, dict) and stage_params else None
        self.exit_code = exit_code
        self.terminal_state = terminal_state
        self.notification_urgency = notification_urgency

    def to_outcome(self) -> SyncOutcome:
        return SyncOutcome(
            terminal_state=self.terminal_state,
            exit_code=self.exit_code,
            stage=self.stage,
            error_message=self.error_message,
            notification_urgency=self.notification_urgency,
            stage_key=self.stage_key,
            stage_params=self.stage_params,
        )


def derive_sync_outcome(
    stats: dict,
    terminal_state: str | None = None,
    stage: str | None = None,
    *,
    stage_key: str | None = None,
    stage_params: dict[str, Any] | None = None,
) -> SyncOutcome:
    """Deriva um SyncOutcome consistente a partir de stats e estado terminal."""
    errors = int(stats.get("errors", 0) or 0)
    resolved_state = terminal_state or ("failed" if errors > 0 else "completed")
    is_failed = resolved_state == "failed" or errors > 0
    if is_failed:
        resolved_state = "failed"
    last_error = str(stats["last_error"]) if stats.get("last_error") else None
    default_stage = i18n.t("sync.stage.failed") if is_failed else i18n.t("sync.stage.completed")
    default_stage_key = "stage.failed" if is_failed else "stage.completed"
    resolved_stage_key = stage_key if stage_key is not None else (None if stage else default_stage_key)
    return SyncOutcome(
        terminal_state=resolved_state,
        exit_code=1 if is_failed else 0,
        stage=stage or default_stage,
        error_message=last_error if is_failed else None,
        notification_urgency="critical" if is_failed else "normal",
        stage_key=resolved_stage_key,
        stage_params=dict(stage_params) if isinstance(stage_params, dict) and stage_params else None,
    )


def record_sync_error(stats: dict, message: str) -> None:
    """Registra a última falha relevante exibida pelo painel sem esconder o log."""
    stats["errors"] = int(stats.get("errors", 0) or 0) + 1
    stats["last_error"] = message


def has_noteworthy_sync_activity(
    stats: dict,
    outcome: SyncOutcome | None = None,
) -> bool:
    """Retorna se a execução teve mudanças, pendências, revisões ou falhas que justifiquem alerta."""
    resolved_outcome = outcome or derive_sync_outcome(stats)
    if resolved_outcome.terminal_state == "failed":
        return True
    if int(stats.get("errors", 0) or 0) > 0:
        return True
    if len(stats.get("pending_desktop_imports", []) or []) > 0:
        return True
    noteworthy_counters = (
        "added",
        "updated_content",
        "renamed_webdav",
        "renamed_local",
        "downloaded_zotero",
        "materialized_drive",
        "pending",
        "review_tags_applied",
        "title_review_tags_applied",
        "repaired_institutional_titles",
        "no_ocr_tags_applied",
        "no_ocr_tags_removed",
        "drive_deleted_trashed_zotero",
        "drive_deleted_blocked_safety_cap",
        "blocked_duplicate_risk",
        "auto_duplicate_cleanup_skipped",
    )
    return any(int(stats.get(key, 0) or 0) > 0 for key in noteworthy_counters)


def build_completion_notification_body(
    stats: dict,
    log_path: str | None,
    outcome: SyncOutcome | None = None,
) -> str:
    """Build the completion desktop notification body."""
    resolved_outcome = outcome or derive_sync_outcome(stats)
    is_failed = (
        resolved_outcome.terminal_state == "failed"
        or int(stats.get("errors", 0) or 0) > 0
    )
    body_parts = [
        i18n.t("notify.body.added", count=stats.get("added", 0)),
        i18n.t("notify.body.existing", count=stats.get("skipped", 0)),
    ]
    trashed_count = int(stats.get('drive_deleted_trashed_zotero', 0) or 0)
    if trashed_count > 0:
        body_parts.append(i18n.t("notify.body.drive_deleted_trashed", count=trashed_count))
    blocked_deletes_count = int(stats.get('drive_deleted_blocked_safety_cap', 0) or 0)
    if blocked_deletes_count > 0:
        body_parts.append(i18n.t("notify.body.drive_delete_blocked", count=blocked_deletes_count))
    if stats.get('errors', 0) > 0:
        body_parts.append(i18n.t("notify.body.errors", count=stats.get("errors", 0)))
    if int(stats.get('pending', 0) or 0) > 0:
        body_parts.append(i18n.t("notify.body.pending", count=stats.get("pending", 0)))
    pending_count = len(stats.get('pending_desktop_imports', []))
    if pending_count > 0:
        body_parts.append(i18n.t("notify.body.queue", count=pending_count))
    review_count = max(
        int(stats.get('review_tags_applied', 0) or 0),
        int(stats.get('auto_duplicate_cleanup_skipped', 0) or 0),
    )
    duplicate_blocks_count = int(stats.get('blocked_duplicate_risk', 0) or 0)
    body = " • ".join(body_parts)
    if trashed_count > 0:
        if trashed_count == 1:
            body += "\n" + i18n.t("notify.body.drive_deleted_trashed_singular")
        else:
            body += "\n" + i18n.t("notify.body.drive_deleted_trashed_plural", count=trashed_count)
    if blocked_deletes_count > 0:
        if blocked_deletes_count == 1:
            body += "\n" + i18n.t("notify.body.drive_delete_blocked_singular")
        else:
            body += "\n" + i18n.t("notify.body.drive_delete_blocked_plural", count=blocked_deletes_count)
    if pending_count > 0:
        body += f"\n{build_pending_queue_notification_body(pending_count)}"
    if review_count > 0:
        body += "\n" + i18n.t(
            "notify.body.review_duplicates",
            count=review_count,
            tag=REVIEW_DUPLICATE_TAG,
        )
    if duplicate_blocks_count > 0:
        if duplicate_blocks_count == 1:
            body += "\n" + i18n.t("notify.body.duplicate_blocks_singular")
        else:
            body += "\n" + i18n.t(
                "notify.body.duplicate_blocks_plural",
                count=duplicate_blocks_count,
            )
    title_review_count = max(
        int(stats.get('title_review_tags_applied', 0) or 0),
        int(stats.get('title_review_needed', 0) or 0),
    )
    if title_review_count > 0:
        body += "\n" + i18n.t(
            "notify.body.review_titles",
            count=title_review_count,
            tag=REVIEW_TITLE_TAG,
        )
    no_ocr_count = int(stats.get('no_ocr_pdfs', 0) or 0)
    no_ocr_shortcuts = int(stats.get('no_ocr_shortcuts_total', 0) or 0)
    if no_ocr_count > 0:
        no_ocr_line = "\n" + i18n.t(
            "notify.body.no_ocr",
            count=no_ocr_count,
            tag=NO_OCR_TAG,
        )
        if no_ocr_shortcuts > 0:
            if no_ocr_shortcuts == 1:
                no_ocr_line += " " + i18n.t(
                    "notify.body.no_ocr_shortcuts_singular",
                    folder=DRIVE_OCR_SHORTCUT_FOLDER_NAME,
                )
            else:
                no_ocr_line += " " + i18n.t(
                    "notify.body.no_ocr_shortcuts_plural",
                    count=no_ocr_shortcuts,
                    folder=DRIVE_OCR_SHORTCUT_FOLDER_NAME,
                )
        body += no_ocr_line
    if is_failed:
        error_detail = resolved_outcome.error_message or stats.get("last_error")
        if error_detail:
            body += "\n" + i18n.t("notify.body.error_detail", detail=error_detail)
    if log_path:
        body += "\n" + i18n.t("notify.body.click_open_log")
    return body


def send_completion_notification(
    stats: dict,
    log_path: str | None,
    outcome: SyncOutcome | None = None,
) -> None:
    """Send a completion desktop notification and open the log when clicked."""
    resolved_outcome = outcome or derive_sync_outcome(stats)
    is_failed = (
        resolved_outcome.terminal_state == "failed"
        or int(stats.get("errors", 0) or 0) > 0
    )
    summary = i18n.t("notify.summary.failed") if is_failed else i18n.t("notify.summary.completed")
    urgency = "critical" if is_failed else resolved_outcome.notification_urgency
    body = build_completion_notification_body(stats, log_path, outcome=resolved_outcome)
    if log_path and send_desktop_notification_action(
        summary,
        body,
        "text-x-log",
        "open-log",
        i18n.t("notify.action.open_log"),
        ["xdg-open", os.path.abspath(log_path)],
        urgency=urgency,
    ):
        return

    send_desktop_notification(
        summary,
        build_completion_notification_body(stats, None, outcome=resolved_outcome),
        icon="text-x-log",
        desktop_hint=None,
        urgency=urgency,
    )


def finalize_execution(
    stats: dict,
    summary_text: str | None = None,
    notify_completion: bool = True,
    terminal_state: str | None = None,
    outcome: SyncOutcome | None = None,
    notify_when_idle: bool = False,
) -> SyncOutcome:
    """Atualiza o log diário e dispara a notificação."""
    global _HEADLESS_ZOTERO_PROC
    if '_HEADLESS_ZOTERO_PROC' in globals() and _HEADLESS_ZOTERO_PROC is not None:
        logging.info("[DESKTOP] Sync completed. Closing headless Zotero...")
        try:
            _HEADLESS_ZOTERO_PROC.terminate()
            _HEADLESS_ZOTERO_PROC.wait(timeout=5)
        except Exception:
            _HEADLESS_ZOTERO_PROC.kill()
        _HEADLESS_ZOTERO_PROC = None

    resolved_outcome = outcome or derive_sync_outcome(stats, terminal_state=terminal_state)
    if resolved_outcome.error_message and not stats.get("last_error"):
        stats["last_error"] = resolved_outcome.error_message

    update_pending_import_queue_files(stats.get('pending_desktop_imports', []))

    completed_at = datetime.now(UTC).isoformat()
    terminal_phase = "completed" if resolved_outcome.terminal_state == "completed" else "failed"
    publish_sync_status(
        stats,
        resolved_outcome.terminal_state,
        resolved_outcome.stage,
        completed_at,
        phase=terminal_phase,
        stage_key=resolved_outcome.stage_key,
        stage_params=resolved_outcome.stage_params,
    )

    if LOG_FILE_PATH:
        try:
            with open(LOG_FILE_PATH, "a", encoding="utf-8") as fh:
                if summary_text:
                    fh.write("\n")
                    fh.write(summary_text)
                    fh.write("\n")
                fh.write(i18n.t("log.run_finished", timestamp=datetime.now().isoformat()))
        except OSError as exc:
            logging.warning("[LOG] Could not write summary to daily log: %s", exc)

    flush_hash_cache_if_dirty()

    if notify_completion and (
        notify_when_idle or has_noteworthy_sync_activity(stats, outcome=resolved_outcome)
    ):
        send_completion_notification(stats, LOG_FILE_PATH, outcome=resolved_outcome)

    return resolved_outcome


# Logging de configuração movido para load_config() para import-safety.


# --- Funções de Normalização ---

def normalize_filename(fname: str) -> str:
    """Normalização básica: NFC, minúsculas, sem espaços nas bordas."""
    if not fname:
        return ""
    try:
        return unicodedata.normalize('NFC', fname).lower().strip()
    except Exception as e:
        logging.warning(f"Error normalizing '{fname}': {e}")
        return ""


def normalize_aggressive(fname: str) -> str:
    """Normalização agressiva: remove acentos, caracteres especiais e espaços extras."""
    if not fname:
        return ""
    try:
        nfkd_form = unicodedata.normalize('NFD', fname)
        normalized = "".join([c for c in nfkd_form if not unicodedata.combining(c)])
        normalized = normalized.lower()
        normalized = re.sub(r'[^a-z0-9\s._-]', '', normalized)
        normalized = re.sub(r'\s+', ' ', normalized).strip()
        return normalized
    except Exception as e:
        logging.warning(f"Error during aggressive normalization of '{fname}': {e}")
        return ""


def get_filename_from_item(item: dict) -> str:
    """Extrai o nome do arquivo de um item de anexo da Pyzotero."""
    data = item.get('data', {})
    filename = data.get('filename', '')
    if filename:
        return filename
    path = data.get('path')
    if path:
        try:
            path_str = str(path)
            if path_str.startswith("file:///"):
                path_str = path_str[8:]
            elif path_str.startswith("file://"):
                path_str = path_str[7:]
            elif path_str.startswith("file:"):
                path_str = path_str[5:]
            elif path_str.startswith("storage:"):
                path_str = path_str.split(":", 1)[-1]
            path_str = path_str.replace("\\", "/")
            return os.path.basename(path_str)
        except Exception:
            pass
    return ""


SAFE_ZOTERO_KEY_RE = re.compile(r"^[A-Za-z0-9]+$")


def is_safe_zotero_key(key: str | None) -> bool:
    """Valida se uma chave Zotero contém apenas caracteres alfanuméricos seguros."""
    if not key or not isinstance(key, str):
        return False
    return bool(SAFE_ZOTERO_KEY_RE.fullmatch(key))


def is_safe_storage_filename(filename: str | None) -> bool:
    """Valida se um nome de arquivo de anexo é um único componente seguro sem travessia."""
    if not filename or not isinstance(filename, str):
        return False
    if "\x00" in filename:
        return False
    if "/" in filename or "\\" in filename:
        return False
    if filename in (".", "..") or ".." in filename:
        return False
    if PureWindowsPath(filename).drive or re.match(r"^[A-Za-z]:", filename):
        return False
    return True


def _resolve_confined_root(base_dir: str | os.PathLike[str] | None) -> Path | None:
    """Resolve um diretório-raiz uma única vez para reutilização em checagens confinadas."""
    if not base_dir:
        return None
    try:
        base_str = str(base_dir).strip()
        if not base_str or "\x00" in base_str:
            return None
        return Path(base_str).expanduser().resolve()
    except (OSError, ValueError, RuntimeError):
        return None


def _resolve_confined_from_root(
    base_root: Path | None,
    *parts: str | os.PathLike[str],
    allow_base: bool = False,
) -> str | None:
    """Resolve um caminho relativo a uma raiz já resolvida e garante confinamento."""
    if base_root is None:
        return None
    try:
        candidate = base_root
        for part in parts:
            if part is None:
                return None
            part_str = str(part)
            if not part_str or "\x00" in part_str:
                return None
            candidate = candidate.joinpath(part_str)
        resolved = candidate.expanduser().resolve()
        if not resolved.is_relative_to(base_root):
            return None
        if parts and not allow_base and resolved == base_root:
            return None
        return str(resolved)
    except (OSError, ValueError, RuntimeError):
        return None


def resolve_confined_path(
    base_dir: str | os.PathLike[str] | None,
    *parts: str | os.PathLike[str],
    allow_base: bool = False,
    resolved_base_root: Path | None = None,
) -> str | None:
    """Resolve um caminho via Path.resolve() e garante confinamento dentro de base_dir."""
    base_root = (
        resolved_base_root
        if resolved_base_root is not None
        else _resolve_confined_root(base_dir)
    )
    return _resolve_confined_from_root(base_root, *parts, allow_base=allow_base)


def resolve_local_storage_key_dir(key: str | None) -> str | None:
    """Resolve LOCAL_COPY_DIR/<key> validando a chave e garantindo confinamento."""
    if not is_safe_zotero_key(key):
        return None
    return resolve_confined_path(LOCAL_COPY_DIR, key)


def _parse_file_uri_path(path_str: str) -> str | None:
    """Extrai o caminho local de uma URI file: rejeitando hosts remotos e bytes nulos."""
    parsed = urlparse(path_str)
    if parsed.scheme.lower() != "file":
        return None
    if parsed.netloc and parsed.netloc.lower() != "localhost":
        return None
    decoded = unquote(parsed.path)
    if not decoded or "\x00" in decoded:
        return None
    return decoded


def get_attachment_file_path(item: dict) -> str | None:
    """Resolve o caminho local de um anexo a partir do campo path, confinado aos diretórios permitidos."""
    data = item.get('data', {})
    path = data.get('path')
    if not path:
        return None
    path_str = str(path).strip()
    if not path_str or "\x00" in path_str:
        return None
    if path_str.startswith("storage:"):
        filename = path_str.split(":", 1)[-1]
        key = item.get('key') or data.get('key')
        if not is_safe_zotero_key(key):
            logging.warning("[PATH] Rejected invalid Zotero key for storage attachment: key=%r", key)
            return None
        if not is_safe_storage_filename(filename):
            logging.warning("[PATH] Rejected invalid storage filename: key=%s path=%r", key, path_str)
            return None
        key_dir = resolve_local_storage_key_dir(key)
        if not key_dir:
            logging.warning("[PATH] Storage directory outside allowed boundary: key=%s", key)
            return None
        resolved = resolve_confined_path(key_dir, filename)
        if not resolved:
            logging.warning("[PATH] Storage attachment path escapes LOCAL_COPY_DIR/%s: path=%r", key, path_str)
            return None
        return resolved

    if path_str.lower().startswith("file:"):
        candidate = _parse_file_uri_path(path_str)
        if not candidate:
            logging.warning("[PATH] Rejected invalid file: URI: path=%r", path_str)
            return None
    else:
        candidate = path_str

    resolved = resolve_confined_path(TARGET_FOLDER, candidate)
    if not resolved:
        logging.warning("[PATH] Rejected linked attachment path outside TARGET_FOLDER: path=%r", path_str)
        return None
    return resolved


def parse_zotero_date(date_str: str) -> datetime | None:
    """Converte a string de data do Zotero em datetime."""
    if not date_str:
        return None
    try:
        normalized = date_str.replace("Z", "+00:00")
        return datetime.fromisoformat(normalized)
    except ValueError:
        logging.warning("[ZOT] Invalid date received: %s", date_str)
        return None

def normalize_bibliographic_text(value: str) -> str:
    """Normaliza texto bibliográfico para comparação conservadora de títulos."""
    if not value:
        return ""
    try:
        decomposed = unicodedata.normalize('NFD', str(value))
        without_accents = "".join(
            char for char in decomposed if not unicodedata.combining(char)
        )
        lowered = without_accents.lower()
        alnum_only = re.sub(r'[^a-z0-9]+', ' ', lowered)
        return re.sub(r'\s+', ' ', alnum_only).strip()
    except Exception as exc:
        logging.warning("[BIB] Error normalizing bibliographic text %r: %s", value, exc)
        return ""


def normalize_doi(value: str | None) -> str:
    """Normaliza DOI para chave estável de comparação bibliográfica."""
    if not value:
        return ""
    doi = str(value).strip().lower()
    for prefix in ("https://doi.org/", "http://doi.org/", "doi:"):
        if doi.startswith(prefix):
            doi = doi[len(prefix):]
    return doi.strip()

INVALID_FILENAME_CHARS_RE = re.compile(r'[\\/:*?"<>|\x00-\x1f]')
CANONICAL_FILENAME_MAX_BYTES = 240
CANONICAL_TITLE_MAX_BYTES = 180
AUTHOR_CREATOR_TYPES = {
    'author',
    'bookAuthor',
    'podcaster',
    'programmer',
    'cartographer',
    'presenter',
    'interviewee',
}



COPY_PREFIX_RE = re.compile(r'^\s*(?:c[oó]pia\s+de|copy\s+of)\s+', re.IGNORECASE)
COPY_NUMBER_SUFFIX_RE = re.compile(r'(?:\s*\(\d+\))\s*$')


def canonical_duplicate_stem(stem: str) -> str:
    """Remove marcadores comuns de cópia sem tratar o resultado como metadado final."""
    cleaned = (stem or "").strip()
    previous = None
    while cleaned and previous != cleaned:
        previous = cleaned
        cleaned = COPY_PREFIX_RE.sub('', cleaned).strip()
    cleaned = COPY_NUMBER_SUFFIX_RE.sub('', cleaned).strip()
    return re.sub(r'\s+', ' ', cleaned).strip(" -_.")


def canonical_duplicate_filename(filename: str) -> str:
    """Retorna o nome sem marcadores como 'Cópia de' ou '(1)'."""
    basename = os.path.basename(filename or "")
    if not basename:
        return ""
    suffix = ''.join(Path(basename).suffixes)
    if suffix:
        stem = basename[:-len(suffix)]
    else:
        stem = basename
    canonical_stem = canonical_duplicate_stem(stem)
    return f"{canonical_stem}{suffix}" if canonical_stem else basename


def duplicate_name_key(filename: str) -> str:
    """Chave agressiva para comparar nomes após remoção de marcadores de cópia."""
    return normalize_aggressive(canonical_duplicate_filename(filename))


def is_copy_variant_filename(filename: str) -> bool:
    """Identifica nomes gerados por cópia do gerenciador de arquivos ou do drive."""
    if not filename:
        return False
    return duplicate_name_key(filename) != normalize_aggressive(os.path.basename(filename))


def choose_non_copy_canonical_name(left_name: str, right_name: str) -> str | None:
    """Escolhe o nome sem marcador de cópia quando dois nomes representam o mesmo conteúdo."""
    left_is_copy = is_copy_variant_filename(left_name)
    right_is_copy = is_copy_variant_filename(right_name)
    if left_is_copy == right_is_copy:
        return None
    return right_name if left_is_copy else left_name

def truncate_utf8(value: str, max_bytes: int) -> str:
    """Trunca texto sem cortar sequência UTF-8 no meio."""
    if len(value.encode('utf-8')) <= max_bytes:
        return value
    encoded = value.encode('utf-8')[:max_bytes]
    return encoded.decode('utf-8', errors='ignore').rstrip()


def sanitize_filename_component(value: str, max_bytes: int) -> str:
    """Normaliza um componente de nome de arquivo preservando texto legível."""
    if not value:
        return ""
    normalized = unicodedata.normalize('NFC', str(value))
    normalized = INVALID_FILENAME_CHARS_RE.sub(' ', normalized)
    normalized = normalized.replace('\n', ' ').replace('\r', ' ').replace('\t', ' ')
    normalized = re.sub(r'\s+', ' ', normalized).strip(" .-_")
    normalized = canonical_duplicate_stem(normalized)
    return truncate_utf8(normalized, max_bytes).strip(" .-_")


def creator_surname(creator: dict) -> str:
    """Extrai sobrenome de um creator Zotero."""
    last_name = sanitize_filename_component(creator.get('lastName') or '', 48)
    if last_name:
        return last_name
    full_name = sanitize_filename_component(creator.get('name') or '', 80)
    if not full_name:
        return ""
    if ',' in full_name:
        return sanitize_filename_component(full_name.split(',', 1)[0], 48)
    parts = [part for part in full_name.split() if part]
    return sanitize_filename_component(parts[-1], 48) if parts else ""


def primary_creator_surname(item_data: dict) -> str:
    """Escolhe o sobrenome principal para o padrão 'título - sobrenome ano'."""
    creators = item_data.get('creators') or []
    preferred = [
        creator for creator in creators
        if creator.get('creatorType') in AUTHOR_CREATOR_TYPES
    ]
    for creator in preferred or creators:
        surname = creator_surname(creator)
        if surname:
            return surname
    return ""


def extract_bibliographic_year(item_data: dict) -> str:
    """Extrai o primeiro ano bibliográfico plausível dos campos do item."""
    for field in ('date', 'dateEnacted', 'issueDate', 'filingDate'):
        value = item_data.get(field)
        if not value:
            continue
        match = re.search(r'\b((?:18|19|20)\d{2})\b', str(value))
        if match:
            return match.group(1)
    return ""


def canonical_parent_pdf_filename(parent_item: dict | None) -> str | None:
    """Gera 'título - sobrenome ano.pdf' a partir do item bibliográfico pai."""
    if not parent_item:
        return None
    data = parent_item.get('data', parent_item)
    title = sanitize_filename_component(data.get('title') or '', CANONICAL_TITLE_MAX_BYTES)
    if not title:
        return None
    surname = primary_creator_surname(data)
    year = extract_bibliographic_year(data)
    if not surname and not year:
        return None
    norm_title = normalize_title_for_header_check(title)
    norm_surname = normalize_title_for_header_check(surname) if surname else ""
    if norm_surname and year and norm_title.endswith(f" - {norm_surname} {year}"):
        raw_stem = title
    elif norm_surname and norm_title.endswith(f" - {norm_surname}"):
        raw_stem = f"{title} {year}" if year else title
    elif not norm_surname and year and norm_title.endswith(f" - {year}"):
        raw_stem = title
    else:
        suffix = " ".join(part for part in (surname, year) if part)
        raw_stem = f"{title} - {suffix}"
    stem = sanitize_filename_component(raw_stem, CANONICAL_FILENAME_MAX_BYTES - len('.pdf'))
    if not stem:
        return None
    return f"{stem}.pdf"


INSTITUTIONAL_HEADER_PREFIX_RE = re.compile(
    r'^(?:'
    r'universidade\s+(?:federal|estadual|catolica|pontificia|metodista|regional|municipal|particular|livre|aberta|de|da|do|dos|das)\b'
    r'|pontificia\s+universidade\b'
    r'|university\s+(?:of|for)\b'
    r'|faculdade\s+(?:de|da|do|dos|das|integrada|educacional|tecnologica)\b'
    r'|centro\s+universitario\b'
    r'|instituto\s+(?:federal|estadual|nacional|superior|tecnologico|universitario|de|da|do|dos|das)\b'
    r'|programa\s+de\s+pos[\s-]+graduacao\b'
    r'|colegiado\s+de\b|coordenacao\s+de\b|direcao\s+geral\b|reitoria\b|pro[\s-]+reitoria\b'
    r'|departamento\s+de\b'
    r'|ministerio\s+(?:da|de|do|dos|das)\b'
    r'|secretaria\s+(?:estadual|municipal|nacional|especial|de|da|do|dos|das)\b'
    r'|governo\s+(?:federal|estadual|municipal|da|de|do)\b'
    r'|prefeitura\s+(?:municipal|de|da|do)\b'
    r'|republica\s+federativa\s+do\s+brasil\b'
    r'|conselho\s+(?:federal|regional|nacional|estadual|municipal)\s+de\b'
    r')'
)
NON_TITLE_HEADER_PREFIX_RE = re.compile(
    r'^(?:(?:docente|discente|discentes|professor(?:a)?|orientador(?:a)?|coordenador(?:a)?)\s*:|'
    r'(?:todos\s+os\s+)?direitos\s+reservados\b|copyright\b)'
)
GENERIC_ORIGINAL_TITLE_RE = re.compile(
    r'^(?:pdf|untitled|sem\s+t[ií]tulo|documento?|document|arquivo|file|scan\d*|img\d*|image\d*|doc\d*|tmp\d*|download(?:\s*\(\d+\))?)$',
    re.IGNORECASE,
)
SCREEN_SHARE_UI_TITLE_RE = re.compile(
    r'(?:'
    r'\bvoce\s+esta\s+visualizando\s+a\s+tela\s+de\b'
    r'|\byou\s+are\s+viewing\b.{0,80}\bscreen\b'
    r'|\bvisualizar\s+opcoes\b'
    r'|\bview\s+options\b'
    r'|\besta\s+compartilhando\s+(?:a\s+)?tela\b'
    r'|\bis\s+sharing\s+(?:their\s+|the\s+)?screen\b'
    r'|\bparar\s+compartilhamento\b'
    r'|\bstop\s+sharing\b'
    r'|\b(?:voce\s+)?esta\s+apresentando\b'
    r'|\b(?:you\s+are|is)\s+presenting\b'
    r')'
)
DOMAIN_OR_URL_TITLE_RE = re.compile(
    r'^(?:https?://)?(?:www\.)?(?:[a-z0-9-]+\.)+(?:com|org|net|edu|gov|br|io|app|co|info|me)(?:\.[a-z]{2})?(?:[/-]\S*)?$',
    re.IGNORECASE,
)
PDF_TITLE_PREFIX_RE = re.compile(r'^(?:\(pdf\)|\[pdf\])\s+', re.IGNORECASE)
PDF_URL_GENERIC_SLUG_RE = re.compile(
    r'^(?:download\s+file|full\s+text|pdf\s+viewer|document\s+pdf|main\s+paper|view\s+pdf|open\s+pdf|get\s+pdf|paper\s+pdf|article\s+pdf|file\s+download)$',
    re.IGNORECASE,
)
NUMBERED_SECTION_HEADING_RE = re.compile(r'^\d+(?:\.\d+)*[.)]\s+\S')
SCRAPED_STOPWORD_CREATOR_TOKENS = frozenset({
    "da",
    "de",
    "do",
    "das",
    "dos",
    "em",
    "na",
    "no",
    "nas",
    "nos",
    "para",
    "por",
    "com",
    "sem",
    "of",
    "the",
    "and",
    "in",
    "on",
    "to",
    "for",
    "from",
    "by",
    "with",
})
CERTIFICATE_CUE_RE = re.compile(
    r'(?:certificamos\s+que|certificado\s+de|conferimos\s+o\s+presente\s+certificado|'
    r'declaracao\s+de\s+participacao|this\s+certifies\s+that|'
    r'certificate\s+of\s+(?:completion|participation))',
    re.IGNORECASE,
)
CERTIFICATE_TITLE_PATTERNS = (
    re.compile(
        r'(?:concluiu|participou\s+d[oa]|completou|realizou|frequentou|assistiu\s+[aà])\s+'
        r'(?:(?:o|a|do|da)\s+)?'
        r'(?:curso|evento|palestra|minicurso|oficina|workshop|semin[aá]rio|congresso|'
        r'simp[oó]sio|encontro|forma[cç][aã]o|programa|treinamento|jornada|semana|ciclo)\s+'
        r'(?:de\s+|intitulad[oa]\s+|denominad[oa]\s+)?'
        r'["“«\']?(?P<title>[^,.;“”"»()]{3,140})',
        re.IGNORECASE,
    ),
    re.compile(
        r'(?:completed|attended|participated\s+in)\s+(?:the\s+)?'
        r'(?:course|workshop|event|seminar|conference|training|program)\s+'
        r'["“«\']?(?P<title>[^,.;“”"»()]{3,140})',
        re.IGNORECASE,
    ),
)
CERTIFICATE_TITLE_TRAILING_CLAUSE_RE = re.compile(
    r'\s+(?:executad[oa]|realizad[oa]|promovid[oa]|oferecid[oa]|no\s+dia|nos\s+dias|'
    r'no\s+per[ií]odo|com\s+carga|held|hosted|offered)\b.*$',
    re.IGNORECASE,
)


def normalize_title_for_header_check(value: str) -> str:
    """Normalize a title for institutional-header comparisons."""
    decomposed = unicodedata.normalize('NFD', str(value or ''))
    without_accents = ''.join(ch for ch in decomposed if unicodedata.category(ch) != 'Mn')
    return re.sub(r'\s+', ' ', without_accents.lower()).strip()


def is_screen_share_ui_title(title: str) -> bool:
    """Return True when title or opening PDF text contains video-call screen-share UI chrome."""
    normalized = normalize_title_for_header_check(title)
    if not normalized:
        return False
    return bool(SCREEN_SHARE_UI_TITLE_RE.search(normalized))


def is_domain_or_url_title(title: str) -> bool:
    """Return True when title is just a bare domain or URL (e.g. 'e-certificado.com' or 'e-certificado.com -  ')."""
    cleaned = re.sub(r'(?:\s*-\s*)+$', '', str(title or '').strip()).strip()
    if not cleaned:
        return False
    return bool(DOMAIN_OR_URL_TITLE_RE.match(cleaned))


def strip_pdf_title_prefix(title: str) -> str:
    """Strip one or more leading '(PDF) ' or '[PDF] ' prefixes from a title."""
    cleaned = str(title or '').strip()
    while True:
        updated = PDF_TITLE_PREFIX_RE.sub('', cleaned, count=1).strip()
        if updated == cleaned:
            return cleaned
        cleaned = updated


def has_pdf_title_prefix(title: str) -> bool:
    """Return True when title starts with '(PDF) ' or '[PDF] ' and has a meaningful remainder."""
    cleaned = str(title or '').strip()
    if not cleaned or not PDF_TITLE_PREFIX_RE.match(cleaned):
        return False
    stripped = strip_pdf_title_prefix(cleaned)
    return bool(stripped and is_meaningful_original_title(stripped))


def is_numbered_section_heading_title(title: str) -> bool:
    """Return True when title starts with a numbered section heading (e.g. '3. ANTECEDENTES PESSOAIS')."""
    cleaned = str(title or '').strip()
    return bool(cleaned and NUMBERED_SECTION_HEADING_RE.match(cleaned))


def is_garbage_scraped_creator(creator: dict) -> bool:
    """Return True when a Zotero-scraped creator looks like a stopword/preposition fragment."""
    if not isinstance(creator, dict):
        return False
    raw_name = normalize_title_for_header_check(creator.get('name') or '')
    first = normalize_title_for_header_check(creator.get('firstName') or '')
    last = normalize_title_for_header_check(creator.get('lastName') or '')
    if raw_name and not first and not last:
        parts = raw_name.split()
        if not parts:
            return False
        if raw_name in SCRAPED_STOPWORD_CREATOR_TOKENS:
            return True
        return len(parts) <= 2 and parts[0] in SCRAPED_STOPWORD_CREATOR_TOKENS
    if first in SCRAPED_STOPWORD_CREATOR_TOKENS or last in SCRAPED_STOPWORD_CREATOR_TOKENS:
        return True
    first_parts = first.split() if first else []
    return bool(first_parts and first_parts[0] in SCRAPED_STOPWORD_CREATOR_TOKENS)


def has_only_garbage_scraped_creators(parent_item: dict | None) -> bool:
    """Return True when an unverified Zotero-scraped item has only stopword-garbage creators."""
    if not parent_item or has_strong_bibliographic_metadata(parent_item):
        return False
    data = parent_item.get('data', parent_item)
    if str(data.get('libraryCatalog') or '').strip().lower() != 'zotero':
        return False
    creators = [c for c in (data.get('creators') or []) if isinstance(c, dict)]
    return bool(creators) and all(is_garbage_scraped_creator(c) for c in creators)


def is_institutional_header_title(title: str) -> bool:
    """Return True when title looks like an institutional cover header or colophon rather than a work title."""
    normalized = normalize_title_for_header_check(title)
    if not normalized:
        return False
    if NON_TITLE_HEADER_PREFIX_RE.match(normalized):
        return True
    if ':' in normalized or '?' in normalized or '!' in normalized:
        return False
    return bool(INSTITUTIONAL_HEADER_PREFIX_RE.match(normalized))


def is_meaningful_original_title(title: str) -> bool:
    """Return True when an original title/filename stem is meaningful enough to preserve."""
    cleaned = str(title or '').strip()
    if len(cleaned) < 4 or GENERIC_ORIGINAL_TITLE_RE.match(cleaned):
        return False
    if not re.search(r'[A-Za-z\u00C0-\u024F]{3,}', cleaned):
        return False
    if is_screen_share_ui_title(cleaned) or is_domain_or_url_title(cleaned):
        return False
    return not is_institutional_header_title(cleaned)


def has_strong_bibliographic_metadata(parent_item: dict | None, *, include_url: bool = True) -> bool:
    """Return True when parent_item carries verified catalog or identifier metadata."""
    if not parent_item:
        return False
    data = parent_item.get('data', parent_item)
    catalog = str(data.get('libraryCatalog') or '').strip().lower()
    if catalog and catalog != 'zotero':
        return True
    fields = (
        'DOI',
        'ISBN',
        'ISSN',
        'PMID',
        'PMCID',
        'publicationTitle',
        'bookTitle',
        'proceedingsTitle',
        'publisher',
    )
    if include_url:
        fields = (*fields, 'url')
    for field in fields:
        if str(data.get(field) or '').strip():
            return True
    return False


def parent_creator_names(parent_item: dict | None) -> list[str]:
    """Return deduplicated display names for all creators on parent_item."""
    if not parent_item:
        return []
    data = parent_item.get('data', parent_item)
    names: list[str] = []
    seen: set[str] = set()
    for creator in data.get('creators') or []:
        if not isinstance(creator, dict):
            continue
        candidates: list[str] = []
        raw_name = str(creator.get('name') or '').strip()
        if raw_name:
            candidates.append(raw_name)
        first_name = str(creator.get('firstName') or '').strip()
        last_name = str(creator.get('lastName') or '').strip()
        full_name = " ".join(part for part in (first_name, last_name) if part).strip()
        if full_name:
            candidates.append(full_name)
        if first_name and last_name:
            candidates.append(f"{last_name}, {first_name}")
        for candidate in candidates:
            norm = normalize_title_for_header_check(candidate)
            if norm and norm not in seen:
                seen.add(norm)
                names.append(candidate)
    return names


def is_creator_name_title(title: str, parent_item: dict | None) -> bool:
    """Return True when title matches one of the parent item's creator names."""
    normalized = normalize_title_for_header_check(title)
    if not normalized or not parent_item:
        return False
    return any(normalize_title_for_header_check(name) == normalized for name in parent_creator_names(parent_item))


def classify_bad_parent_title_reason(parent_item: dict | None) -> str:
    """Return the reason an unverified parent item title is invalid, or empty string if acceptable."""
    if not parent_item:
        return ""
    data = parent_item.get('data', parent_item)
    title = str(data.get('title') or '').strip()
    if has_pdf_title_prefix(title):
        return "pdf_title_prefix"
    if not has_strong_bibliographic_metadata(parent_item, include_url=False):
        if is_screen_share_ui_title(title):
            return "screen_share_ui"
        if is_domain_or_url_title(title):
            return "domain_or_url"
    if has_strong_bibliographic_metadata(parent_item):
        return ""
    if not title:
        return "empty_title"
    if is_institutional_header_title(title):
        return "institutional_header"
    if is_creator_name_title(title, parent_item):
        return "creator_name"
    catalog = str(data.get('libraryCatalog') or '').strip().lower()
    if catalog == 'zotero' and is_numbered_section_heading_title(title):
        return "section_heading"
    return ""


def is_unverified_bad_parent_title(parent_item: dict | None) -> bool:
    """Return True when an unverified parent has an empty, screen-share UI, institutional, or creator-name title."""
    return bool(classify_bad_parent_title_reason(parent_item))


def should_preserve_original_title_over_parent(parent_item: dict | None, original_title: str) -> bool:
    """Return True when an unverified bad parent title should not replace original_title."""
    if not parent_item or not is_meaningful_original_title(original_title):
        return False
    if is_creator_name_title(original_title, parent_item):
        return False
    reason = classify_bad_parent_title_reason(parent_item)
    if not reason:
        return False
    if reason == "section_heading" and is_numbered_section_heading_title(original_title):
        return False
    data = parent_item.get('data', parent_item)
    recognized_title = str(data.get('title') or '').strip()
    return normalize_title_for_header_check(recognized_title) != normalize_title_for_header_check(original_title)


def should_skip_institutional_rename(parent_item: dict | None, current_filename: str) -> bool:
    """Avoid renaming a meaningful attachment/drive file to a weak institutional parent title."""
    if not parent_item or not current_filename:
        return False
    current_stem = Path(canonical_duplicate_filename(os.path.basename(current_filename))).stem.strip()
    return should_preserve_original_title_over_parent(parent_item, current_stem)


PDF_NOISE_TITLE_LINE_RE = re.compile(
    r'^(?:'
    r'\d{1,4}'
    r'|(?:rua|av\.?|avenida|travessa|pra[cç]a|cep|campus|sala|bloco|pavilh[aã]o)\b.*'
    r'|(?:salvador|s[aã]o paulo|rio de janeiro|bras[ií]lia|goi[aâ]nia|porto alegre|belo horizonte|curitiba|recife|fortaleza|tatu[ií])(?:\s*[-–/,]\s*[a-z]{2,})*(?:\s+\d{4})?'
    r'|(?:prof\.?a?|dr\.?a?|msc\.?|discente|discentes|docente|aluno|aluna|matr[ií]cula|orientador(?:a)?|coordenador(?:a)?|autor(?:a)?|capa|revis[aã]o|editora[cç][aã]o|publicada\s+no|emitido\s+em|dados\s+pessoais|portaria\s+n|ato\s+administrativo)\b.*'
    r'|o\s+dos\s+autores'
    r'|(?:©|\(c\)|copyright\b).*'
    r'|\d+[º°ª]?\s+edi[cç][aã]o\b.*'
    r'|sum[aá]rio|resumo|abstract|apresenta[cç][aã]o|introdu[cç][aã]o|agradecimentos|dedicat[oó]ria|ep[ií]grafe'
    r'|contents|table\s+of\s+contents|summary|introduction|acknowledg(?:e)?ments|preface|foreword'
    r')$'
)
PDF_METADATA_JUNK_RE = re.compile(
    r'^(?:microsoft\s+(?:word|powerpoint|excel)\b|slide\s*\d+|apresenta[cç][aã]o\s*\d*|documento\s*\d*|sem\s+t[ií]tulo|untitled|c[oó]pia\s+de\b|sistema\s+acad[eê]mico\b|certificado\s+de\s+participa[cç][aã]o\s+no\s+curso\s+azul\b)',
    re.IGNORECASE,
)


def _is_pdf_title_noise_line(line: str) -> bool:
    cleaned = re.sub(r'\s+', ' ', str(line or '')).strip()
    if len(cleaned) < 4:
        return True
    if not re.search(r'[A-Za-z\u00C0-\u024F]{3,}', cleaned):
        return True
    if (
        is_screen_share_ui_title(cleaned)
        or is_domain_or_url_title(cleaned)
        or is_institutional_header_title(cleaned)
        or is_numbered_section_heading_title(cleaned)
    ):
        return True
    normalized = normalize_title_for_header_check(cleaned)
    if PDF_NOISE_TITLE_LINE_RE.match(normalized):
        return True
    return False


def extract_certificate_title_from_pdf_text(text: str) -> str | None:
    """Extract 'Certificado - <course/event title>' from certificate PDF text when unambiguous."""
    raw = str(text or '')
    if not raw.strip():
        return None
    normalized = normalize_title_for_header_check(raw)
    if not CERTIFICATE_CUE_RE.search(normalized):
        return None
    collapsed = re.sub(r'\s+', ' ', raw).strip()
    for pattern in CERTIFICATE_TITLE_PATTERNS:
        match = pattern.search(collapsed)
        if not match:
            continue
        extracted = re.sub(r'\s+', ' ', match.group('title')).strip(' :-–—')
        extracted = CERTIFICATE_TITLE_TRAILING_CLAUSE_RE.sub('', extracted).strip(' :-–—')
        if not extracted or not is_meaningful_original_title(extracted):
            continue
        candidate = sanitize_filename_component(f"Certificado - {extracted}", CANONICAL_TITLE_MAX_BYTES)
        if candidate and is_meaningful_original_title(candidate):
            return candidate
    return None


def _normalize_rejected_title_key(value: str) -> str:
    """Normalize a title or creator name ignoring accents and punctuation for rejection matching."""
    return re.sub(r'[^a-z0-9]+', ' ', normalize_title_for_header_check(value)).strip()


def extract_title_candidate_from_pdf_url(url_or_title: str) -> str | None:
    """Extract a readable title candidate from a PDF URL filename slug when meaningful."""
    raw = str(url_or_title or '').strip()
    if not raw:
        return None
    without_fragment = raw.split('#', 1)[0].split('?', 1)[0].strip()
    if '/' not in without_fragment:
        return None
    basename = unquote(without_fragment.rsplit('/', 1)[1]).strip()
    if not basename or not basename.lower().endswith('.pdf'):
        return None
    stem = basename[:-4].strip()
    if not stem:
        return None
    cleaned = re.sub(r'[_-]+', ' ', stem)
    cleaned = re.sub(r'\s+', ' ', cleaned).strip()
    if len(re.findall(r'[A-Za-z\u00C0-\u024F]{2,}', cleaned)) < 2:
        return None
    if PDF_URL_GENERIC_SLUG_RE.match(cleaned):
        return None
    candidate = sanitize_filename_component(cleaned, CANONICAL_TITLE_MAX_BYTES)
    if candidate and is_meaningful_original_title(candidate):
        return candidate
    return None


def _url_slug_base_for_text_match(slug_title: str) -> str:
    """Normalize a URL PDF slug without a trailing version marker for PDF text corroboration."""
    base = re.sub(r'\s+v\d+(?:\.\d+)*$', '', str(slug_title or '').strip(), flags=re.IGNORECASE).strip()
    return _normalize_rejected_title_key(base)


def _extract_title_candidate_from_single_page(page_text: str, rejected_norm: set[str]) -> str | None:
    cert_candidate = extract_certificate_title_from_pdf_text(page_text)
    if (
        cert_candidate
        and _normalize_rejected_title_key(cert_candidate) not in rejected_norm
    ):
        return cert_candidate

    raw_lines = [re.sub(r'\s+', ' ', line).strip() for line in page_text.splitlines()]
    lines = [line for line in raw_lines if line]
    if not lines:
        return None

    skip_heading_continuation = False
    for idx, line in enumerate(lines[:30]):
        if is_numbered_section_heading_title(line):
            skip_heading_continuation = True
            continue
        if skip_heading_continuation:
            if line[:1].islower():
                continue
            skip_heading_continuation = False
        if _is_pdf_title_noise_line(line):
            continue
        if _normalize_rejected_title_key(line) in rejected_norm:
            continue
        parts = [line]
        for next_line in lines[idx + 1 : idx + 3]:
            if _is_pdf_title_noise_line(next_line):
                break
            if _normalize_rejected_title_key(next_line) in rejected_norm:
                break
            if len(" ".join(parts)) + 1 + len(next_line) > CANONICAL_TITLE_MAX_BYTES:
                break
            if parts[-1].endswith(('.', '?', '!')) or next_line.startswith(('•', '-', '–', '“', '"')):
                break
            parts.append(next_line)
        candidate = sanitize_filename_component(" ".join(parts), CANONICAL_TITLE_MAX_BYTES)
        if (
            candidate
            and _normalize_rejected_title_key(candidate) not in rejected_norm
            and is_meaningful_original_title(candidate)
        ):
            return candidate
    return None


def extract_title_candidate_from_pdf_text(
    text: str,
    *,
    rejected_titles: Iterable[str] = (),
    source_url: str = "",
) -> str | None:
    """Extract a conservative work-title candidate from the opening text of a PDF."""
    rejected_norm = {
        _normalize_rejected_title_key(value)
        for value in rejected_titles
        if _normalize_rejected_title_key(value)
    }

    url_slug = extract_title_candidate_from_pdf_url(source_url) if source_url else None
    if url_slug and _normalize_rejected_title_key(url_slug) in rejected_norm:
        url_slug = None

    pages = str(text or '').split('\x0c')
    if pages:
        first_page_candidate = _extract_title_candidate_from_single_page(pages[0], rejected_norm)
        if first_page_candidate:
            if (
                url_slug
                and any(ch.isalpha() for ch in first_page_candidate)
                and first_page_candidate == first_page_candidate.upper()
            ):
                slug_base = _url_slug_base_for_text_match(url_slug)
                if slug_base and slug_base in _normalize_rejected_title_key(text):
                    return url_slug
            return first_page_candidate
        if url_slug:
            return url_slug

    for page_text in pages[1:]:
        candidate = _extract_title_candidate_from_single_page(page_text, rejected_norm)
        if candidate:
            return candidate
    return None


_PDF_BIN_UNSET = object()


def _normalize_rejected_title_keys(rejected_titles: Iterable[str]) -> list[str]:
    return sorted(
        {
            _normalize_rejected_title_key(value)
            for value in rejected_titles
            if _normalize_rejected_title_key(value)
        }
    )


def _write_json_atomic(target: str, payload: Any, *, error_message: str) -> None:
    """Persist JSON payload atomically via a PID-suffixed temp file."""
    parent_dir = os.path.dirname(target)
    tmp_path = f"{target}.tmp.{os.getpid()}"
    try:
        if parent_dir:
            os.makedirs(parent_dir, exist_ok=True)
        with open(tmp_path, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, ensure_ascii=False, indent=2, sort_keys=True)
        os.replace(tmp_path, target)
    except OSError as exc:
        logging.warning(error_message, target, exc)
        try:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)
        except OSError:
            pass


def _load_versioned_json_cache(path: str | None, *, default_path: str, version: int) -> dict[str, dict]:
    """Load a versioned JSON cache mapping string keys to dict entries."""
    target = path or default_path
    try:
        with open(target, "r", encoding="utf-8") as fh:
            payload = json.load(fh)
    except (OSError, ValueError):
        return {}
    if not isinstance(payload, dict):
        return {}
    raw_version = payload.get("version")
    if isinstance(raw_version, bool) or not isinstance(raw_version, int) or raw_version != version:
        return {}
    entries = payload.get("entries")
    if not isinstance(entries, dict):
        return {}
    return {k: v for k, v in entries.items() if isinstance(k, str) and isinstance(v, dict)}


def _save_versioned_json_cache(
    cache: dict[str, dict], path: str | None, *, default_path: str, version: int, error_message: str,
) -> None:
    """Persist a versioned JSON cache atomically."""
    _write_json_atomic(
        path or default_path,
        {"version": version, "entries": dict(cache or {})},
        error_message=error_message,
    )


def _get_stat_matched_cache_entry(
    file_path: str, cache: dict[str, dict], *, stat_result: os.stat_result | None = None,
) -> dict | None:
    """Return cached entry when file_path exists in cache and matches size and mtime_ns."""
    cache_key = _normalize_cache_path(file_path)
    entry = cache.get(cache_key)
    if not isinstance(entry, dict):
        return None
    try:
        file_stat = stat_result or os.stat(cache_key)
    except OSError:
        return None
    if entry.get("size") != file_stat.st_size or entry.get("mtime_ns") != getattr(file_stat, "st_mtime_ns", None):
        return None
    return entry


def _store_stat_cache_entry(
    cache: dict[str, dict], cache_key: str, file_stat: os.stat_result, **fields: Any,
) -> None:
    """Store a cache entry annotated with file size and mtime_ns metadata."""
    cache[_normalize_cache_path(cache_key)] = {"size": file_stat.st_size, "mtime_ns": file_stat.st_mtime_ns, **fields}


def load_pdf_title_cache(path: str | None = None) -> dict[str, dict]:
    """Load versioned PDF title extraction cache from disk."""
    return _load_versioned_json_cache(path, default_path=PDF_TITLE_CACHE_FILE, version=PDF_TITLE_CACHE_VERSION)


def save_pdf_title_cache(cache: dict[str, dict], path: str | None = None) -> None:
    """Persist versioned PDF title extraction cache atomically."""
    _save_versioned_json_cache(
        cache, path, default_path=PDF_TITLE_CACHE_FILE, version=PDF_TITLE_CACHE_VERSION,
        error_message="[TITULO-REPARO] Failed to save PDF title cache to '%s': %s",
    )


def load_ocr_status_cache(path: str | None = None) -> dict[str, dict]:
    """Load versioned PDF OCR status cache from disk."""
    return _load_versioned_json_cache(path, default_path=OCR_STATUS_CACHE_FILE, version=OCR_STATUS_CACHE_VERSION)


def save_ocr_status_cache(cache: dict[str, dict], path: str | None = None) -> None:
    """Persist versioned PDF OCR status cache atomically."""
    _save_versioned_json_cache(
        cache, path, default_path=OCR_STATUS_CACHE_FILE, version=OCR_STATUS_CACHE_VERSION,
        error_message="[OCR-AUDIT] Failed to save OCR cache to '%s': %s",
    )


def _get_cached_ocr_status(
    pdf_path: str,
    ocr_cache: dict[str, dict],
    *,
    stat_result: os.stat_result | None = None,
) -> tuple[bool, bool | None]:
    """Return (hit, has_ocr) when cached entry matches file size and mtime_ns."""
    entry = _get_stat_matched_cache_entry(pdf_path, ocr_cache, stat_result=stat_result)
    if entry is None:
        return False, None
    has_ocr = entry.get("has_ocr")
    if not isinstance(has_ocr, bool):
        return False, None
    return True, has_ocr


def _store_cached_ocr_status(
    ocr_cache: dict[str, dict],
    cache_key: str,
    stat: os.stat_result,
    has_ocr: bool,
) -> None:
    _store_stat_cache_entry(ocr_cache, cache_key, stat, has_ocr=bool(has_ocr))


def text_has_usable_ocr(text: str, *, min_words: int = NO_OCR_MIN_WORDS) -> bool:
    """Return True when extracted PDF text contains at least min_words alphabetic words."""
    words = re.findall(r'[A-Za-z\u00C0-\u024F]{3,}', str(text or ''))
    return len(words) >= min_words


def pdf_has_ocr_text(
    pdf_path: str,
    *,
    pdftotext_bin: str | None | object = _PDF_BIN_UNSET,
    ocr_cache: dict[str, dict] | None = None,
) -> bool | None:
    """Return True if PDF has usable OCR/text, False if not, or None if unreadable."""
    if not pdf_path or not os.path.exists(pdf_path):
        return None

    cache_key = ""
    stat_result: os.stat_result | None = None
    if ocr_cache is not None:
        cache_key = _normalize_cache_path(pdf_path)
        try:
            stat_result = os.stat(cache_key)
        except OSError:
            return None
        hit, cached_val = _get_cached_ocr_status(cache_key, ocr_cache, stat_result=stat_result)
        if hit:
            return cached_val

    resolved_pdftotext = (
        shutil.which("pdftotext") if pdftotext_bin is _PDF_BIN_UNSET else pdftotext_bin
    )
    if not resolved_pdftotext:
        return None

    try:
        first = subprocess.run(
            [resolved_pdftotext, "-f", "1", "-l", "5", pdf_path, "-"],
            capture_output=True,
            text=True,
            timeout=OCR_PDFTOTEXT_TIMEOUT_SECONDS,
            check=False,
        )
    except Exception as exc:
        logging.debug("[OCR-AUDIT] pdftotext (p1-5) failed on '%s': %s", pdf_path, exc)
        return None

    if first.returncode != 0:
        return None

    has_ocr = text_has_usable_ocr(first.stdout)
    if not has_ocr:
        try:
            second = subprocess.run(
                [resolved_pdftotext, "-f", "6", "-l", "15", pdf_path, "-"],
                capture_output=True,
                text=True,
                timeout=OCR_PDFTOTEXT_TIMEOUT_SECONDS,
                check=False,
            )
            if second.returncode == 0 and text_has_usable_ocr(second.stdout):
                has_ocr = True
        except subprocess.TimeoutExpired:
            logging.debug("[OCR-AUDIT] pdftotext (p6-15) timed out on '%s'", pdf_path)
            return None
        except Exception as exc:
            logging.debug("[OCR-AUDIT] pdftotext (p6-15) failed on '%s': %s", pdf_path, exc)

    if ocr_cache is not None and stat_result is not None:
        _store_cached_ocr_status(ocr_cache, cache_key, stat_result, has_ocr)
    return has_ocr


def _get_cached_pdf_title(
    pdf_path: str,
    pdf_title_cache: dict[str, dict],
    *,
    rejected_key: list[str],
    allow_pdf_metadata: bool,
    source_url: str = "",
    stat_result: os.stat_result | None = None,
) -> tuple[bool, tuple[str | None, str]]:
    """Return (hit, (candidate_title, source)) when cached entry matches file metadata and options."""
    entry = _get_stat_matched_cache_entry(pdf_path, pdf_title_cache, stat_result=stat_result)
    if entry is None:
        return False, (None, "")
    if (
        entry.get("allow_pdf_metadata") is not bool(allow_pdf_metadata)
        or entry.get("rejected_titles") != rejected_key
        or entry.get("source_url", "") != str(source_url or "")
    ):
        return False, (None, "")
    title = entry.get("title")
    source = entry.get("source")
    if (title is not None and not isinstance(title, str)) or not isinstance(source, str):
        return False, (None, "")
    return True, (title, source)


def _store_cached_pdf_title(
    pdf_title_cache: dict[str, dict],
    cache_key: str,
    stat: os.stat_result,
    *,
    allow_pdf_metadata: bool,
    rejected_key: list[str],
    title: str | None,
    source: str,
    source_url: str = "",
) -> None:
    _store_stat_cache_entry(
        pdf_title_cache,
        cache_key,
        stat,
        allow_pdf_metadata=bool(allow_pdf_metadata),
        rejected_titles=list(rejected_key),
        source_url=str(source_url or ""),
        title=title,
        source=source,
    )


def extract_title_candidate_from_pdf(
    pdf_path: str,
    *,
    rejected_titles: Iterable[str] = (),
    allow_pdf_metadata: bool = True,
    source_url: str = "",
    pdftotext_bin: str | None | object = _PDF_BIN_UNSET,
    pdfinfo_bin: str | None | object = _PDF_BIN_UNSET,
    pdf_title_cache: dict[str, dict] | None = None,
) -> tuple[str | None, str]:
    """Return (candidate_title, source) from local PDF metadata or opening page text."""
    if not pdf_path or not os.path.exists(pdf_path):
        return None, ""

    rejected_key = _normalize_rejected_title_keys(rejected_titles)
    rejected_norm = set(rejected_key)
    cache_key = ""
    stat_result: os.stat_result | None = None
    if pdf_title_cache is not None:
        cache_key = _normalize_cache_path(pdf_path)
        try:
            stat_result = os.stat(cache_key)
        except OSError:
            return None, ""
        hit, cached_result = _get_cached_pdf_title(
            cache_key,
            pdf_title_cache,
            rejected_key=rejected_key,
            allow_pdf_metadata=allow_pdf_metadata,
            source_url=source_url,
            stat_result=stat_result,
        )
        if hit:
            return cached_result

    cacheable = True
    pdf_text = ""
    resolved_pdftotext = (
        shutil.which("pdftotext") if pdftotext_bin is _PDF_BIN_UNSET else pdftotext_bin
    )
    if not resolved_pdftotext:
        cacheable = False
    else:
        try:
            extracted = subprocess.run(
                [resolved_pdftotext, "-f", "1", "-l", "2", pdf_path, "-"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            if extracted.returncode == 0:
                pdf_text = extracted.stdout
                if is_screen_share_ui_title(pdf_text):
                    if pdf_title_cache is not None and stat_result is not None and cacheable:
                        _store_cached_pdf_title(
                            pdf_title_cache,
                            cache_key,
                            stat_result,
                            allow_pdf_metadata=allow_pdf_metadata,
                            rejected_key=rejected_key,
                            title=None,
                            source="screen_share_manual_review",
                            source_url=source_url,
                        )
                    return None, "screen_share_manual_review"
        except Exception as exc:
            cacheable = False
            logging.debug("[TITULO-REPARO] pdftotext failed on '%s': %s", pdf_path, exc)

    if allow_pdf_metadata:
        resolved_pdfinfo = (
            shutil.which("pdfinfo") if pdfinfo_bin is _PDF_BIN_UNSET else pdfinfo_bin
        )
        if not resolved_pdfinfo:
            cacheable = False
        else:
            try:
                info = subprocess.run(
                    [resolved_pdfinfo, pdf_path],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                if info.returncode == 0:
                    for line in info.stdout.splitlines():
                        if line.startswith("Title:"):
                            raw_title = line.split(":", 1)[1].strip()
                            cleaned = sanitize_filename_component(raw_title, CANONICAL_TITLE_MAX_BYTES)
                            if (
                                cleaned
                                and not PDF_METADATA_JUNK_RE.match(cleaned)
                                and _normalize_rejected_title_key(cleaned) not in rejected_norm
                                and is_meaningful_original_title(cleaned)
                            ):
                                if pdf_title_cache is not None and stat_result is not None and cacheable:
                                    _store_cached_pdf_title(
                                        pdf_title_cache,
                                        cache_key,
                                        stat_result,
                                        allow_pdf_metadata=allow_pdf_metadata,
                                        rejected_key=rejected_key,
                                        title=cleaned,
                                        source="pdf_metadata",
                                        source_url=source_url,
                                    )
                                return cleaned, "pdf_metadata"
            except Exception as exc:
                cacheable = False
                logging.debug("[TITULO-REPARO] pdfinfo failed on '%s': %s", pdf_path, exc)

    result: tuple[str | None, str] = (None, "")
    if pdf_text:
        candidate = extract_title_candidate_from_pdf_text(
            pdf_text,
            rejected_titles=rejected_titles,
            source_url=source_url,
        )
        if candidate:
            result = (candidate, "pdf_first_page")
    if not result[0] and source_url:
        url_slug = extract_title_candidate_from_pdf_url(source_url)
        if url_slug and _normalize_rejected_title_key(url_slug) not in rejected_norm:
            result = (url_slug, "url_pdf_slug")

    if pdf_title_cache is not None and stat_result is not None and cacheable:
        _store_cached_pdf_title(
            pdf_title_cache,
            cache_key,
            stat_result,
            allow_pdf_metadata=allow_pdf_metadata,
            rejected_key=rejected_key,
            title=result[0],
            source=result[1],
            source_url=source_url,
        )

    return result


_EXTRACT_PDF_TITLE_IMPL = extract_title_candidate_from_pdf


def plan_institutional_title_repairs(
    attachments: list[dict],
    parent_items_by_key: dict[str, dict],
    *,
    include_pdf_fallback: bool = True,
    dismissed_parent_keys: Iterable[str] = (),
    pdf_title_cache: dict[str, dict] | None = None,
) -> list[dict]:
    """Plan retroactive title repairs for parent items with unverified institutional/header, empty, or creator-name titles."""
    dismissed_set = set(dismissed_parent_keys or ())
    attachments_by_parent: dict[str, list[dict]] = {}
    for item in attachments:
        data = item.get('data', {})
        parent_key = data.get('parentItem')
        if parent_key and attachment_is_pdf(item):
            attachments_by_parent.setdefault(parent_key, []).append(item)

    use_default_extractor = extract_title_candidate_from_pdf is _EXTRACT_PDF_TITLE_IMPL
    # Phase 1: collect eligible parents, serve fast paths and cache hits, and queue uncached PDF jobs.
    parent_entries: list[dict] = []
    uncached_jobs: list[tuple[str, list[str], bool, str, bool]] = []

    for parent_key, parent_item in parent_items_by_key.items():
        if parent_key in dismissed_set:
            continue
        bad_reason = classify_bad_parent_title_reason(parent_item)
        if not bad_reason:
            continue
        parent_data = parent_item.get('data', parent_item)
        old_title = str(parent_data.get('title') or '').strip()
        rejected_titles = parent_creator_names(parent_item) + ([old_title] if old_title else [])

        parent_attachments = attachments_by_parent.get(parent_key, [])
        chosen_title = ""
        chosen_source = ""
        chosen_att_key = ""
        source_url = str(parent_data.get('url') or old_title or '').strip() if bad_reason == "domain_or_url" else ""
        pdf_candidates: list[tuple] = []

        if bad_reason == "pdf_title_prefix":
            stripped = strip_pdf_title_prefix(old_title)
            if stripped and is_meaningful_original_title(stripped):
                chosen_title = stripped
                chosen_source = "strip_pdf_prefix"
                if parent_attachments:
                    chosen_att_key = (
                        parent_attachments[0].get('key')
                        or parent_attachments[0].get('data', {}).get('key')
                        or ""
                    )
        else:
            for att in parent_attachments:
                att_key = att.get('key') or att.get('data', {}).get('key') or ""
                raw_name = os.path.basename(
                    get_filename_from_item(att) or att.get('data', {}).get('title') or ''
                )
                stem = Path(canonical_duplicate_filename(raw_name)).stem.strip() if raw_name else ""
                if stem and should_preserve_original_title_over_parent(parent_item, stem):
                    chosen_title = stem
                    chosen_source = "attachment_filename"
                    chosen_att_key = att_key
                    break

            if not chosen_title and include_pdf_fallback:
                allow_pdf_metadata = bad_reason != "section_heading"
                rejected_key = _normalize_rejected_title_keys(rejected_titles) if pdf_title_cache is not None else []
                for att in parent_attachments:
                    att_key = att.get('key') or att.get('data', {}).get('key') or ""
                    att_data = att.get('data', {})
                    local_path = None
                    if att_data.get('linkMode') == 'linked_file':
                        local_path = get_attachment_file_path(att)
                    elif att_key:
                        key_dir = resolve_local_storage_key_dir(att_key)
                        local_path = get_latest_pdf_path(key_dir) if key_dir else None
                    if not local_path or not os.path.exists(local_path):
                        continue
                    if use_default_extractor:
                        if pdf_title_cache is not None:
                            hit, (candidate, source) = _get_cached_pdf_title(
                                local_path,
                                pdf_title_cache,
                                rejected_key=rejected_key,
                                allow_pdf_metadata=allow_pdf_metadata,
                                source_url=source_url,
                            )
                        else:
                            hit, candidate, source = False, None, ""
                        if hit:
                            if candidate and should_preserve_original_title_over_parent(parent_item, candidate):
                                if not pdf_candidates:
                                    chosen_title = candidate
                                    chosen_source = source
                                    chosen_att_key = att_key
                                else:
                                    pdf_candidates.append(("hit", att_key, candidate, source))
                                break
                            continue
                    job_idx = len(uncached_jobs)
                    uncached_jobs.append(
                        (
                            local_path,
                            rejected_titles,
                            allow_pdf_metadata,
                            source_url,
                            use_default_extractor,
                        )
                    )
                    pdf_candidates.append(("job", att_key, job_idx))

        parent_entries.append(
            {
                "parent_key": parent_key,
                "parent_item": parent_item,
                "parent_attachments": parent_attachments,
                "bad_reason": bad_reason,
                "old_title": old_title,
                "source_url": source_url,
                "chosen_title": chosen_title,
                "chosen_source": chosen_source,
                "chosen_att_key": chosen_att_key,
                "pdf_candidates": pdf_candidates,
            }
        )

    # Phase 2: extract uncached PDFs concurrently with isolated per-call caches.
    job_results: list[tuple[str | None, str, dict[str, dict] | None]] = []
    if uncached_jobs:
        pdftotext_bin: str | None = None
        pdfinfo_bin: str | None = None
        if use_default_extractor:
            pdftotext_bin = shutil.which("pdftotext")
            if any(job[2] for job in uncached_jobs):
                pdfinfo_bin = shutil.which("pdfinfo")

        def _extract_title_job(
            job: tuple[str, list[str], bool, str, bool],
        ) -> tuple[str | None, str, dict[str, dict] | None]:
            local_path, rejected_titles, allow_pdf_metadata, source_url, is_default = job
            if is_default:
                local_cache: dict[str, dict] | None = {} if pdf_title_cache is not None else None
                candidate, source = extract_title_candidate_from_pdf(
                    local_path,
                    rejected_titles=rejected_titles,
                    allow_pdf_metadata=allow_pdf_metadata,
                    source_url=source_url,
                    pdftotext_bin=pdftotext_bin,
                    pdfinfo_bin=pdfinfo_bin,
                    pdf_title_cache=local_cache,
                )
                return candidate, source, local_cache
            candidate, source = extract_title_candidate_from_pdf(
                local_path,
                rejected_titles=rejected_titles,
                allow_pdf_metadata=allow_pdf_metadata,
            )
            return candidate, source, None

        with ThreadPoolExecutor(max_workers=OCR_SCAN_WORKERS) as executor:
            job_results = list(executor.map(_extract_title_job, uncached_jobs))

    # Phase 3: merge caches on the main thread and assemble repairs in deterministic parent order.
    repairs: list[dict] = []
    for entry in parent_entries:
        parent_key = entry["parent_key"]
        parent_item = entry["parent_item"]
        parent_attachments = entry["parent_attachments"]
        bad_reason = entry["bad_reason"]
        old_title = entry["old_title"]
        source_url = entry["source_url"]
        chosen_title = entry["chosen_title"]
        chosen_source = entry["chosen_source"]
        chosen_att_key = entry["chosen_att_key"]

        if bad_reason != "pdf_title_prefix":
            if not chosen_title:
                for cand in entry["pdf_candidates"]:
                    if cand[0] == "hit":
                        _, att_key, candidate, source = cand
                        chosen_title = candidate
                        chosen_source = source
                        chosen_att_key = att_key
                        break
                    _, att_key, job_idx = cand
                    candidate, source, local_cache = job_results[job_idx]
                    if pdf_title_cache is not None and local_cache:
                        pdf_title_cache.update(local_cache)
                    if candidate and should_preserve_original_title_over_parent(parent_item, candidate):
                        chosen_title = candidate
                        chosen_source = source
                        chosen_att_key = att_key
                        break

            if not chosen_title and source_url:
                slug_candidate = extract_title_candidate_from_pdf_url(source_url)
                if slug_candidate and should_preserve_original_title_over_parent(parent_item, slug_candidate):
                    chosen_title = slug_candidate
                    chosen_source = "url_pdf_slug"
                    if parent_attachments:
                        chosen_att_key = (
                            parent_attachments[0].get('key')
                            or parent_attachments[0].get('data', {}).get('key')
                            or ""
                        )

        if chosen_title:
            repairs.append(
                {
                    "parent_key": parent_key,
                    "attachment_key": chosen_att_key,
                    "old_title": old_title,
                    "new_title": chosen_title,
                    "source": chosen_source,
                    "clear_creators": has_only_garbage_scraped_creators(parent_item),
                }
            )
    return repairs


_REPAIR_FAILURE_STAGE_I18N_KEYS = {
    "title_repair": "repair.stage.title_repair",
    "catalog_enrichment": "repair.stage.catalog_enrichment",
    "review_tag_add": "repair.stage.review_tag_add",
    "review_tag_remove": "repair.stage.review_tag_remove",
}

_API_KEY_INLINE_RE = re.compile(
    r"(?i)(zotero-api-key\s*[:=]\s*|api[_-]?key\s*[:=]\s*|[?&]key=)([^\s,;\"'&]+)"
)


def _format_repair_write_error(error: object) -> str:
    """Format a Zotero write failure reason safely without leaking credentials."""
    if isinstance(error, dict):
        code = error.get("code")
        msg = str(error.get("message") or "").strip()
        if code is not None and msg:
            raw = f"HTTP {code}: {msg}"
        elif msg:
            raw = msg
        elif code is not None:
            raw = f"HTTP {code}"
        else:
            raw = str(error)
    elif error is None:
        raw = "Unknown Zotero API write error"
    else:
        raw = str(error).strip() or type(error).__name__

    cleaned = " ".join(raw.split())
    for secret in (API_KEY, os.environ.get("ZOTERO_API_KEY", "")):
        if secret:
            cleaned = _redact_secret(cleaned, secret)
    cleaned = _API_KEY_INLINE_RE.sub(r"\1***", cleaned)
    return cleaned


def _record_repair_write_failure(
    stats: dict,
    *,
    stage: str,
    item_key: str,
    error: object,
) -> dict:
    """Record a structured Zotero API write failure entry and increment the counter in stats."""
    stats.setdefault("repair_write_failures", 0)
    if not isinstance(stats.get("repair_write_failure_items"), list):
        stats["repair_write_failure_items"] = []
    entry = {
        "stage": stage,
        "item_key": str(item_key),
        "error": _format_repair_write_error(error),
    }
    stats["repair_write_failure_items"].append(entry)
    stats["repair_write_failures"] = int(stats.get("repair_write_failures", 0) or 0) + 1
    return entry


def _localize_repair_failure_stage(stage: str) -> str:
    """Return a localized label for a repair write failure stage."""
    i18n_key = _REPAIR_FAILURE_STAGE_I18N_KEYS.get(stage)
    if i18n_key:
        return i18n.t(i18n_key)
    return stage


def repair_institutional_parent_titles(
    zot: zotero.Zotero | None,
    attachments: list[dict],
    parent_items_by_key: dict[str, dict],
    stats: dict,
    *,
    apply: bool = True,
    include_pdf_fallback: bool = True,
    dismissed_parent_keys: Iterable[str] = (),
    pdf_title_cache: dict[str, dict] | None = None,
    pdf_title_cache_path: str | None = None,
) -> list[dict]:
    """Repair existing parent items whose titles were scraped from institutional/header lines."""
    stats.setdefault('repaired_institutional_titles', 0)
    stats.setdefault('repair_write_failures', 0)
    stats.setdefault('repair_write_failure_items', [])
    cache_before = dict(pdf_title_cache) if pdf_title_cache is not None else None
    planned = plan_institutional_title_repairs(
        attachments,
        parent_items_by_key,
        include_pdf_fallback=include_pdf_fallback,
        dismissed_parent_keys=dismissed_parent_keys,
        pdf_title_cache=pdf_title_cache,
    )
    if pdf_title_cache is not None and pdf_title_cache != cache_before:
        save_pdf_title_cache(pdf_title_cache, path=pdf_title_cache_path)
    if not planned or not apply or zot is None:
        return planned

    pending: list[dict] = []
    for entry in planned:
        parent_key = entry["parent_key"]
        parent_item = parent_items_by_key.get(parent_key)
        if not parent_item:
            continue
        parent_data = dict(parent_item.get('data', parent_item))
        parent_data['title'] = entry["new_title"]
        if entry.get("clear_creators"):
            parent_data['creators'] = []
        pending.append(
            {
                "key": parent_key,
                "payload": parent_data,
                "plan_entry": entry,
                "parent_item": parent_item,
            }
        )

    if not pending:
        return []

    def _rebuild_title_on_conflict(batch_entry: dict, fresh_item: dict) -> dict | None | bool:
        fresh_data = dict(fresh_item.get("data") or fresh_item)
        if fresh_data.get("deleted"):
            return False
        want_clear = bool(
            batch_entry["plan_entry"].get("clear_creators")
            and has_only_garbage_scraped_creators(fresh_item)
        )
        if fresh_data.get("title") == batch_entry["plan_entry"]["new_title"] and not want_clear:
            return None
        fresh_data["title"] = batch_entry["plan_entry"]["new_title"]
        if want_clear:
            fresh_data["creators"] = []
        return fresh_data

    batch_result = update_zotero_items_batch(
        zot,
        pending,
        rebuild_on_conflict=_rebuild_title_on_conflict,
    )

    applied: list[dict] = []
    for item_entry in pending:
        parent_key = item_entry["key"]
        plan_entry = item_entry["plan_entry"]
        parent_item = item_entry["parent_item"]
        confirmed_info = batch_result["confirmed"].get(parent_key)
        if confirmed_info is None:
            exc = batch_result["failed"].get(parent_key)
            failure = _record_repair_write_failure(
                stats,
                stage="title_repair",
                item_key=parent_key,
                error=exc,
            )
            logging.warning(
                "[TITULO-REPARO] Failed to update title of %s: %s",
                parent_key,
                failure["error"],
            )
            continue
        updated_data = dict(confirmed_info["data"])
        if confirmed_info["version"] is not None:
            updated_data["version"] = confirmed_info["version"]
            if "version" in parent_item:
                parent_item["version"] = confirmed_info["version"]
        parent_item['data'] = updated_data
        stats['repaired_institutional_titles'] += 1
        applied.append(plan_entry)
        logging.info(
            "[TITULO-REPARO] Title restored on %s (%s): '%s' -> '%s'.",
            parent_key,
            plan_entry["source"],
            plan_entry["old_title"],
            plan_entry["new_title"],
        )
    return applied


_PORTUGUESE_MONTHS = {
    "jan": "01",
    "janeiro": "01",
    "fev": "02",
    "fevereiro": "02",
    "mar": "03",
    "marco": "03",
    "abr": "04",
    "abril": "04",
    "mai": "05",
    "maio": "05",
    "jun": "06",
    "junho": "06",
    "jul": "07",
    "julho": "07",
    "ago": "08",
    "agosto": "08",
    "set": "09",
    "setembro": "09",
    "out": "10",
    "outubro": "10",
    "nov": "11",
    "novembro": "11",
    "dez": "12",
    "dezembro": "12",
}
_PORTUGUESE_TITLE_LOWER_WORDS = frozenset({
    "a",
    "as",
    "o",
    "os",
    "de",
    "da",
    "das",
    "do",
    "dos",
    "e",
    "em",
    "na",
    "nas",
    "no",
    "nos",
    "para",
    "por",
    "com",
    "sem",
    "um",
    "uma",
    "ao",
    "aos",
    "à",
    "às",
    "ou",
})
_CATALOG_CARD_COMPACT_CUE_RE = re.compile(
    r"(?:fichacatalograf[il1]ca|dadosinternacionaisdecatalogacao|"
    r"catalogacaonapublicacao|catalogacaonafonte|cipbrasil)"
)
_CATALOG_CARD_STOP_LINE_RE = re.compile(
    r"^(?:[ií]ndices?\s+para\s+cat[aá]logo|reservados\s+todos|todos\s+os\s+direitos|"
    r"impresso\s+no\s+brasil|copyright\b|©|\u00a9|sac\b|rua\b|av\.?\b|avenida\b|"
    r"tel\.?:|fone:|cep\b|fax:|e-?mail:|www\.|http|harpercollins\s+brasil\s+[eé])",
    re.IGNORECASE,
)
_CATALOG_CARD_PREAMBLE_SKIP_RE = re.compile(
    r"^(?:ficha\s+catalogr[aá]f[il1]ca|dados\s+internacionais|cip[\s-]+bras[ií]l|"
    r"cat[ao]loga[cç][aã]o[\s-]+na[\s-]+(?:fonte|publica[cç][aã]o)|"
    r"sindicato\s+nacional|c[aâ]mara\s+brasileira|\(?\s*preparada\s+pelo|"
    r"\(?\s*benitez|\(?\s*biblioteca\b|\(?\s*cataloga[cç][aã]o|"
    r"elaborada\s+por|respons[aá]vel\s*:|\d+[\s.-]*ed\.?$|reimpress[aã]o)",
    re.IGNORECASE,
)
_CATALOG_CARD_ISSN_RE = re.compile(r"\bISSN\b\s*[:–—-]?\s*(\d{4}\s*[-–—]\s*\d{3}[\dXx])", re.IGNORECASE)
_CATALOG_CARD_ISBN_RE = re.compile(
    r"\bISBN\b\s*[:–—-]?\s*(97[89][-\s]?\d{1,5}[-\s]?\d{1,7}[-\s]?\d{1,7}[-\s]?[\dXx]"
    r"|\d{1,5}[-\s]?\d{1,7}[-\s]?\d{1,7}[-\s]?[\dXx])",
    re.IGNORECASE,
)
_CATALOG_CARD_CLASS_RE = re.compile(r"\b(?:CDD|CDU)\s*[:–—;.-]?\s*\d", re.IGNORECASE)
_CATALOG_CARD_CRB_RE = re.compile(r"\bCRB\b", re.IGNORECASE)
_CATALOG_CARD_CUTTER_RE = re.compile(r"^\s*([A-Z]\d{2,4}[a-z]{0,2})\s*$")
_CATALOG_CARD_CUTTER_PREFIX_RE = re.compile(r"^[A-Z]\d{2,4}[a-z]{0,2}\s+")
_CATALOG_CARD_IMPRINT_RE = re.compile(
    r"([A-ZÀ-Ý][A-Za-zÀ-ÿ\s'’-]{2,36}(?:,\s*[A-Z]{2})?)\s*:\s*"
    r"([^\n,;/:]{2,70}?)\s*,\s*(?:([A-Za-zçÇ]{3,9})\.?\s*)?((?:19|20)\d{2})\b"
)
_CATALOG_CARD_IMPRINT_COMMA_RE = re.compile(
    r"([A-ZÀ-Ý][A-Za-zÀ-ÿ\s'’-]{2,30}(?:,\s*[A-Z]{2})?)\s*,\s*"
    r"([A-ZÀ-Ý][A-Za-zÀ-ÿ.\s'’&-]{2,45}?)\s*,\s*((?:19|20)\d{2})\b(?!\s*[–—-]\s*\d{4})"
)
_CATALOG_CARD_PLACEHOLDER_RE = re.compile(r"^\[?\s*s\.?\s*[nl]\.?\s*\]?\.?$", re.IGNORECASE)
_CATALOG_CARD_SLASH_SEP_RE = re.compile(r"(?:\s/\s|\s/\s*$|\s*\|\s*)")
_CATALOG_CARD_LIBRARIAN_LINE_RE = re.compile(
    r"^(?:elabora(?:[cç][aã]o\s*:|d[ao]\s+(?:por|pel[ao]s?)\b)|biblioteca\b|escola\s+de\s+enfermagem\b)",
    re.IGNORECASE,
)
_CATALOG_CARD_GENERIC_PROCEEDINGS_RE = re.compile(
    r"^(?:livro\s+de\s+resumos|anais|caderno\s+de\s+resumos|resumos)$",
    re.IGNORECASE,
)
_CATALOG_CARD_THESIS_RE = re.compile(
    r"\b(Disserta[cç][aã]o|Tese|Monografia|Trabalho\s+de\s+Conclus[aã]o\s+de\s+Curso)\s*"
    r"\(([^)]{2,80})\)\s*[–—-]\s*([^\n]+)",
    re.IGNORECASE,
)
_CATALOG_CARD_DATE_MONTH_YEAR_RE = re.compile(
    r"\b(jan|janeiro|fev|fevereiro|mar|mar[cç]o|abr|abril|mai|maio|jun|junho|"
    r"jul|julho|ago|agosto|set|setembro|out|outubro|nov|novembro|dez|dezembro)"
    r"\.?\s*(?:de\s+)?((?:19|20)\d{2})\b",
    re.IGNORECASE,
)
_CATALOG_CARD_PAGES_RE = re.compile(r"\b(\d{2,4})\s*(?:p\.|f\.)(?=\s|$|[;,])")
_CATALOG_CARD_EDITION_RE = re.compile(r"\b(\d{1,2})\.\s*ed\b", re.IGNORECASE)
_CATALOG_CARD_ISSUE_RE = re.compile(r"\bn(?:[º°]|\.?)\s*(\d{1,4})\b", re.IGNORECASE)
_CATALOG_CARD_VOLUME_RE = re.compile(r"\b(?:vol\.?|v\.)\s*(\d{1,4})\b", re.IGNORECASE)
_CATALOG_CARD_AUTHOR_HEADING_RE = re.compile(
    r"^([A-ZÀ-Ý][A-Za-zÀ-ÿ'’-]+(?:\s+(?:de|da|do|das|dos|e)\s+[A-ZÀ-Ý][A-Za-zÀ-ÿ'’-]+)?),\s+"
    r"([A-ZÀ-Ý][A-Za-zÀ-ÿ.\s'’-]{1,50}?(?:\s+(?:dos|das|de|da|do))?)"
    r"(?:\s*,\s*\d{4}\s*[–—-]\s*(?:\d{4})?)?"
    r"(?:\s+et\s+al\.?)?"
    r"(?:\s*\(\s*(?:Org|Orgs|Coord|Coords|Ed|Eds)\.?\s*\))?"
    r"\.?$"
)
_CATALOG_CARD_AUTHOR_TRAILING_PARTICLE_RE = _CATALOG_CARD_AUTHOR_HEADING_RE
_CATALOG_CARD_TRACING_ITEM_RE = re.compile(
    r"\b(?:I|II|III|IV|V|VI|VII|VIII|IX|X)\.\s+"
    r"([A-ZÀ-Ý][^.;]{2,80}?)(?=\.\s*(?:[IVX]+\.|\d|$|CDD|CDU|\n)|$)"
)
_CATALOG_CARD_TRACING_SKIP_RE = re.compile(
    r"^(?:t[ií]tulo|s[eé]rie|orientador|co[\s-]?orientador|disserta[cç][aã]o|tese|"
    r"monografia|brasil|psicologia|educa[cç][aã]o|ci[eê]ncias|hist[oó]ria|filosofia|"
    r"sociologia|economia|direito|escola\s+de|programa\s+de|universidade\s+federal\s+de)",
    re.IGNORECASE,
)


def _compact_norm(text: str) -> str:
    """Normalize text by stripping accents, lowercasing, and removing whitespace."""
    return re.sub(r"\s+", "", normalize_title_for_header_check(text))


def _smart_portuguese_title_case(value: str) -> str:
    """Convert ALL-CAPS Portuguese titles to readable title case while leaving mixed-case text intact."""
    cleaned = re.sub(r"\s+", " ", str(value or "")).strip()
    if not cleaned:
        return ""
    letters = [ch for ch in cleaned if ch.isalpha()]
    if not letters or sum(1 for ch in letters if ch.isupper()) / len(letters) < 0.85:
        return cleaned
    words = cleaned.split(" ")
    out: list[str] = []
    for idx, word in enumerate(words):
        if len(word) <= 4 and word.isupper() and word in {"DSM", "SUS", "CFP", "CRB", "ABNT", "NBR", "UNEB", "UFBA", "USP", "PUC", "ISSN", "ISBN", "II", "III", "IV", "VI"}:
            out.append(word)
            continue
        lower = word.lower()
        if idx > 0 and not out[-1].endswith((":", "-", "–", "—", ".")) and lower in _PORTUGUESE_TITLE_LOWER_WORDS:
            out.append(lower)
        else:
            out.append(lower[:1].upper() + lower[1:])
    return " ".join(out)


def _clean_catalog_isbn(raw: str) -> str:
    cleaned = re.sub(r"[^0-9Xx-]", "", str(raw or "")).strip("-")
    digits = re.sub(r"[^0-9Xx]", "", cleaned)
    if len(digits) not in (10, 13):
        return ""
    return cleaned.upper()


def _clean_catalog_issn(raw: str) -> str:
    digits = re.sub(r"[^0-9Xx]", "", str(raw or "")).upper()
    if len(digits) != 8:
        return ""
    return f"{digits[:4]}-{digits[4:]}"


def _parse_catalog_date(text: str, imprint_year: str = "", imprint_month: str = "") -> str:
    if imprint_year:
        if imprint_month:
            m_norm = normalize_title_for_header_check(imprint_month).rstrip(".")
            mm = _PORTUGUESE_MONTHS.get(m_norm) or _PORTUGUESE_MONTHS.get(m_norm[:3])
            if mm:
                return f"{imprint_year}-{mm}"
        return imprint_year
    m_my = _CATALOG_CARD_DATE_MONTH_YEAR_RE.search(text)
    if m_my:
        m_norm = normalize_title_for_header_check(m_my.group(1)).rstrip(".")
        mm = _PORTUGUESE_MONTHS.get(m_norm) or _PORTUGUESE_MONTHS.get(m_norm[:3])
        if mm:
            return f"{m_my.group(2)}-{mm}"
    m_yr = re.search(r"\b((?:19|20)\d{2})\b", text)
    return m_yr.group(1) if m_yr else ""


def _parse_catalog_person_or_org(raw_name: str, creator_type: str = "author") -> dict | None:
    cleaned = re.sub(r"\s+", " ", str(raw_name or "")).strip(" .;:,–—-[]")
    if not cleaned or len(cleaned) < 4 or len(cleaned) > 95:
        return None
    if _CATALOG_CARD_TRACING_SKIP_RE.match(cleaned):
        return None
    m_person = _CATALOG_CARD_AUTHOR_TRAILING_PARTICLE_RE.match(cleaned) or _CATALOG_CARD_AUTHOR_HEADING_RE.match(cleaned)
    if m_person:
        last_name = re.sub(r"\s+", " ", m_person.group(1)).strip(" ,.")
        if last_name.isupper() and len(last_name) > 2:
            last_name = _smart_portuguese_title_case(last_name)
        first_name = re.sub(r"\s+", " ", m_person.group(2)).strip(" ,.")
        first_name = re.sub(r"\s+et\s+al\.?$", "", first_name, flags=re.IGNORECASE).strip(" ,.")
        first_name = re.sub(r"\s*\(\s*(?:Org|Orgs|Coord|Coords|Ed|Eds)\.?\s*\)$", "", first_name, flags=re.IGNORECASE).strip(" ,.")
        eff_type = creator_type
        if re.search(r"\(\s*(?:Org|Orgs|Coord|Coords|Ed|Eds)\.?\s*\)", cleaned, re.IGNORECASE):
            eff_type = "editor"
        creator = {"creatorType": eff_type, "firstName": first_name, "lastName": last_name}
        if is_garbage_scraped_creator(creator):
            return None
        return creator
    if re.search(r"\b(?:conselho|funda[cç][aã]o|minist[eé]rio|secretaria|instituto|c[ií]rculo|associa[cç][aã]o|sociedade|comiss[aã]o)\b", cleaned, re.IGNORECASE):
        if len(cleaned.split()) <= 8:
            return {"creatorType": creator_type, "name": cleaned}
    return None


def _is_catalog_card_page(page_text: str) -> bool:
    """Return True when page_text contains a structured AACR2/CIP ficha catalográfica block."""
    raw = str(page_text or "")
    if len(raw.strip()) < 60:
        return False
    if not _CATALOG_CARD_COMPACT_CUE_RE.search(_compact_norm(raw)):
        return False
    markers = 0
    if _CATALOG_CARD_CLASS_RE.search(raw):
        markers += 1
    if _CATALOG_CARD_CRB_RE.search(raw):
        markers += 1
    if _CATALOG_CARD_ISBN_RE.search(raw) or _CATALOG_CARD_ISSN_RE.search(raw):
        markers += 1
    if re.search(
        r"(?ms)^\s*1\.\s+[A-ZÀ-Ý].{0,400}(?:I\.\s+(?:T[ií]tulo|[A-ZÀ-Ý])|\bper[ií]odicos?\b|\b2\.\s+[A-ZÀ-Ý])",
        raw,
    ):
        markers += 1
    collapsed_raw = re.sub(r"\s+", " ", raw)
    if (
        _CATALOG_CARD_IMPRINT_RE.search(collapsed_raw)
        or _CATALOG_CARD_IMPRINT_COMMA_RE.search(collapsed_raw)
        or _CATALOG_CARD_THESIS_RE.search(collapsed_raw)
        or (_CATALOG_CARD_ISSN_RE.search(collapsed_raw) and _CATALOG_CARD_ISSUE_RE.search(collapsed_raw))
    ):
        markers += 1
    if re.search(r"(?m)^\s*[A-Z]\d{2,4}[a-z]{0,2}\s*$", raw):
        markers += 1
    return markers >= 2


def _isolate_catalog_card_block(page_text: str) -> str:
    """Slice out the CIP card region from a verso/copyright page."""
    raw_lines = [line.rstrip() for line in str(page_text or "").splitlines()]
    cue_idx = -1
    cue_is_footer = False
    for idx, line in enumerate(raw_lines):
        compact = _compact_norm(line)
        if not compact:
            continue
        if _CATALOG_CARD_COMPACT_CUE_RE.search(compact):
            cue_idx = idx
            norm = normalize_title_for_header_check(line)
            if "elaborada por" in norm or _CATALOG_CARD_CRB_RE.search(line) or idx >= len(raw_lines) * 0.65:
                cue_is_footer = True
            break

    if cue_idx < 0:
        return page_text

    trailing_meaningful = [
        ln.strip()
        for ln in raw_lines[cue_idx + 1 :]
        if ln.strip() and not _CATALOG_CARD_STOP_LINE_RE.match(ln.strip())
    ]
    cue_norm = normalize_title_for_header_check(raw_lines[cue_idx])
    cue_is_footer = bool(
        "elaborada por" in cue_norm
        or "elaboracao:" in cue_norm
        or _CATALOG_CARD_CRB_RE.search(raw_lines[cue_idx])
        or re.match(r"^cataloga[cç][aã]o\s+na\s+(?:publica[cç][aã]o|fonte)\s*:", cue_norm)
        or len(trailing_meaningful) < 2
    )

    if not cue_is_footer:
        selected: list[str] = []
        for line in raw_lines[cue_idx + 1 :]:
            stripped = line.strip()
            if stripped and _CATALOG_CARD_STOP_LINE_RE.match(stripped):
                break
            selected.append(line)
        block = "\n".join(selected).strip()
        if block:
            return block

    # Bottom CIP footer: scan upward to Cutter code or start of card entries, skipping publisher boilerplate.
    start_idx = 0
    for idx in range(cue_idx - 1, -1, -1):
        stripped = raw_lines[idx].strip()
        if not stripped:
            continue
        norm = normalize_title_for_header_check(stripped)
        if _CATALOG_CARD_STOP_LINE_RE.match(stripped) or re.match(
            r"^(?:capa|revis[aã]o|gerente|coordenador(?:a)?|editora[cç][aã]o|desenvolvimento|"
            r"prepara[cç][aã]o|leitura\s+final|unidade\s+s[aã]o|[eé]\s+proibida|projeto\s+gr[aá]fico|"
            r"idealiza[cç][aã]o|impress[aã]o|diagrama[cç][aã]o|supervis[aã]o|endere[cç]o|"
            r"colaboraram|formas\s+ou\s+por|web\s+e\s+outros|caixa\s+postal)\b",
            norm,
        ):
            start_idx = idx + 1
            break
    selected = [
        line for line in raw_lines[start_idx:cue_idx]
        if line.strip() and not _CATALOG_CARD_STOP_LINE_RE.match(line.strip())
    ]
    block = "\n".join(selected).strip()
    return block or page_text


def _is_catalog_author_or_heading_line(line: str) -> bool:
    """Return True when line looks like an AACR2 personal author heading."""
    cleaned = re.sub(r"\s+", " ", str(line or "")).strip()
    if not cleaned or "/" in cleaned or ":" in cleaned or _CATALOG_CARD_ISSN_RE.search(cleaned):
        return False
    return bool(_CATALOG_CARD_AUTHOR_TRAILING_PARTICLE_RE.match(cleaned) or _CATALOG_CARD_AUTHOR_HEADING_RE.match(cleaned))


def _strip_catalog_preamble_lines(block: str) -> list[str]:
    """Return meaningful non-empty lines from a CIP block with header/librarian/Cutter noise removed."""
    cleaned_lines: list[str] = []
    started = False
    in_paren_preamble = False
    for raw_line in block.splitlines():
        line = re.sub(r"\s+", " ", raw_line).strip()
        if not line:
            continue
        if in_paren_preamble:
            if ")" in line:
                in_paren_preamble = False
            continue
        if not started:
            compact = _compact_norm(line)
            if _CATALOG_CARD_COMPACT_CUE_RE.search(compact) and len(line) < 95:
                continue
            if _CATALOG_CARD_PREAMBLE_SKIP_RE.match(line):
                continue
            if re.match(r"^\d[\d\s.-]*$", line):
                continue
            if _CATALOG_CARD_LIBRARIAN_LINE_RE.match(line):
                continue
            if _CATALOG_CARD_CRB_RE.search(line):
                continue
            if line.startswith("("):
                if ")" not in line:
                    in_paren_preamble = True
                continue
            if _CATALOG_CARD_CUTTER_RE.match(line):
                continue
            started = True
        elif _CATALOG_CARD_COMPACT_CUE_RE.search(_compact_norm(line)) and len(line) < 95:
            if len(cleaned_lines) <= 2:
                continue
        if started and len(cleaned_lines) <= 2 and (
            _CATALOG_CARD_LIBRARIAN_LINE_RE.match(line)
            or _CATALOG_CARD_CRB_RE.search(line)
        ):
            continue
        if re.match(r"^\d{1,2}\.\s*ed\.?$", line, re.IGNORECASE) and not cleaned_lines:
            continue
        cleaned_lines.append(line)

    cutter_idx = -1
    for idx, line in enumerate(cleaned_lines[:10]):
        if _CATALOG_CARD_CUTTER_RE.match(line):
            cutter_idx = idx
            break
    if cutter_idx >= 0:
        if cutter_idx > 0 and _is_catalog_author_or_heading_line(cleaned_lines[cutter_idx - 1]):
            cleaned_lines = [cleaned_lines[cutter_idx - 1]] + cleaned_lines[cutter_idx + 1 :]
        else:
            cleaned_lines = cleaned_lines[cutter_idx + 1 :]

    lines: list[str] = []
    for line in cleaned_lines:
        if _CATALOG_CARD_CUTTER_RE.match(line):
            continue
        if not lines and re.match(r"^\d{1,2}\.\s*ed\.?$", line, re.IGNORECASE):
            continue
        cleaned = _CATALOG_CARD_CUTTER_PREFIX_RE.sub("", line).strip()
        if cleaned:
            lines.append(cleaned)
    return lines


def _extract_catalog_creators(block: str, entry_lines: list[str], *, item_type: str) -> list[dict]:
    """Extract authors/editors from AACR2 heading, statement of responsibility, or tracings."""
    creators: list[dict] = []
    seen: set[str] = set()

    def _add(creator: dict | None) -> None:
        if not creator:
            return
        if item_type == "thesis" and creator.get("creatorType") not in ("author", "contributor"):
            creator = dict(creator, creatorType="contributor")
        key = _compact_norm(
            creator.get("name") or f"{creator.get('firstName', '')} {creator.get('lastName', '')}"
        )
        if key and key not in seen:
            seen.add(key)
            creators.append(creator)

    # 1. Classic AACR2 author heading on the first line (e.g. "May, Rollo." / "Basaglia, Ricardo.")
    if entry_lines and item_type != "journalArticle":
        first_line = entry_lines[0]
        if "/" not in first_line and ":" not in first_line and not _CATALOG_CARD_ISSN_RE.search(first_line):
            heading = _parse_catalog_person_or_org(first_line, "author")
            if heading:
                _add(heading)

    # 2. If no heading author, look for "Organizadores" / "[editor, organização...]" in statement of responsibility.
    collapsed = re.sub(r"\s+", " ", block)
    if not creators and item_type != "journalArticle":
        is_org_statement = bool(re.search(r"(?:organizad|organiza[cç][aã]o|\borg\.?\b|\beditor\b|coordena[cç][aã]o)", collapsed, re.IGNORECASE))
        ctype = "editor" if (is_org_statement and item_type == "book") else "author"
        # Use AACR2 tracings ("I. Sobrenome, Prenome.") when present — cleanest form in Brazilian CIP cards.
        tracing_match = re.search(r"\b1\.\s+(.+)", collapsed)
        if tracing_match:
            tracing_tail = tracing_match.group(1)
            for m_tr in _CATALOG_CARD_TRACING_ITEM_RE.finditer(tracing_tail):
                raw_tr = m_tr.group(1).strip()
                parsed = _parse_catalog_person_or_org(raw_tr, ctype)
                if parsed and "name" in parsed:
                    parsed["creatorType"] = "author"
                if parsed:
                    _add(parsed)
        if not creators:
            m_org_line = re.search(
                r"\[\s*editor[^\]]*\]\s*([^.–—;/]{4,80})",
                collapsed,
                re.IGNORECASE,
            )
            if m_org_line:
                _add(_parse_catalog_person_or_org(m_org_line.group(1), "author"))
    return creators[:12]


def _extract_catalog_title_text(entry_lines: list[str], *, item_type: str, creators: list[dict]) -> str:
    """Extract main work title from the stripped lines of a CIP card."""
    if not entry_lines:
        return ""
    start_idx = 0
    if item_type != "journalArticle":
        if _is_catalog_author_or_heading_line(entry_lines[0]):
            start_idx = 1
        elif creators:
            first_norm = _compact_norm(entry_lines[0]).strip(".,;:")
            c0 = creators[0]
            c0_rev = _compact_norm(f"{c0.get('lastName', '')}, {c0.get('firstName', '')}").strip(".,;:")
            c0_full = _compact_norm(c0.get("name") or f"{c0.get('firstName', '')} {c0.get('lastName', '')}").strip(".,;:")
            if first_norm in (c0_rev, c0_full):
                start_idx = 1

        skipped_event_name = ""
        if start_idx < len(entry_lines) - 1:
            ln0 = entry_lines[start_idx]
            has_slash_later = any(_CATALOG_CARD_SLASH_SEP_RE.search(ln) for ln in entry_lines[start_idx + 1 : start_idx + 6])
            if has_slash_later and not _CATALOG_CARD_SLASH_SEP_RE.search(ln0):
                if re.search(r"\(\s*\d+\.?\s*:\s*(?:19|20)\d{2}\b[^)]*\)\s*$", ln0):
                    if re.search(r"\b(?:jornada|congresso|simp[oó]sio|semin[aá]rio|encontro|col[oó]quio|semana)\b", ln0, re.IGNORECASE):
                        skipped_event_name = re.sub(r"\s*\([^)]*\)\s*$", "", ln0).strip(" .,:;-–—")
                    start_idx += 1
                elif re.search(r"\b(?:universidade|pontif[ií]cia|sistema\s+integrado\s+de|instituto|faculdade|conselho|minist[eé]rio|secretaria)\b", ln0, re.IGNORECASE):
                    if ln0.rstrip().endswith("."):
                        start_idx += 1
                    elif start_idx + 1 < len(entry_lines) - 1 and len(entry_lines[start_idx + 1].split()) <= 3 and entry_lines[start_idx + 1].rstrip().endswith("."):
                        start_idx += 2
    else:
        skipped_event_name = ""

    buf: list[str] = []
    for line in entry_lines[start_idx:start_idx + 6]:
        if re.match(r"^(?:1\.|ISBN\b|ISSN\b|CDD\b|CDU\b|Editado\b|Tradu[cç][aã]o\s+de:|V[aá]rios\s+colaboradores|Bibliografia|Inclui\b|Orientador|Co[\s-]?orientador|Disserta[cç][aã]o|Tese|Semestral|Mensal|Trimestral|\d{2,4}\s*(?:p\.|f\.))", line, re.IGNORECASE):
            break
        buf.append(line)
        if _CATALOG_CARD_SLASH_SEP_RE.search(line) or _CATALOG_CARD_IMPRINT_RE.search(line) or _CATALOG_CARD_IMPRINT_COMMA_RE.search(line):
            break
    joined = re.sub(r"\s+", " ", " ".join(buf)).strip()
    if not joined:
        return ""

    if item_type == "journalArticle":
        # e.g. "ESTUDOS DE PSICANÁLISE. Rio de Janeiro: Círculo Brasileiro de Psicanálise, n. 55, jul. 2021."
        m_period = re.match(r"^([^.:]+?)\.\s+[A-ZÀ-Ý]", joined)
        raw_title = m_period.group(1) if m_period else _CATALOG_CARD_SLASH_SEP_RE.split(joined, maxsplit=1)[0]
        raw_title = re.sub(r"\s*[-–—]\s*$", "", raw_title).strip(" .,:;-–—")
        return _smart_portuguese_title_case(raw_title)

    # For book / thesis: split before AACR2 statement of responsibility (' / ' or OCR '|'), preserving 'e/ou'
    joined = _CATALOG_CARD_SLASH_SEP_RE.split(joined, maxsplit=1)[0]
    joined = re.sub(r"\.\s*[–—-]\s*(?:\d+\.\s*ed\.?\s*[–—-]\s*)?(?:19|20)\d{2}.*$", "", joined)
    joined = re.sub(r"\[\s*recurso\s+eletr[oô]nico\s*\]", "", joined, flags=re.IGNORECASE)
    joined = re.sub(r"\s*:\s*", ": ", joined)
    joined = re.sub(r"\s+", " ", joined).strip(" .,:;-–—")
    title = _smart_portuguese_title_case(joined)
    if skipped_event_name and _CATALOG_CARD_GENERIC_PROCEEDINGS_RE.match(title):
        title = f"{title} - {skipped_event_name}"
    return title


def extract_catalog_card_metadata_from_text(page_text: str) -> dict | None:
    """Extract structured Zotero metadata from a single page containing a ficha catalográfica."""
    if not _is_catalog_card_page(page_text):
        return None
    block = _isolate_catalog_card_block(page_text)
    collapsed = re.sub(r"\s+", " ", block).strip()
    entry_lines = _strip_catalog_preamble_lines(block)
    if not entry_lines:
        return None

    m_issn = _CATALOG_CARD_ISSN_RE.search(collapsed)
    issn = _clean_catalog_issn(m_issn.group(1)) if m_issn else ""
    m_isbn = _CATALOG_CARD_ISBN_RE.search(collapsed)
    isbn = _clean_catalog_isbn(m_isbn.group(1)) if m_isbn else ""
    m_thesis = _CATALOG_CARD_THESIS_RE.search(block)
    m_issue = _CATALOG_CARD_ISSUE_RE.search(collapsed)
    m_vol = _CATALOG_CARD_VOLUME_RE.search(collapsed)
    m_pages = _CATALOG_CARD_PAGES_RE.search(collapsed)
    m_ed = _CATALOG_CARD_EDITION_RE.search(collapsed)

    periodical_cue = bool(
        issn and (
            not isbn
            or re.search(r"\b(?:peri[oó]dicos?|semestral|mensal|bimestral|trimestral|anual)\b", collapsed, re.IGNORECASE)
            or m_issue
        )
    )
    if periodical_cue:
        item_type = "journalArticle"
    elif m_thesis:
        item_type = "thesis"
    else:
        item_type = "book"

    imprint_lines = entry_lines[1:] if (item_type != "journalArticle" and entry_lines and _is_catalog_author_or_heading_line(entry_lines[0])) else entry_lines
    imprint_scope = re.sub(r"\s+", " ", " ".join(imprint_lines)).strip() or collapsed

    place = ""
    publisher = ""
    imprint_year = ""
    imprint_month = ""
    m_imp = _CATALOG_CARD_IMPRINT_RE.search(imprint_scope)
    if not m_imp:
        m_imp = re.search(
            r"([A-ZÀ-Ý][A-Za-zÀ-ÿ\s'’-]{2,36}(?:,\s*[A-Z]{2})?)\s*:\s*"
            r"([^\n,;/:]{2,70}?)\s*,\s*(?:n(?:[º°]|\.?)\s*\d+\s*,\s*)?"
            r"(?:([A-Za-zçÇ]{3,9})\.?\s*)?((?:19|20)\d{2})\b",
            imprint_scope,
        )
    if m_imp:
        place = re.sub(r"\s+", " ", m_imp.group(1)).strip(" ,.;–—-")
        publisher = re.sub(r"\s+", " ", m_imp.group(2)).strip(" ,.;–—-")
        imprint_month = (m_imp.group(3) or "").strip()
        imprint_year = (m_imp.group(4) or "").strip()
    else:
        m_imp2 = _CATALOG_CARD_IMPRINT_COMMA_RE.search(imprint_scope)
        if m_imp2:
            place = re.sub(r"\s+", " ", m_imp2.group(1)).strip(" ,.;–—-")
            publisher = re.sub(r"\s+", " ", m_imp2.group(2)).strip(" ,.;–—-")
            imprint_year = (m_imp2.group(3) or "").strip()

    if place and (len(place.split()) > 5 or re.search(r"\b(?:ISBN|ISSN|CDD|CDU|tradu[cç][aã]o|orientador)\b", place, re.IGNORECASE)):
        place = ""
        publisher = ""
        imprint_year = ""
        imprint_month = ""
    if place and _CATALOG_CARD_PLACEHOLDER_RE.match(place):
        place = ""
    if publisher and _CATALOG_CARD_PLACEHOLDER_RE.match(publisher):
        publisher = ""

    date_val = _parse_catalog_date(imprint_scope, imprint_year=imprint_year, imprint_month=imprint_month)
    creators = _extract_catalog_creators(block, entry_lines, item_type=item_type)
    base_title = _extract_catalog_title_text(entry_lines, item_type=item_type, creators=creators)
    if (
        not base_title
        or len(base_title) < 4
        or not is_meaningful_original_title(base_title)
        or is_numbered_section_heading_title(base_title)
    ):
        return None

    meta: dict = {
        "itemType": item_type,
        "title": base_title,
        "libraryCatalog": "Ficha Catalográfica",
    }
    if creators:
        meta["creators"] = creators
    if place:
        meta["place"] = place
    if date_val:
        meta["date"] = date_val
    if issn:
        meta["ISSN"] = issn
    if isbn and item_type != "journalArticle":
        meta["ISBN"] = isbn

    if item_type == "journalArticle":
        meta["publicationTitle"] = base_title
        if publisher:
            meta["publisher"] = publisher
        if m_issue:
            meta["issue"] = m_issue.group(1)
            meta["title"] = f"{base_title}, n. {m_issue.group(1)}"
        elif m_vol:
            meta["volume"] = m_vol.group(1)
            meta["title"] = f"{base_title}, v. {m_vol.group(1)}"
        if m_pages:
            meta["pages"] = m_pages.group(1)
    elif item_type == "thesis":
        kind = m_thesis.group(1).strip()
        degree = re.sub(r"\s+", " ", m_thesis.group(2)).strip()
        univ = re.sub(r"\s+", " ", m_thesis.group(3)).strip(" .;,")
        meta["thesisType"] = f"{kind} ({degree})"
        if univ:
            meta["university"] = univ
        if m_pages:
            meta["numPages"] = m_pages.group(1)
    else:
        if publisher:
            meta["publisher"] = publisher
        if m_ed:
            meta["edition"] = m_ed.group(1)
        if m_pages:
            meta["numPages"] = m_pages.group(1)

    evidence_fields = sum(
        1
        for field in ("creators", "publisher", "university", "place", "date", "ISBN", "ISSN", "issue", "numPages", "pages")
        if meta.get(field)
    )
    if evidence_fields < 2:
        return None
    return meta


def extract_journal_issue_metadata_from_pdf_text(text: str, *, page_count: int = 0) -> dict | None:
    """Extract metadata for a full journal issue PDF (30+ pages) with ISSN, issue/volume, and year in pages 1-4."""
    if page_count < 30:
        return None
    pages = str(text or "").split("\x0c")[:4]
    head_text = "\n".join(pages)
    if not head_text.strip():
        return None
    m_issn = _CATALOG_CARD_ISSN_RE.search(head_text)
    if not m_issn:
        return None
    issn = _clean_catalog_issn(m_issn.group(1))
    if not issn:
        return None
    m_issue = _CATALOG_CARD_ISSUE_RE.search(head_text)
    m_vol = _CATALOG_CARD_VOLUME_RE.search(head_text)
    if not (m_issue or m_vol):
        return None
    date_val = _parse_catalog_date(head_text)
    if not date_val:
        return None

    journal_title = ""
    for page in pages[:3]:
        lines = [re.sub(r"\s+", " ", ln).strip() for ln in page.splitlines() if ln.strip()]
        for idx, ln in enumerate(lines[:12]):
            if _CATALOG_CARD_ISSN_RE.search(ln) or re.match(r"^(?:n(?:[º°]|\.?)|vol\.?|v\.|p\.)", ln, re.IGNORECASE):
                continue
            if _is_pdf_title_noise_line(ln):
                continue
            parts = [ln]
            if idx + 1 < len(lines) and len(ln.split()) <= 3:
                nxt = lines[idx + 1]
                if not _CATALOG_CARD_ISSN_RE.search(nxt) and not _is_pdf_title_noise_line(nxt) and not re.match(r"^(?:n(?:[º°]|\.?)|vol\.?|v\.|p\.|publica[cç][aã]o\b)", nxt, re.IGNORECASE):
                    parts.append(nxt)
            cleaned = _smart_portuguese_title_case(" ".join(parts).strip(" .,:;-–—"))
            if is_meaningful_original_title(cleaned) and not is_numbered_section_heading_title(cleaned):
                journal_title = cleaned
                break
        if journal_title:
            break
    if not journal_title:
        return None

    meta: dict = {
        "itemType": "journalArticle",
        "publicationTitle": journal_title,
        "title": (
            f"{journal_title}, n. {m_issue.group(1)}"
            if m_issue
            else f"{journal_title}, v. {m_vol.group(1)}"
        ),
        "date": date_val,
        "ISSN": issn,
        "libraryCatalog": "Zotero Sync (ISSN)",
    }
    if m_issue:
        meta["issue"] = m_issue.group(1)
    if m_vol:
        meta["volume"] = m_vol.group(1)
    return meta


def is_fallback_unenriched_parent(parent_item: dict | None) -> bool:
    """Return True when parent_item is an unenriched fallback document with no catalog metadata or creators."""
    if not parent_item or has_strong_bibliographic_metadata(parent_item):
        return False
    data = parent_item.get("data", parent_item)
    if data.get("itemType") != "document":
        return False
    if str(data.get("libraryCatalog") or "").strip():
        return False
    if data.get("creators"):
        return False
    for field in ("date", "publisher", "ISBN", "ISSN"):
        if str(data.get(field) or "").strip():
            return False
    return True


def apply_catalog_metadata_to_item_data(item_data: dict, metadata: dict) -> dict:
    """Convert item_data cleanly to the target itemType and apply extracted catalog-card metadata."""
    base = sanitize_zotero_update_payload(dict(item_data or {}))
    target_type = str(metadata.get("itemType") or base.get("itemType") or "document").strip()
    allowed_fields = ZOTERO_COMMON_UPDATE_FIELDS | ZOTERO_ITEM_TYPE_EXTRA_FIELDS.get(
        target_type,
        ZOTERO_ITEM_TYPE_EXTRA_FIELDS["document"],
    )
    payload = {k: v for k, v in base.items() if k in allowed_fields}
    payload["itemType"] = target_type

    for field, value in metadata.items():
        if field == "itemType" or value in (None, "", []):
            continue
        if field == "creators":
            normalized_creators: list[dict] = []
            for creator in value:
                if not isinstance(creator, dict):
                    continue
                c = dict(creator)
                if target_type == "thesis" and c.get("creatorType") not in ("author", "contributor"):
                    c["creatorType"] = "contributor"
                normalized_creators.append(c)
            if normalized_creators:
                payload["creators"] = normalized_creators
            continue
        if field in allowed_fields:
            payload[field] = value
    return payload


def load_catalog_card_cache(path: str | None = None) -> dict[str, dict]:
    """Load versioned ficha catalográfica / journal-ISSN extraction cache."""
    return _load_versioned_json_cache(path, default_path=CATALOG_CARD_CACHE_FILE, version=CATALOG_CARD_CACHE_VERSION)


def save_catalog_card_cache(cache: dict[str, dict], path: str | None = None) -> None:
    """Persist versioned catalog-card extraction cache atomically."""
    _save_versioned_json_cache(
        cache, path, default_path=CATALOG_CARD_CACHE_FILE, version=CATALOG_CARD_CACHE_VERSION,
        error_message="[FICHA-CAT] Failed to save cache to '%s': %s",
    )


def _get_cached_catalog_card(
    pdf_path: str,
    catalog_cache: dict[str, dict],
    *,
    stat_result: os.stat_result | None = None,
) -> tuple[bool, tuple[dict | None, str]]:
    entry = _get_stat_matched_cache_entry(pdf_path, catalog_cache, stat_result=stat_result)
    if entry is None:
        return False, (None, "")
    meta = entry.get("metadata")
    source = entry.get("source")
    if (meta is not None and not isinstance(meta, dict)) or not isinstance(source, str):
        return False, (None, "")
    return True, (dict(meta) if isinstance(meta, dict) else None, source)


def _store_cached_catalog_card(
    catalog_cache: dict[str, dict],
    cache_key: str,
    stat: os.stat_result,
    *,
    metadata: dict | None,
    source: str,
) -> None:
    _store_stat_cache_entry(
        catalog_cache,
        cache_key,
        stat,
        metadata=dict(metadata) if isinstance(metadata, dict) else None,
        source=source,
    )


def extract_catalog_card_metadata_from_pdf(
    pdf_path: str,
    *,
    pdftotext_bin: str | None | object = _PDF_BIN_UNSET,
    pdfinfo_bin: str | None | object = _PDF_BIN_UNSET,
    catalog_cache: dict[str, dict] | None = None,
) -> tuple[dict | None, str]:
    """Return (metadata_dict, source) from a PDF's ficha catalográfica (p1-8) or full journal-issue ISSN front matter."""
    if not pdf_path or not os.path.exists(pdf_path):
        return None, ""
    cache_key = ""
    stat_result: os.stat_result | None = None
    if catalog_cache is not None:
        cache_key = _normalize_cache_path(pdf_path)
        try:
            stat_result = os.stat(cache_key)
        except OSError:
            return None, ""
        hit, cached = _get_cached_catalog_card(pdf_path, catalog_cache, stat_result=stat_result)
        if hit:
            return cached

    if pdftotext_bin is _PDF_BIN_UNSET:
        pdftotext_bin = shutil.which("pdftotext")
    if not pdftotext_bin:
        return None, ""

    pdf_text = ""
    try:
        extracted = subprocess.run(
            [pdftotext_bin, "-f", "1", "-l", "8", pdf_path, "-"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if extracted.returncode == 0:
            pdf_text = extracted.stdout
    except Exception as exc:
        logging.debug("[FICHA-CAT] pdftotext failed on '%s': %s", pdf_path, exc)
        return None, ""

    found_meta: dict | None = None
    found_source = ""
    if pdf_text:
        for page in pdf_text.split("\x0c"):
            candidate = extract_catalog_card_metadata_from_text(page)
            if candidate:
                found_meta = candidate
                found_source = "ficha_catalografica"
                break

        if not found_meta and _CATALOG_CARD_ISSN_RE.search("\n".join(pdf_text.split("\x0c")[:4])):
            if pdfinfo_bin is _PDF_BIN_UNSET:
                pdfinfo_bin = shutil.which("pdfinfo")
            page_count = 0
            if pdfinfo_bin:
                try:
                    info = subprocess.run(
                        [pdfinfo_bin, pdf_path],
                        capture_output=True,
                        text=True,
                        timeout=10,
                        check=False,
                    )
                    if info.returncode == 0:
                        pm = re.search(r"Pages:\s*(\d+)", info.stdout)
                        if pm:
                            page_count = int(pm.group(1))
                except Exception as exc:
                    logging.debug("[FICHA-CAT] pdfinfo failed on '%s': %s", pdf_path, exc)
            journal_meta = extract_journal_issue_metadata_from_pdf_text(pdf_text, page_count=page_count)
            if journal_meta:
                found_meta = journal_meta
                found_source = "journal_issn"

    if catalog_cache is not None and stat_result is not None:
        _store_cached_catalog_card(
            catalog_cache,
            cache_key,
            stat_result,
            metadata=found_meta,
            source=found_source,
        )
    return found_meta, found_source


def plan_catalog_card_enrichments(
    attachments: list[dict],
    parent_items_by_key: dict[str, dict],
    *,
    dismissed_parent_keys: Iterable[str] = (),
    catalog_cache: dict[str, dict] | None = None,
) -> list[dict]:
    """Plan retroactive metadata enrichment for unenriched fallback documents with ficha catalográfica or journal ISSN."""
    dismissed_set = set(dismissed_parent_keys or ())
    attachments_by_parent: dict[str, list[dict]] = {}
    for item in attachments:
        data = item.get("data", {})
        parent_key = data.get("parentItem")
        if parent_key and attachment_is_pdf(item):
            attachments_by_parent.setdefault(parent_key, []).append(item)

    # Phase 1: collect eligible fallback parents, serve cache hits, and queue uncached PDF jobs.
    parent_entries: list[dict] = []
    uncached_jobs: list[str] = []

    for parent_key, parent_item in parent_items_by_key.items():
        if parent_key in dismissed_set or not is_fallback_unenriched_parent(parent_item):
            continue
        parent_attachments = attachments_by_parent.get(parent_key, [])
        if not parent_attachments:
            continue
        old_title = str(parent_item.get("data", parent_item).get("title") or "").strip()
        candidates: list[tuple] = []
        for att in parent_attachments:
            att_key = att.get("key") or att.get("data", {}).get("key") or ""
            att_data = att.get("data", {})
            local_path = None
            if att_data.get("linkMode") == "linked_file":
                local_path = get_attachment_file_path(att)
            elif att_key:
                key_dir = resolve_local_storage_key_dir(att_key)
                local_path = get_latest_pdf_path(key_dir) if key_dir else None
            if not local_path or not os.path.exists(local_path):
                continue
            if catalog_cache is not None:
                hit, (meta, source) = _get_cached_catalog_card(local_path, catalog_cache)
            else:
                hit, meta, source = False, None, ""
            if hit:
                if meta:
                    candidates.append(("hit", att_key, meta, source))
                    break
                continue
            job_idx = len(uncached_jobs)
            uncached_jobs.append(local_path)
            candidates.append(("job", att_key, job_idx))
        if candidates:
            parent_entries.append(
                {
                    "parent_key": parent_key,
                    "old_title": old_title,
                    "candidates": candidates,
                }
            )

    # Phase 2: extract uncached PDFs concurrently with isolated per-call caches.
    job_results: list[tuple[dict | None, str, dict[str, dict] | None]] = []
    if uncached_jobs:
        pdftotext_bin = shutil.which("pdftotext")
        pdfinfo_bin = shutil.which("pdfinfo")

        def _extract_catalog_job(local_path: str) -> tuple[dict | None, str, dict[str, dict] | None]:
            local_cache: dict[str, dict] | None = {} if catalog_cache is not None else None
            meta, source = extract_catalog_card_metadata_from_pdf(
                local_path,
                pdftotext_bin=pdftotext_bin,
                pdfinfo_bin=pdfinfo_bin,
                catalog_cache=local_cache,
            )
            return meta, source, local_cache

        with ThreadPoolExecutor(max_workers=OCR_SCAN_WORKERS) as executor:
            job_results = list(executor.map(_extract_catalog_job, uncached_jobs))

    # Phase 3: merge caches on the main thread and assemble plans in deterministic parent order.
    plans: list[dict] = []
    for entry in parent_entries:
        parent_key = entry["parent_key"]
        old_title = entry["old_title"]
        for cand in entry["candidates"]:
            if cand[0] == "hit":
                _, att_key, meta, source = cand
            else:
                _, att_key, job_idx = cand
                meta, source, local_cache = job_results[job_idx]
                if catalog_cache is not None and local_cache:
                    catalog_cache.update(local_cache)
            if meta:
                plans.append(
                    {
                        "parent_key": parent_key,
                        "attachment_key": att_key,
                        "old_title": old_title,
                        "new_title": meta.get("title") or old_title,
                        "itemType": meta.get("itemType") or "book",
                        "source": source,
                        "metadata": meta,
                    }
                )
                break
    return plans


def enrich_fallback_parents_from_catalog_card(
    zot: zotero.Zotero | None,
    attachments: list[dict],
    parent_items_by_key: dict[str, dict],
    stats: dict,
    *,
    apply: bool = True,
    dismissed_parent_keys: Iterable[str] = (),
    catalog_cache: dict[str, dict] | None = None,
    catalog_cache_path: str | None = None,
) -> list[dict]:
    """Enrich unenriched fallback parents using ficha catalográfica (all types) or journal-issue ISSN."""
    stats.setdefault("enriched_catalog_card_items", 0)
    stats.setdefault("repair_write_failures", 0)
    stats.setdefault("repair_write_failure_items", [])
    cache_before = dict(catalog_cache) if catalog_cache is not None else None
    planned = plan_catalog_card_enrichments(
        attachments,
        parent_items_by_key,
        dismissed_parent_keys=dismissed_parent_keys,
        catalog_cache=catalog_cache,
    )
    if catalog_cache is not None and catalog_cache != cache_before:
        save_catalog_card_cache(catalog_cache, path=catalog_cache_path)
    if not planned or not apply or zot is None:
        return planned

    pending: list[dict] = []
    for entry in planned:
        parent_key = entry["parent_key"]
        parent_item = parent_items_by_key.get(parent_key)
        if not parent_item:
            continue
        payload = apply_catalog_metadata_to_item_data(
            parent_item.get("data", parent_item),
            entry["metadata"],
        )
        pending.append(
            {
                "key": parent_key,
                "payload": payload,
                "plan_entry": entry,
                "parent_item": parent_item,
            }
        )
    if not pending:
        return []

    def _rebuild_catalog_on_conflict(batch_entry: dict, fresh_item: dict) -> dict | None | bool:
        fresh_data = dict(fresh_item.get("data") or fresh_item)
        if fresh_data.get("deleted") or not is_fallback_unenriched_parent(fresh_item):
            return False
        return apply_catalog_metadata_to_item_data(fresh_data, batch_entry["plan_entry"]["metadata"])

    batch_result = update_zotero_items_batch(
        zot,
        pending,
        rebuild_on_conflict=_rebuild_catalog_on_conflict,
    )
    applied: list[dict] = []
    for item_entry in pending:
        parent_key = item_entry["key"]
        plan_entry = item_entry["plan_entry"]
        parent_item = item_entry["parent_item"]
        confirmed_info = batch_result["confirmed"].get(parent_key)
        if confirmed_info is None:
            exc = batch_result["failed"].get(parent_key)
            failure = _record_repair_write_failure(
                stats,
                stage="catalog_enrichment",
                item_key=parent_key,
                error=exc,
            )
            logging.warning("[FICHA-CAT] Failed to enrich %s: %s", parent_key, failure["error"])
            continue
        updated_data = dict(confirmed_info["data"])
        if confirmed_info["version"] is not None:
            updated_data["version"] = confirmed_info["version"]
            if "version" in parent_item:
                parent_item["version"] = confirmed_info["version"]
        parent_item["data"] = updated_data
        stats["enriched_catalog_card_items"] += 1
        applied.append(plan_entry)
        logging.info(
            "[FICHA-CAT] Metadata populated on %s (%s/%s): '%s' -> '%s'.",
            parent_key,
            plan_entry["source"],
            plan_entry["itemType"],
            plan_entry["old_title"],
            plan_entry["new_title"],
        )
    return applied


def _item_has_tag(item: dict | None, tag_name: str) -> bool:
    if not item or not tag_name:
        return False
    tags = item.get('data', item).get('tags') or []
    return any(isinstance(tag, dict) and tag.get('tag') == tag_name for tag in tags)


def _make_tag_conflict_rebuilder(
    tag_name: str,
    *,
    remove: bool = False,
) -> Callable[[dict, dict], dict | None | bool]:
    def _rebuild(_batch_entry: dict, fresh_item: dict) -> dict | None | bool:
        fresh_data = dict(fresh_item.get("data") or fresh_item)
        if fresh_data.get("deleted"):
            return False
        fresh_tags = list(fresh_data.get("tags") or [])
        if remove:
            kept = [
                tag for tag in fresh_tags
                if not (isinstance(tag, dict) and tag.get("tag") == tag_name)
            ]
            if len(kept) == len(fresh_tags):
                return None
            fresh_data["tags"] = kept
            return fresh_data
        if any(isinstance(tag, dict) and tag.get("tag") == tag_name for tag in fresh_tags):
            return None
        fresh_tags.append({"tag": tag_name})
        fresh_data["tags"] = fresh_tags
        return fresh_data

    return _rebuild


def _propagate_confirmed_version(item: dict, target_data: dict, confirmed_version: object) -> None:
    if confirmed_version is not None:
        target_data["version"] = confirmed_version
        if "version" in item:
            item["version"] = confirmed_version


def _batch_mutate_item_tag(
    zot: zotero.Zotero,
    candidates: Iterable[tuple[str, dict]],
    tag_name: str,
    *,
    remove: bool = False,
    failure_log_format: str,
    mutate_items: bool = True,
    replace_item_data: bool = True,
    on_failure: Callable[[str, object], object] | None = None,
) -> list[str]:
    """Batch-add or batch-remove a single Zotero tag across candidate items, returning confirmed keys in order."""
    if not tag_name:
        return []

    pending: list[dict] = []
    for item_key, item_obj in candidates:
        if not item_key or not isinstance(item_obj, dict):
            continue
        raw_data = item_obj.get("data") if isinstance(item_obj.get("data"), dict) else item_obj
        tags = list(raw_data.get("tags") or [])
        if remove:
            next_tags = [
                tag for tag in tags
                if not (isinstance(tag, dict) and tag.get("tag") == tag_name)
            ]
            if len(next_tags) == len(tags):
                continue
        else:
            if any(isinstance(tag, dict) and tag.get("tag") == tag_name for tag in tags):
                continue
            next_tags = [*tags, {"tag": tag_name}]
        item_data = dict(raw_data)
        item_data["tags"] = next_tags
        pending.append(
            {
                "key": item_key,
                "payload": item_data,
                "item": item_obj,
                "expected_tags": next_tags,
            }
        )

    if not pending:
        return []

    batch_result = update_zotero_items_batch(
        zot,
        pending,
        rebuild_on_conflict=_make_tag_conflict_rebuilder(tag_name, remove=remove),
    )

    confirmed_keys: list[str] = []
    for item_entry in pending:
        item_key = item_entry["key"]
        confirmed_info = batch_result["confirmed"].get(item_key)
        if confirmed_info is None:
            exc = batch_result["failed"].get(item_key)
            if on_failure is not None:
                failure_reason = on_failure(item_key, exc)
                logging.warning(failure_log_format, item_key, exc if failure_reason is None else failure_reason)
            else:
                logging.warning(failure_log_format, item_key, exc)
            continue
        if mutate_items:
            item_obj = item_entry["item"]
            if replace_item_data:
                updated_data = dict(confirmed_info["data"])
                _propagate_confirmed_version(item_obj, updated_data, confirmed_info["version"])
                item_obj["data"] = updated_data
            else:
                target_data = item_obj.setdefault("data", {})
                target_data["tags"] = list(confirmed_info["data"].get("tags", item_entry["expected_tags"]))
                _propagate_confirmed_version(item_obj, target_data, confirmed_info["version"])
        confirmed_keys.append(item_key)

    return confirmed_keys


def _apply_single_item_tag(zot: zotero.Zotero | None, parent_item: dict, tag_name: str) -> bool:
    """Attach tag_name to a single parent item when missing; returns True if newly applied."""
    if not zot or not parent_item or _item_has_tag(parent_item, tag_name):
        return False
    parent_data = dict(parent_item.get('data', parent_item))
    tags = list(parent_data.get('tags') or [])
    tags.append({"tag": tag_name})
    parent_data['tags'] = tags
    try:
        zot.update_item(sanitize_zotero_update_payload(parent_data))
        parent_item['data'] = parent_data
        return True
    except Exception as exc:
        logging.warning(
            "[TITULO-REVISAO] Failed to apply tag '%s' on %s: %s",
            tag_name,
            parent_item.get('key') or parent_data.get('key') or '',
            exc,
        )
        return False


def load_title_review_state(path: str | None = None) -> dict[str, dict[str, str]]:
    """Load persisted manual title review tag/dismissal state."""
    target = path or TITLE_REVIEW_STATE_FILE
    empty: dict[str, dict[str, str]] = {"tagged": {}, "dismissed": {}}
    try:
        with open(target, encoding="utf-8") as fh:
            raw = json.load(fh)
    except (OSError, ValueError):
        return empty
    if not isinstance(raw, dict):
        return empty
    tagged = {
        str(k): str(v)
        for k, v in (raw.get("tagged") or {}).items()
        if isinstance(k, str) and isinstance(v, str)
    } if isinstance(raw.get("tagged"), dict) else {}
    dismissed = {
        str(k): str(v)
        for k, v in (raw.get("dismissed") or {}).items()
        if isinstance(k, str) and isinstance(v, str)
    } if isinstance(raw.get("dismissed"), dict) else {}
    return {"tagged": tagged, "dismissed": dismissed}


def save_title_review_state(
    state: dict[str, dict[str, str]],
    path: str | None = None,
) -> None:
    """Persist manual title review tag/dismissal state atomically."""
    target = path or TITLE_REVIEW_STATE_FILE
    payload = {
        "tagged": dict(state.get("tagged") or {}),
        "dismissed": dict(state.get("dismissed") or {}),
    }
    _write_json_atomic(
        target,
        payload,
        error_message="[TITULO-REVISAO] Failed to save state to '%s': %s",
    )


def reconcile_title_review_dismissals(
    parent_items_by_key: dict[str, dict],
    state: dict[str, dict[str, str]],
    *,
    tag_name: str = REVIEW_TITLE_TAG,
) -> tuple[dict[str, dict[str, str]], set[str], bool]:
    """Honor manual removal of REVIEW_TITLE_TAG as an explicit choice to keep the current title."""
    tagged = dict(state.get("tagged") or {})
    dismissed = dict(state.get("dismissed") or {})
    dirty = False

    for parent_key, parent_item in parent_items_by_key.items():
        reason = classify_bad_parent_title_reason(parent_item)
        norm_title = normalize_title_for_header_check(
            parent_item.get("data", parent_item).get("title") or ""
        )
        has_tag = _item_has_tag(parent_item, tag_name)

        if not reason:
            if parent_key in tagged:
                tagged.pop(parent_key, None)
                dirty = True
            if parent_key in dismissed:
                dismissed.pop(parent_key, None)
                dirty = True
            continue

        if has_tag:
            if tagged.get(parent_key) != norm_title:
                tagged[parent_key] = norm_title
                dirty = True
            if parent_key in dismissed:
                dismissed.pop(parent_key, None)
                dirty = True
            continue

        if parent_key in tagged and tagged.get(parent_key) == norm_title:
            tagged.pop(parent_key, None)
            dismissed[parent_key] = norm_title
            dirty = True
            logging.info(
                "[TITULO-REVISAO] Tag '%s' manually removed on %s; keeping user-chosen title.",
                tag_name,
                parent_key,
            )
        elif parent_key in tagged:
            tagged.pop(parent_key, None)
            dirty = True
        elif parent_key in dismissed and dismissed.get(parent_key) != norm_title:
            dismissed.pop(parent_key, None)
            dirty = True

    dismissed_keys = {
        key
        for key, norm in dismissed.items()
        if key in parent_items_by_key
        and normalize_title_for_header_check(
            parent_items_by_key[key].get("data", parent_items_by_key[key]).get("title") or ""
        ) == norm
    }
    return {"tagged": tagged, "dismissed": dismissed}, dismissed_keys, dirty


def plan_manual_title_reviews(
    attachments: list[dict],
    parent_items_by_key: dict[str, dict],
    *,
    repaired_parent_keys: Iterable[str] = (),
    dismissed_parent_keys: Iterable[str] = (),
) -> list[dict]:
    """Plan manual title review alerts for PDF-backed items with unrepairable bad titles."""
    repaired_set = set(repaired_parent_keys or ())
    dismissed_set = set(dismissed_parent_keys or ())
    attachments_by_parent: dict[str, list[dict]] = {}
    for item in attachments:
        data = item.get('data', {})
        parent_key = data.get('parentItem')
        if parent_key and attachment_is_pdf(item):
            attachments_by_parent.setdefault(parent_key, []).append(item)

    reviews: list[dict] = []
    for parent_key, parent_item in parent_items_by_key.items():
        if parent_key in repaired_set or parent_key in dismissed_set:
            continue
        parent_attachments = attachments_by_parent.get(parent_key)
        if not parent_attachments:
            continue
        reason = classify_bad_parent_title_reason(parent_item)
        if not reason:
            continue
        parent_data = parent_item.get('data', parent_item)
        first_att = parent_attachments[0]
        att_key = first_att.get('key') or first_att.get('data', {}).get('key') or ""
        att_name = os.path.basename(
            get_filename_from_item(first_att) or first_att.get('data', {}).get('title') or ''
        )
        reviews.append(
            {
                "parent_key": parent_key,
                "title": str(parent_data.get('title') or '').strip(),
                "reason": reason,
                "attachment_key": att_key,
                "attachment_name": att_name,
            }
        )
    return reviews


def sync_title_review_tags(
    zot: zotero.Zotero | None,
    attachments: list[dict],
    parent_items_by_key: dict[str, dict],
    stats: dict,
    *,
    repaired_parent_keys: Iterable[str] = (),
    apply: bool = True,
    tag_name: str = REVIEW_TITLE_TAG,
    state_path: str | None = None,
) -> list[dict]:
    """Tag items that need manual title review, respect manual tag removals, and clear stale tags once fixed."""
    stats.setdefault('title_review_needed', 0)
    stats.setdefault('title_review_tags_applied', 0)
    stats.setdefault('title_review_tags_removed', 0)
    stats.setdefault('title_review_dismissed', 0)
    stats.setdefault('title_review_items', [])
    stats.setdefault('repair_write_failures', 0)
    stats.setdefault('repair_write_failure_items', [])

    state = load_title_review_state(state_path)
    state, dismissed_keys, state_dirty = reconcile_title_review_dismissals(
        parent_items_by_key,
        state,
        tag_name=tag_name,
    )
    stats['title_review_dismissed'] = len(dismissed_keys)

    reviews = plan_manual_title_reviews(
        attachments,
        parent_items_by_key,
        repaired_parent_keys=repaired_parent_keys,
        dismissed_parent_keys=dismissed_keys,
    )
    flagged_keys = {entry["parent_key"] for entry in reviews}
    stats['title_review_needed'] = len(reviews)
    stats['title_review_items'] = reviews

    for entry in reviews:
        logging.warning(
            "[TITULO-REVISAO] Item %s (%s) needs a manual title from context: '%s' (attachment: '%s'). Tag '%s'.",
            entry["parent_key"],
            entry["reason"],
            entry["title"],
            entry["attachment_name"],
            tag_name,
        )

    if not apply or zot is None:
        return reviews

    add_candidates: list[tuple[str, dict]] = []
    add_norm_titles: dict[str, str] = {}
    for entry in reviews:
        parent_key = entry["parent_key"]
        parent_item = parent_items_by_key.get(parent_key)
        if not parent_item:
            continue
        norm_title = normalize_title_for_header_check(entry["title"])
        if _item_has_tag(parent_item, tag_name):
            if state["tagged"].get(parent_key) != norm_title:
                state["tagged"][parent_key] = norm_title
                state_dirty = True
            continue
        add_candidates.append((parent_key, parent_item))
        add_norm_titles[parent_key] = norm_title

    for parent_key in _batch_mutate_item_tag(
        zot,
        add_candidates,
        tag_name,
        remove=False,
        failure_log_format="[TITULO-REVISAO] Failed to apply tag on %s: %s",
        replace_item_data=True,
        on_failure=lambda key, exc: _record_repair_write_failure(
            stats,
            stage="review_tag_add",
            item_key=key,
            error=exc,
        )["error"],
    ):
        state["tagged"][parent_key] = add_norm_titles[parent_key]
        state["dismissed"].pop(parent_key, None)
        state_dirty = True
        stats['title_review_tags_applied'] += 1

    remove_candidates = [
        (parent_key, parent_item)
        for parent_key, parent_item in parent_items_by_key.items()
        if parent_key not in flagged_keys
    ]
    for parent_key in _batch_mutate_item_tag(
        zot,
        remove_candidates,
        tag_name,
        remove=True,
        failure_log_format="[TITULO-REVISAO] Failed to remove obsolete tag on %s: %s",
        replace_item_data=True,
        on_failure=lambda key, exc: _record_repair_write_failure(
            stats,
            stage="review_tag_remove",
            item_key=key,
            error=exc,
        )["error"],
    ):
        state["tagged"].pop(parent_key, None)
        state["dismissed"].pop(parent_key, None)
        state_dirty = True
        stats['title_review_tags_removed'] += 1

    if state_dirty:
        save_title_review_state(state, state_path)

    return reviews


def sync_no_ocr_tags(
    zot: zotero.Zotero | None,
    attachments: list[dict],
    parent_items_by_key: dict[str, dict],
    stats: dict,
    *,
    apply: bool = True,
    tag_name: str = NO_OCR_TAG,
    ocr_cache: dict[str, dict] | None = None,
    ocr_cache_path: str | None = None,
    pdftotext_bin: str | None | object = _PDF_BIN_UNSET,
    key_to_path: dict[str, str] | None = None,
) -> list[dict]:
    """Detect local PDFs without usable OCR/text and maintain NO_OCR_TAG in Zotero."""
    stats.setdefault('no_ocr_pdfs', 0)
    stats.setdefault('no_ocr_tags_applied', 0)
    stats.setdefault('no_ocr_tags_removed', 0)

    resolved_pdftotext = (
        shutil.which("pdftotext") if pdftotext_bin is _PDF_BIN_UNSET else pdftotext_bin
    )
    if not resolved_pdftotext:
        logging.warning("[OCR-AUDIT] pdftotext not found; skipping OCR check.")
        return []

    cache = ocr_cache if ocr_cache is not None else load_ocr_status_cache(ocr_cache_path)
    cache_before = dict(cache)
    cache_dirty = False

    att_by_key = build_item_by_key(attachments)
    results_by_att_key: dict[str, tuple[str, str, bool | None]] = {}
    uncached: list[tuple[str, str, str, str, os.stat_result]] = []
    try:
        resolved_local_copy_dir = str(Path(LOCAL_COPY_DIR).expanduser().resolve()) if LOCAL_COPY_DIR else ""
    except (OSError, ValueError, RuntimeError):
        resolved_local_copy_dir = ""

    for att in attachments:
        if not attachment_is_pdf(att):
            continue
        att_data = att.get('data', {})
        att_key = str(att.get('key') or att_data.get('key') or '').strip()
        if not att_key:
            continue
        local_path = None
        stat_result: os.stat_result | None = None
        if att_data.get('linkMode') == 'linked_file':
            local_path = get_attachment_file_path(att)
        else:
            mapped_path = key_to_path.get(att_key) if key_to_path is not None else None
            if mapped_path:
                try:
                    mapped_stat = os.stat(mapped_path)
                    if stat.S_ISREG(mapped_stat.st_mode):
                        local_path = mapped_path
                        stat_result = mapped_stat
                except OSError:
                    local_path = None
            if not local_path:
                expected_name = get_filename_from_item(att)
                if resolved_local_copy_dir and expected_name:
                    direct_path, direct_stat = _resolve_direct_local_pdf(
                        resolved_local_copy_dir,
                        att_key,
                        expected_name,
                    )
                    if direct_path and direct_stat is not None:
                        local_path = direct_path
                        stat_result = direct_stat
            if not local_path:
                key_dir = resolve_local_storage_key_dir(att_key)
                local_path = get_latest_pdf_path(key_dir) if key_dir else None
        if not local_path:
            continue

        norm_path = _normalize_cache_path(local_path)
        if stat_result is None:
            try:
                stat_result = os.stat(norm_path)
            except OSError:
                continue
        if not stat.S_ISREG(stat_result.st_mode):
            continue

        parent_key = str(att_data.get('parentItem') or '').strip()
        target_key = parent_key if (parent_key and parent_key in parent_items_by_key) else att_key
        filename = os.path.basename(get_filename_from_item(att) or local_path)

        hit, cached_val = _get_cached_ocr_status(norm_path, cache, stat_result=stat_result)
        if hit:
            results_by_att_key[att_key] = (target_key, filename, cached_val)
        else:
            uncached.append((att_key, target_key, filename, norm_path, stat_result))

    if uncached:
        def _probe_entry(entry: tuple[str, str, str, str, os.stat_result]) -> bool | None:
            return pdf_has_ocr_text(entry[3], pdftotext_bin=resolved_pdftotext)

        with ThreadPoolExecutor(max_workers=OCR_SCAN_WORKERS) as executor:
            probed_values = list(executor.map(_probe_entry, uncached))

        for (att_key, target_key, filename, norm_path, stat_result), has_ocr in zip(uncached, probed_values):
            if has_ocr is not None:
                _store_cached_ocr_status(cache, norm_path, stat_result, has_ocr)
                cache_dirty = True
            results_by_att_key[att_key] = (target_key, filename, has_ocr)

    if cache_dirty and cache != cache_before:
        save_ocr_status_cache(cache, path=ocr_cache_path)

    no_ocr_entries: list[dict] = []
    no_ocr_target_keys: set[str] = set()
    inspected_target_keys: set[str] = set()

    for att_key, (target_key, filename, has_ocr) in results_by_att_key.items():
        if has_ocr is None:
            continue
        inspected_target_keys.add(target_key)
        if has_ocr is False:
            no_ocr_target_keys.add(target_key)
            no_ocr_entries.append(
                {
                    "attachment_key": att_key,
                    "target_key": target_key,
                    "filename": filename,
                }
            )

    stats['no_ocr_pdfs'] = len(no_ocr_entries)

    if not apply or zot is None:
        logging.info(
            "[OCR-AUDIT] PDFs without OCR: %d | tags applied: +%d | removed: -%d.",
            stats['no_ocr_pdfs'],
            stats['no_ocr_tags_applied'],
            stats['no_ocr_tags_removed'],
        )
        return no_ocr_entries

    target_items_by_key: dict[str, dict] = {}
    for key in no_ocr_target_keys | inspected_target_keys:
        if key in parent_items_by_key:
            target_items_by_key[key] = parent_items_by_key[key]
        elif key in att_by_key:
            target_items_by_key[key] = att_by_key[key]

    add_candidates = [
        (target_key, target_items_by_key[target_key])
        for target_key in sorted(no_ocr_target_keys)
        if target_key in target_items_by_key
    ]
    stats['no_ocr_tags_applied'] += len(
        _batch_mutate_item_tag(
            zot,
            add_candidates,
            tag_name,
            remove=False,
            failure_log_format="[OCR-AUDIT] Failed to apply tag on %s: %s",
            replace_item_data=True,
        )
    )

    remove_candidates = [
        (target_key, target_items_by_key[target_key])
        for target_key in sorted(inspected_target_keys - no_ocr_target_keys)
        if target_key in target_items_by_key
    ]
    stats['no_ocr_tags_removed'] += len(
        _batch_mutate_item_tag(
            zot,
            remove_candidates,
            tag_name,
            remove=True,
            failure_log_format="[OCR-AUDIT] Failed to remove obsolete tag on %s: %s",
            replace_item_data=True,
        )
    )

    logging.info(
        "[OCR-AUDIT] PDFs without OCR: %d | tags applied: +%d | removed: -%d.",
        stats['no_ocr_pdfs'],
        stats['no_ocr_tags_applied'],
        stats['no_ocr_tags_removed'],
    )
    return no_ocr_entries


def _unescape_proc_mount_field(value: str) -> str:
    """Decode octal escapes used in /proc/mounts fields (e.g. \\040 -> space)."""
    return re.sub(r"\\([0-7]{3})", lambda match: chr(int(match.group(1), 8)), value)


def _is_valid_rclone_remote_prefix(remote_prefix: str) -> bool:
    """Return True if an rclone remote name (without ':') is safe for CLI usage."""
    if not remote_prefix or remote_prefix.startswith("-"):
        return False
    return not any(
        ord(ch) < 0x20 or ord(ch) == 0x7F or (ch.isspace() and ch != " ")
        for ch in remote_prefix
    )


def _is_safe_rclone_shortcut_name(name: str) -> bool:
    """Return True if an lsjson shortcut entry name is a safe single path segment."""
    if not name or name in {".", ".."}:
        return False
    if "/" in name or "\\" in name:
        return False
    if name.startswith("-"):
        return False
    return True


def resolve_rclone_remote_for_path(
    target_folder: str,
    *,
    mounts_text: str | None = None,
    remote_override: str | None = None,
) -> tuple[str, str] | None:
    """Resolve (remote_name_with_colon, relative_subpath) for a folder on an rclone mount."""
    override = (
        remote_override
        if remote_override is not None
        else os.environ.get("ZOTERO_SYNC_RCLONE_REMOTE", "")
    ).strip()
    if override:
        if ":" not in override:
            logging.warning("[OCR-SHORTCUTS] Invalid ZOTERO_SYNC_RCLONE_REMOTE: %r", override)
            return None
        remote_prefix, subpath = override.split(":", 1)
        remote_prefix = remote_prefix.strip(" ")
        if not _is_valid_rclone_remote_prefix(remote_prefix):
            logging.warning("[OCR-SHORTCUTS] Invalid ZOTERO_SYNC_RCLONE_REMOTE: %r", override)
            return None
        return f"{remote_prefix}:", subpath.strip("/")

    if not target_folder:
        return None
    candidates = {os.path.abspath(target_folder)}
    try:
        candidates.add(os.path.realpath(target_folder))
    except OSError:
        pass

    if mounts_text is None:
        try:
            with open("/proc/mounts", "r", encoding="utf-8", errors="replace") as fh:
                mounts_text = fh.read()
        except OSError:
            return None

    best_match: tuple[int, str, str] | None = None
    for line in mounts_text.splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        source_raw, mountpoint_raw, fstype = parts[0], parts[1], parts[2]
        if fstype != "fuse.rclone":
            continue
        source = _unescape_proc_mount_field(source_raw)
        mountpoint = _unescape_proc_mount_field(mountpoint_raw).rstrip("/") or "/"
        if ":" not in source:
            continue
        for cand in candidates:
            if cand == mountpoint:
                extra_rel = ""
            elif mountpoint == "/":
                extra_rel = cand.lstrip("/")
            elif cand.startswith(mountpoint + "/"):
                extra_rel = cand[len(mountpoint) + 1:]
            else:
                continue
            remote_prefix, mount_subpath = source.split(":", 1)
            remote_prefix = remote_prefix.strip(" ")
            if not _is_valid_rclone_remote_prefix(remote_prefix):
                logging.warning("[OCR-SHORTCUTS] Invalid rclone remote in mount: %r", source)
                continue
            combined_parts = [
                part for part in (mount_subpath.strip("/"), extra_rel.strip("/")) if part
            ]
            combined_rel = "/".join(combined_parts)
            score = len(mountpoint)
            if best_match is None or score > best_match[0]:
                best_match = (score, f"{remote_prefix}:", combined_rel)
    if best_match is None:
        return None
    return best_match[1], best_match[2]


def load_drive_ocr_shortcut_state_record(
    path: str | None = None,
) -> tuple[dict[str, dict], bool | None]:
    """Load versioned Drive OCR shortcut state and optional persisted folder_exists flag."""
    target = path or DRIVE_OCR_SHORTCUT_STATE_FILE
    try:
        with open(target, "r", encoding="utf-8") as fh:
            payload = json.load(fh)
    except (OSError, ValueError):
        return {}, None
    if not isinstance(payload, dict):
        return {}, None
    if payload.get("version") != DRIVE_OCR_SHORTCUT_STATE_VERSION:
        return {}, None
    shortcuts = payload.get("shortcuts")
    if not isinstance(shortcuts, dict):
        return {}, None
    filtered_shortcuts = {
        k: v
        for k, v in shortcuts.items()
        if isinstance(k, str) and isinstance(v, dict)
    }
    raw_folder_exists = payload.get("folder_exists")
    folder_exists = raw_folder_exists if isinstance(raw_folder_exists, bool) else None
    return filtered_shortcuts, folder_exists


def save_drive_ocr_shortcut_state(
    shortcuts: dict[str, dict],
    path: str | None = None,
    *,
    folder_exists: bool | None = None,
) -> None:
    """Persist versioned Drive OCR shortcut state atomically."""
    target = path or DRIVE_OCR_SHORTCUT_STATE_FILE
    parent_dir = os.path.dirname(target)
    if parent_dir:
        os.makedirs(parent_dir, exist_ok=True)
    tmp_path = f"{target}.tmp.{os.getpid()}"
    payload: dict[str, object] = {
        "version": DRIVE_OCR_SHORTCUT_STATE_VERSION,
        "shortcuts": dict(shortcuts or {}),
    }
    if folder_exists is not None:
        payload["folder_exists"] = bool(folder_exists)
    try:
        with open(tmp_path, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, ensure_ascii=False, indent=2, sort_keys=True)
        os.replace(tmp_path, target)
    except OSError as exc:
        logging.warning("[OCR-SHORTCUTS] Failed to save state to '%s': %s", target, exc)
        try:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)
        except OSError:
            pass


def build_drive_ocr_shortcut_plan(
    no_ocr_entries: list[dict],
    target_folder: str,
    attachments: list[dict],
    parent_items_by_key: dict[str, dict],
    collection_by_key: dict[str, dict],
    drive_paths: list[str],
    *,
    drive_indexes: tuple[dict, dict, dict, dict] | None = None,
) -> dict[str, str]:
    """Map desired shortcut filename -> POSIX relative path inside target_folder."""
    if not no_ocr_entries or not drive_paths:
        return {}
    resolved_indexes = _resolve_drive_indexes(target_folder, drive_paths, drive_indexes)

    att_by_key = build_item_by_key(attachments)
    ocr_prefix = f"{DRIVE_OCR_SHORTCUT_FOLDER_NAME}/"
    seen_relpaths: set[str] = set()
    resolved_relpaths: list[str] = []

    for entry in no_ocr_entries:
        att_key = str(entry.get("attachment_key") or "").strip()
        if not att_key:
            continue
        att = att_by_key.get(att_key)
        if not att or not attachment_is_pdf(att):
            continue
        if (att.get("data") or {}).get("deleted"):
            continue
        filename = os.path.basename(get_filename_from_item(att) or entry.get("filename") or "")
        if not filename:
            continue
        resolved = _resolve_attachment_drive_path(
            att,
            filename,
            target_folder,
            parent_items_by_key,
            collection_by_key,
            resolved_indexes,
        )
        if resolved is None:
            continue
        _, relpath = resolved
        relpath = relpath.replace("\\", "/")
        if (
            not relpath
            or relpath in {".", ".."}
            or relpath.startswith("../")
            or relpath == DRIVE_OCR_SHORTCUT_FOLDER_NAME
            or relpath.startswith(ocr_prefix)
        ):
            continue
        rel_key = normalize_relative_path_key(relpath)
        if rel_key in seen_relpaths:
            continue
        seen_relpaths.add(rel_key)
        resolved_relpaths.append(relpath)

    if not resolved_relpaths:
        return {}

    by_base_folded: dict[str, list[str]] = {}
    for relpath in sorted(resolved_relpaths, key=lambda p: p.casefold()):
        base = os.path.basename(relpath)
        by_base_folded.setdefault(base.casefold(), []).append(relpath)

    plan: dict[str, str] = {}
    used_names_folded: set[str] = set()
    for base_group in by_base_folded.values():
        if len(base_group) == 1:
            relpath = base_group[0]
            name = os.path.basename(relpath)
            if name.casefold() not in used_names_folded:
                plan[name] = relpath
                used_names_folded.add(name.casefold())
                continue
        for relpath in base_group:
            base = os.path.basename(relpath)
            stem, ext = os.path.splitext(base)
            parent_dir = os.path.dirname(relpath)
            parent_label = parent_dir.replace("/", " - ").strip()
            candidate = f"{stem} - {parent_label}{ext}" if parent_label else base
            if candidate.casefold() in used_names_folded:
                digest = hashlib.sha1(relpath.encode("utf-8", errors="ignore")).hexdigest()[:6]
                candidate = f"{stem} - {parent_label} [{digest}]{ext}" if parent_label else f"{stem} [{digest}]{ext}"
            plan[candidate] = relpath
            used_names_folded.add(candidate.casefold())
    return plan


def _is_rclone_not_found_stderr(stderr_text: str) -> bool:
    low = (stderr_text or "").lower()
    return any(
        token in low
        for token in ("directory not found", "not found", "doesn't exist", "no such file")
    )


def sync_drive_no_ocr_shortcut_folder(
    target_folder: str,
    no_ocr_entries: list[dict],
    attachments: list[dict],
    parent_items_by_key: dict[str, dict],
    collection_by_key: dict[str, dict],
    drive_paths: list[str],
    stats: dict,
    *,
    drive_indexes: tuple[dict, dict, dict, dict] | None = None,
    rclone_bin: str | None | object = _PDF_BIN_UNSET,
    mounts_text: str | None = None,
    remote_override: str | None = None,
    state_path: str | None = None,
    run_cmd: Callable[..., subprocess.CompletedProcess] = subprocess.run,
    max_workers: int = DRIVE_OCR_SHORTCUT_WORKERS,
) -> dict:
    """Maintain a Drive-only OCR/ folder containing real Drive shortcuts to PDFs without OCR."""
    stats.setdefault("no_ocr_shortcuts_total", 0)
    stats.setdefault("no_ocr_shortcuts_created", 0)
    stats.setdefault("no_ocr_shortcuts_removed", 0)
    stats.setdefault("no_ocr_folder_removed", 0)
    stats.setdefault("no_ocr_shortcuts_errors", 0)

    if not drive_paths:
        logging.info("[OCR-SHORTCUTS] Empty drive scan; keeping OCR folder unchanged.")
        return {"skipped": True, "reason": "empty_drive"}

    remote_info = resolve_rclone_remote_for_path(
        target_folder,
        mounts_text=mounts_text,
        remote_override=remote_override,
    )
    if remote_info is None:
        logging.debug("[OCR-SHORTCUTS] Target folder is not on an rclone mount; skipping OCR shortcuts.")
        return {"skipped": True, "reason": "not_rclone_mount"}

    resolved_rclone = shutil.which("rclone") if rclone_bin is _PDF_BIN_UNSET else rclone_bin
    if not resolved_rclone:
        logging.warning("[OCR-SHORTCUTS] rclone not found; OCR folder not updated.")
        return {"skipped": True, "reason": "missing_rclone"}

    remote_name, base_rel = remote_info
    ocr_rel = f"{base_rel}/{DRIVE_OCR_SHORTCUT_FOLDER_NAME}" if base_rel else DRIVE_OCR_SHORTCUT_FOLDER_NAME
    ocr_remote_path = f"{remote_name}{ocr_rel}"

    def _record_shortcut_error(
        operation: str,
        message: str,
        *,
        subject: str,
        **fields,
    ) -> None:
        stats["no_ocr_shortcuts_errors"] += 1
        record_sync_error(stats, message)
        log_event(
            "ZSW-OCR-001",
            "%s",
            message,
            subject=subject,
            in_stats=True,
            operation=operation,
            **fields,
        )

    desired = build_drive_ocr_shortcut_plan(
        no_ocr_entries,
        target_folder,
        attachments,
        parent_items_by_key,
        collection_by_key,
        drive_paths,
        drive_indexes=drive_indexes,
    )

    cached_state, cached_folder_exists = load_drive_ocr_shortcut_state_record(state_path)
    if not desired and not cached_state and cached_folder_exists is False:
        stats["no_ocr_shortcuts_total"] = 0
        return {"skipped": False, "folder_removed": False, "created": 0, "removed": 0}

    try:
        ls_res = run_cmd(
            [str(resolved_rclone), "lsjson", "--max-depth", "1", "--no-modtime", "--no-mimetype", "--", ocr_remote_path],
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        _record_shortcut_error(
            "lsjson",
            f"[OCR-SHORTCUTS] Failed to list '{ocr_remote_path}': {exc}",
            subject=f"lsjson:{ocr_remote_path}",
            remote_path=ocr_remote_path,
        )
        return {"skipped": False, "error": str(exc)}

    folder_exists = True
    existing_entries: list[dict] = []
    if ls_res.returncode != 0:
        if _is_rclone_not_found_stderr(ls_res.stderr):
            folder_exists = False
        else:
            err_text = (ls_res.stderr or "").strip()
            _record_shortcut_error(
                "lsjson",
                f"[OCR-SHORTCUTS] Error listing '{ocr_remote_path}' (rc={ls_res.returncode}): {err_text}",
                subject=f"lsjson:{ocr_remote_path}",
                remote_path=ocr_remote_path,
                returncode=ls_res.returncode,
            )
            return {"skipped": False, "error": err_text}
    else:
        try:
            parsed = json.loads(ls_res.stdout or "[]")
            if not isinstance(parsed, list):
                raise ValueError("lsjson output is not a list")
            existing_entries = [entry for entry in parsed if isinstance(entry, dict)]
        except ValueError as exc:
            _record_shortcut_error(
                "lsjson",
                f"[OCR-SHORTCUTS] Invalid JSON while listing '{ocr_remote_path}': {exc}",
                subject=f"lsjson:{ocr_remote_path}",
                remote_path=ocr_remote_path,
            )
            return {"skipped": False, "error": str(exc)}

    existing_shortcuts: dict[str, str] = {}
    non_shortcut_entries: list[str] = []
    for entry in existing_entries:
        name = str(entry.get("Name") or "")
        if not _is_safe_rclone_shortcut_name(name):
            if name:
                logging.warning("[OCR-SHORTCUTS] Skipping lsjson entry with invalid name: %r", name)
            continue
        entry_id = str(entry.get("ID") or "")
        if not entry.get("IsDir") and "\t" in entry_id:
            existing_shortcuts[name] = entry_id
        else:
            non_shortcut_entries.append(name)

    def _delete_shortcut(name: str) -> tuple[str, bool, str]:
        if not _is_safe_rclone_shortcut_name(name):
            return name, False, f"invalid shortcut name: {name!r}"
        try:
            res = run_cmd(
                [str(resolved_rclone), "deletefile", "--", f"{ocr_remote_path}/{name}"],
                capture_output=True,
                text=True,
                check=False,
                timeout=60,
            )
            if res.returncode == 0:
                return name, True, ""
            return name, False, (res.stderr or "").strip()
        except (OSError, subprocess.SubprocessError) as exc:
            return name, False, str(exc)

    def _delete_shortcuts_batch(names: list[str]) -> tuple[bool, str]:
        if any("\n" in name or "\r" in name or not _is_safe_rclone_shortcut_name(name) for name in names):
            return False, "invalid shortcut name"
        payload = "\n".join(names) + "\n"
        try:
            res = run_cmd(
                [
                    str(resolved_rclone),
                    "delete",
                    "--no-traverse",
                    "--files-from-raw",
                    "-",
                    "--",
                    ocr_remote_path,
                ],
                input=payload,
                capture_output=True,
                text=True,
                check=False,
                timeout=120,
            )
            if res.returncode == 0:
                return True, ""
            return False, (res.stderr or "").strip()
        except (OSError, subprocess.SubprocessError) as exc:
            return False, str(exc)

    def _delete_shortcuts_individually(
        names: list[str],
        *,
        error_label: str,
    ) -> tuple[set[str], set[str]]:
        removed: set[str] = set()
        failed: set[str] = set()
        with ThreadPoolExecutor(max_workers=workers) as executor:
            for name, ok, err in executor.map(_delete_shortcut, names):
                if ok:
                    removed.add(name)
                    stats["no_ocr_shortcuts_removed"] += 1
                else:
                    failed.add(name)
                    _record_shortcut_error(
                        "deletefile",
                        f"[OCR-SHORTCUTS] {error_label} '{name}': {err}",
                        subject=f"deletefile:{ocr_remote_path}/{name}",
                        remote_path=f"{ocr_remote_path}/{name}",
                        shortcut=name,
                    )
        return removed, failed

    def _remove_shortcuts(
        names: list[str],
        *,
        error_label: str,
    ) -> tuple[set[str], set[str]]:
        if not names:
            return set(), set()
        ok, err = _delete_shortcuts_batch(names)
        if ok:
            removed = set(names)
            stats["no_ocr_shortcuts_removed"] += len(removed)
            return removed, set()
        logging.warning(
            "[OCR-SHORTCUTS] Batch removal failed in '%s' (%s); trying individual removal.",
            ocr_remote_path,
            err,
        )
        return _delete_shortcuts_individually(names, error_label=error_label)

    def _create_shortcut(item: tuple[str, str]) -> tuple[str, str, bool, str]:
        name, relpath = item
        src_remote_rel = f"{base_rel}/{relpath}" if base_rel else relpath
        dst_remote_rel = f"{ocr_rel}/{name}"
        try:
            res = run_cmd(
                [str(resolved_rclone), "backend", "shortcut", "--", remote_name, src_remote_rel, dst_remote_rel],
                capture_output=True,
                text=True,
                check=False,
                timeout=60,
            )
            if res.returncode == 0:
                return name, relpath, True, ""
            return name, relpath, False, (res.stderr or "").strip()
        except (OSError, subprocess.SubprocessError) as exc:
            return name, relpath, False, str(exc)

    workers = max(1, int(max_workers or 1))

    if not desired:
        stats["no_ocr_shortcuts_total"] = 0
        if not folder_exists:
            if cached_state or cached_folder_exists is not False:
                save_drive_ocr_shortcut_state({}, path=state_path, folder_exists=False)
            return {"skipped": False, "folder_removed": False, "created": 0, "removed": 0}

        delete_errors = 0
        removed_names: set[str] = set()
        folder_removed = False
        if non_shortcut_entries:
            if existing_shortcuts:
                removed_names, failed_names = _remove_shortcuts(
                    sorted(existing_shortcuts),
                    error_label="Failed to remove shortcut",
                )
                delete_errors = len(failed_names)
            logging.warning(
                "[OCR-SHORTCUTS] Folder '%s' contains non-shortcut items (%s); keeping folder.",
                ocr_remote_path,
                ", ".join(sorted(non_shortcut_entries)[:5]),
            )
        elif existing_shortcuts:
            purge_ok = False
            purge_err = ""
            try:
                purge_res = run_cmd(
                    [str(resolved_rclone), "purge", "--", ocr_remote_path],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=120,
                )
                if purge_res.returncode == 0:
                    purge_ok = True
                else:
                    purge_err = (purge_res.stderr or "").strip()
            except (OSError, subprocess.SubprocessError) as exc:
                purge_err = str(exc)

            if purge_ok:
                removed_names = set(existing_shortcuts)
                stats["no_ocr_shortcuts_removed"] += len(removed_names)
                folder_removed = True
                stats["no_ocr_folder_removed"] = 1
                logging.info("[OCR-SHORTCUTS] No PDFs without OCR; folder '%s' removed.", ocr_remote_path)
            else:
                logging.warning(
                    "[OCR-SHORTCUTS] Failed to purge '%s' (%s); trying individual removal.",
                    ocr_remote_path,
                    purge_err,
                )
                removed_names, failed_names = _delete_shortcuts_individually(
                    sorted(existing_shortcuts),
                    error_label="Failed to remove shortcut",
                )
                delete_errors = len(failed_names)
                if delete_errors == 0:
                    try:
                        rm_res = run_cmd(
                            [str(resolved_rclone), "rmdir", "--", ocr_remote_path],
                            capture_output=True,
                            text=True,
                            check=False,
                            timeout=60,
                        )
                        if rm_res.returncode == 0:
                            folder_removed = True
                            stats["no_ocr_folder_removed"] = 1
                            logging.info("[OCR-SHORTCUTS] No PDFs without OCR; folder '%s' removed.", ocr_remote_path)
                        else:
                            err_text = (rm_res.stderr or "").strip()
                            _record_shortcut_error(
                                "rmdir",
                                f"[OCR-SHORTCUTS] Failed to remove folder '{ocr_remote_path}': {err_text}",
                                subject=f"rmdir:{ocr_remote_path}",
                                remote_path=ocr_remote_path,
                                returncode=rm_res.returncode,
                            )
                    except (OSError, subprocess.SubprocessError) as exc:
                        _record_shortcut_error(
                            "rmdir",
                            f"[OCR-SHORTCUTS] Failed to remove folder '{ocr_remote_path}': {exc}",
                            subject=f"rmdir:{ocr_remote_path}",
                            remote_path=ocr_remote_path,
                        )
        else:
            try:
                rm_res = run_cmd(
                    [str(resolved_rclone), "rmdir", "--", ocr_remote_path],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=60,
                )
                if rm_res.returncode == 0:
                    folder_removed = True
                    stats["no_ocr_folder_removed"] = 1
                    logging.info("[OCR-SHORTCUTS] No PDFs without OCR; folder '%s' removed.", ocr_remote_path)
                else:
                    err_text = (rm_res.stderr or "").strip()
                    _record_shortcut_error(
                        "rmdir",
                        f"[OCR-SHORTCUTS] Failed to remove folder '{ocr_remote_path}': {err_text}",
                        subject=f"rmdir:{ocr_remote_path}",
                        remote_path=ocr_remote_path,
                        returncode=rm_res.returncode,
                    )
            except (OSError, subprocess.SubprocessError) as exc:
                _record_shortcut_error(
                    "rmdir",
                    f"[OCR-SHORTCUTS] Failed to remove folder '{ocr_remote_path}': {exc}",
                    subject=f"rmdir:{ocr_remote_path}",
                    remote_path=ocr_remote_path,
                )
        remaining_state = {
            name: meta
            for name, meta in cached_state.items()
            if name in existing_shortcuts and name not in removed_names
        }
        if folder_removed:
            remaining_state = {}
        final_folder_exists = not folder_removed
        if remaining_state != cached_state or final_folder_exists != cached_folder_exists:
            save_drive_ocr_shortcut_state(
                remaining_state,
                path=state_path,
                folder_exists=final_folder_exists,
            )
        return {
            "skipped": False,
            "folder_removed": folder_removed,
            "created": 0,
            "removed": len(removed_names),
        }

    to_remove = sorted(
        name
        for name in existing_shortcuts
        if name not in desired
        or (name in cached_state and cached_state[name].get("relpath") != desired[name])
    )
    removed_names, failed_remove_names = _remove_shortcuts(
        to_remove,
        error_label="Failed to remove obsolete shortcut",
    )

    to_create = [
        (name, relpath)
        for name, relpath in sorted(desired.items())
        if name not in failed_remove_names and (name not in existing_shortcuts or name in removed_names)
    ]
    created_names: dict[str, str] = {}
    if to_create:
        if not folder_exists:
            try:
                mk_res = run_cmd(
                    [str(resolved_rclone), "mkdir", "--", ocr_remote_path],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=60,
                )
                if mk_res.returncode != 0:
                    err_text = (mk_res.stderr or "").strip()
                    _record_shortcut_error(
                        "mkdir",
                        f"[OCR-SHORTCUTS] Failed to create folder '{ocr_remote_path}': {err_text}",
                        subject=f"mkdir:{ocr_remote_path}",
                        remote_path=ocr_remote_path,
                        returncode=mk_res.returncode,
                    )
                    return {"skipped": False, "error": err_text}
                folder_exists = True
            except (OSError, subprocess.SubprocessError) as exc:
                _record_shortcut_error(
                    "mkdir",
                    f"[OCR-SHORTCUTS] Failed to create folder '{ocr_remote_path}': {exc}",
                    subject=f"mkdir:{ocr_remote_path}",
                    remote_path=ocr_remote_path,
                )
                return {"skipped": False, "error": str(exc)}
        with ThreadPoolExecutor(max_workers=workers) as executor:
            for name, relpath, ok, err in executor.map(_create_shortcut, to_create):
                if ok:
                    created_names[name] = relpath
                    stats["no_ocr_shortcuts_created"] += 1
                else:
                    _record_shortcut_error(
                        "shortcut",
                        f"[OCR-SHORTCUTS] Failed to create shortcut '{name}' -> '{relpath}': {err}",
                        subject=f"shortcut:{ocr_remote_path}/{name}",
                        remote_path=f"{ocr_remote_path}/{name}",
                        shortcut=name,
                        relpath=relpath,
                    )

    new_state: dict[str, dict] = {}
    for name, relpath in desired.items():
        if name in created_names:
            new_state[name] = {"relpath": relpath}
        elif name in existing_shortcuts and name not in removed_names and name not in failed_remove_names:
            new_state[name] = {"relpath": relpath}
    for name in failed_remove_names:
        if name in cached_state:
            new_state[name] = cached_state[name]
    if new_state != cached_state or folder_exists != cached_folder_exists:
        save_drive_ocr_shortcut_state(
            new_state,
            path=state_path,
            folder_exists=folder_exists,
        )

    stats["no_ocr_shortcuts_total"] = len(new_state)
    logging.info(
        "[OCR-SHORTCUTS] Non-OCR shortcuts in '%s': %d | created: +%d | removed: -%d | errors: %d.",
        ocr_remote_path,
        stats["no_ocr_shortcuts_total"],
        stats["no_ocr_shortcuts_created"],
        stats["no_ocr_shortcuts_removed"],
        stats["no_ocr_shortcuts_errors"],
    )
    return {
        "skipped": False,
        "folder_removed": False,
        "created": len(created_names),
        "removed": len(removed_names),
        "total": stats["no_ocr_shortcuts_total"],
    }


def canonical_standalone_attachment_filename(item: dict) -> str | None:
    """Remove marcadores de cópia de anexos PDF standalone sem inventar metadados."""
    data = item.get('data', {})
    if data.get('parentItem') or not attachment_is_pdf(item):
        return None
    current_name = os.path.basename(get_filename_from_item(item) or data.get('title') or '')
    if not current_name:
        return None
    if not current_name.lower().endswith('.pdf'):
        current_name = f"{current_name}.pdf"
    desired = canonical_duplicate_filename(current_name)
    return desired if desired and desired != current_name else None



def filename_title_candidates(filename: str) -> list[str]:
    """Gera candidatos de título a partir de um nome de PDF no padrão Zotero."""
    stem = Path(os.path.basename(filename)).stem
    duplicate_stem = Path(canonical_duplicate_filename(filename)).stem
    raw_variants: list[str] = [stem, duplicate_stem]

    def clean(value: str) -> str:
        value = value.replace("_", " ")
        value = re.sub(r'\s*\(\d+\)\s*$', '', value)
        value = re.sub(r'(\b(?:18|19|20)\d{2})\s+\d+\s*$', r'\1', value)
        value = re.sub(r'\s+', ' ', value)
        return value.strip(" -_.")

    cleaned = clean(stem)
    raw_variants.append(cleaned)

    if " - " in cleaned:
        left, right = cleaned.rsplit(" - ", 1)
        if re.search(r'\b(?:18|19|20)\d{2}\b', right) or len(right.split()) <= 4:
            raw_variants.append(left)

    without_leading_citation = re.sub(
        r'^[A-Za-zÀ-ÿ0-9 ,._&+-]+?\(\s*(?:18|19|20)\d{2}\s*\)\s+',
        '',
        cleaned,
    )
    if without_leading_citation != cleaned:
        raw_variants.append(without_leading_citation)
        if " - " in without_leading_citation:
            raw_variants.append(without_leading_citation.rsplit(" - ", 1)[0])

    candidates: list[str] = []
    seen: set[str] = set()
    for variant in raw_variants:
        normalized = normalize_bibliographic_text(clean(variant))
        if len(normalized) < 20 or normalized in seen:
            continue
        seen.add(normalized)
        candidates.append(normalized)
    return candidates


SEQUENCE_MARKER_RE = re.compile(
    r'^(?P<base>.+?)\s+(?:(?:parte|part|volume|vol|tomo|livro|capitulo|cap|chapter)\s+)?'
    r'(?P<marker>i|ii|iii|iv|v|vi|vii|viii|ix|x|[1-9][0-9]*)$'
)


def _split_terminal_sequence_marker_normalized(normalized: str) -> tuple[str, str] | None:
    """Separa marcador terminal de série a partir de texto já normalizado."""
    match = SEQUENCE_MARKER_RE.match(normalized)
    if not match:
        return None
    base = match.group('base').strip()
    marker = match.group('marker').strip()
    if len(base) < 20:
        return None
    return base, marker


def _terminal_sequence_markers_conflict_parsed(
    left_marker: tuple[str, str] | None,
    right_marker: tuple[str, str] | None,
) -> bool:
    """Detecta conflito entre marcadores terminais já extraídos."""
    if not left_marker or not right_marker:
        return False
    return left_marker[0] == right_marker[0] and left_marker[1] != right_marker[1]


def _title_match_score_normalized(
    candidate: str,
    title: str,
    candidate_marker: tuple[str, str] | None,
    title_marker: tuple[str, str] | None,
    candidate_char_counts: Counter[str],
    title_char_counts: Counter[str],
) -> float:
    """Pontua correspondência entre títulos já normalizados com limites exatos para SequenceMatcher."""
    if len(candidate) < 20 or len(title) < 20:
        return 0.0
    if _terminal_sequence_markers_conflict_parsed(candidate_marker, title_marker):
        return 0.0

    if candidate == title:
        return 1.0

    if title.startswith(candidate):
        coverage = len(candidate) / len(title)
        if len(candidate) >= 35 or coverage >= 0.55:
            return min(0.95, 0.78 + (coverage * 0.17))

    if candidate.startswith(title):
        coverage = len(title) / len(candidate)
        if len(title) >= 35 or coverage >= 0.55:
            return min(0.94, 0.78 + (coverage * 0.16))

    if title in candidate and len(title) >= 30:
        coverage = len(title) / len(candidate)
        if coverage >= 0.70 and f" {title} " in f" {candidate} ":
            return 0.85

    if candidate in title and len(candidate) >= 30:
        coverage = len(candidate) / len(title)
        if coverage >= 0.80 and f" {candidate} " in f" {title} ":
            return 0.85

    total_len = len(candidate) + len(title)
    if (2.0 * min(len(candidate), len(title)) / total_len) < 0.92:
        return 0.0

    if len(candidate_char_counts) <= len(title_char_counts):
        smaller_counts, larger_counts = candidate_char_counts, title_char_counts
    else:
        smaller_counts, larger_counts = title_char_counts, candidate_char_counts
    overlap = 0
    larger_get = larger_counts.get
    for char, count in smaller_counts.items():
        other = larger_get(char)
        if other:
            overlap += count if count < other else other
    if (2.0 * overlap / total_len) < 0.92:
        return 0.0

    ratio = SequenceMatcher(None, candidate, title).ratio()
    if ratio >= 0.92:
        return ratio
    return 0.0


def bibliographic_item_entry(item: dict) -> dict | None:
    """Converte um item bibliográfico Zotero em entrada pesquisável para parent matching."""
    data = item.get('data', {})
    if data.get('itemType') == 'attachment':
        return None
    title = data.get('title') or ''
    normalized_title = normalize_bibliographic_text(title)
    if len(normalized_title) < 20:
        return None
    return {
        'key': item.get('key') or data.get('key'),
        'title': title,
        'normalized_title': normalized_title,
        'doi': normalize_doi(data.get('DOI')),
        'itemType': data.get('itemType'),
        'dateAdded': data.get('dateAdded'),
        'dateModified': data.get('dateModified'),
        'collections': list(data.get('collections') or []),
        'tags': list(data.get('tags') or []),
        'relations': dict(data.get('relations') or {}),
        'item': item,
        '_terminal_sequence_marker': _split_terminal_sequence_marker_normalized(normalized_title),
        '_title_char_counts': Counter(normalized_title),
    }


_PARENT_INDEX_STOPWORDS: frozenset[str] = frozenset({
    # Portuguese common short function words (accent-stripped)
    "para", "pela", "pelo", "pelas", "pelos", "como", "mais", "entre",
    "sobre", "suas", "seus", "esta", "este", "esse", "essa", "isso",
    "isto", "onde", "quando", "muito", "cada", "sendo", "foram", "pode",
    "alem", "apos", "ante",
    # English common short function words
    "with", "from", "that", "this", "into", "over", "their", "they",
    "them", "have", "been", "were", "will", "also", "than", "then",
    "some", "such", "only", "very", "more", "most", "about", "after",
    "under", "before", "between", "through", "during", "within", "without",
})


def _parent_index_tokens(normalized_title: str) -> list[str]:
    """Extrai tokens significativos de um título normalizado para o índice invertido."""
    tokens = normalized_title.split()
    if not tokens:
        return []
    qualifying: list[str] = []
    seen: set[str] = set()
    for token in tokens:
        if len(token) >= 4 and token not in _PARENT_INDEX_STOPWORDS and token not in seen:
            seen.add(token)
            qualifying.append(token)
    if qualifying:
        return qualifying
    return list(dict.fromkeys(tokens))


class BibliographicParentIndex(list):
    """Lista de entradas bibliográficas com mapas auxiliares para busca sublinear."""

    def __init__(self, entries: Iterable[dict] = ()) -> None:
        super().__init__()
        self.by_exact_title: dict[str, list[dict]] = {}
        self.by_prefix20: dict[str, list[dict]] = {}
        self.by_token: dict[str, list[dict]] = {}
        self.by_length: dict[int, list[dict]] = {}
        for entry in entries:
            self._add_entry(entry)

    def _add_entry(self, entry: dict) -> None:
        super().append(entry)
        normalized_title = entry.get('normalized_title') or ''
        if not normalized_title:
            return
        self.by_exact_title.setdefault(normalized_title, []).append(entry)
        if len(normalized_title) >= 20:
            self.by_prefix20.setdefault(normalized_title[:20], []).append(entry)
        for token in _parent_index_tokens(normalized_title):
            self.by_token.setdefault(token, []).append(entry)
        self.by_length.setdefault(len(normalized_title), []).append(entry)

    def __deepcopy__(self, memo: dict[int, object]) -> BibliographicParentIndex:
        copied = BibliographicParentIndex()
        memo[id(self)] = copied
        for entry in self:
            copied._add_entry(copy.deepcopy(entry, memo))
        return copied


def build_bibliographic_parent_index(items: list[dict]) -> list[dict]:
    """Cria índice de itens bibliográficos que podem receber anexos novos."""
    entries = BibliographicParentIndex()
    seen_keys: set[str] = set()
    for item in items:
        entry = bibliographic_item_entry(item)
        key = entry.get('key') if entry else None
        if not entry or not key or key in seen_keys:
            continue
        seen_keys.add(key)
        entries._add_entry(entry)
    return entries


def find_parent_candidates_for_pdf(
    filename: str,
    parent_index: list[dict],
    min_score: float = 0.82,
) -> list[dict]:
    """Encontra itens bibliográficos candidatos a pai de um PDF novo."""
    title_candidates = filename_title_candidates(filename)
    if not title_candidates:
        return []

    prepared_candidates = [
        (
            candidate,
            _split_terminal_sequence_marker_normalized(candidate),
            Counter(candidate),
        )
        for candidate in title_candidates
    ]

    if isinstance(parent_index, BibliographicParentIndex):
        candidate_entries: list[dict] = []
        seen_entry_keys: set[object] = set()
        by_exact_title = parent_index.by_exact_title
        by_prefix20 = parent_index.by_prefix20
        by_token = parent_index.by_token
        by_length = parent_index.by_length

        def _gather(entries: list[dict] | None) -> None:
            if not entries:
                return
            for entry in entries:
                entry_key = entry.get('key')
                dedup_key = entry_key if entry_key is not None else id(entry)
                if dedup_key not in seen_entry_keys:
                    seen_entry_keys.add(dedup_key)
                    candidate_entries.append(entry)

        for candidate, _, _ in prepared_candidates:
            _gather(by_exact_title.get(candidate))
            _gather(by_prefix20.get(candidate[:20]))
            tokens = candidate.split()
            for token in dict.fromkeys(tokens):
                _gather(by_token.get(token))
            if len(tokens) == 1:
                len_c = len(candidate)
                min_len = max(20, math.floor(len_c * 0.92 / 1.08))
                max_len = math.ceil(len_c * 1.08 / 0.92)
                for target_len in range(min_len, max_len + 1):
                    if (2.0 * min(len_c, target_len) / (len_c + target_len)) >= 0.92:
                        _gather(by_length.get(target_len))

        entries_to_score: Iterable[dict] = candidate_entries
    else:
        entries_to_score = parent_index

    matches: list[dict] = []
    for entry in entries_to_score:
        if '_terminal_sequence_marker' in entry and '_title_char_counts' in entry:
            entry_title = entry.get('normalized_title') or ''
            if len(entry_title) < 20:
                continue
            entry_marker = entry['_terminal_sequence_marker']
            entry_char_counts = entry['_title_char_counts']
        else:
            entry_title = normalize_bibliographic_text(entry.get('normalized_title') or '')
            if len(entry_title) < 20:
                continue
            entry_marker = _split_terminal_sequence_marker_normalized(entry_title)
            entry_char_counts = Counter(entry_title)

        best_score = 0.0
        best_candidate = ""
        for candidate, candidate_marker, candidate_char_counts in prepared_candidates:
            score = _title_match_score_normalized(
                candidate,
                entry_title,
                candidate_marker,
                entry_marker,
                candidate_char_counts,
                entry_char_counts,
            )
            if score > best_score:
                best_score = score
                best_candidate = candidate
                if best_score == 1.0:
                    break
        if best_score >= min_score:
            match = {
                key: value
                for key, value in entry.items()
                if key not in ('_terminal_sequence_marker', '_title_char_counts')
            }
            match['score'] = round(best_score, 4)
            match['matched_candidate'] = best_candidate
            matches.append(match)

    matches.sort(key=lambda match: (-match['score'], match.get('dateAdded') or '', match['key']))
    return matches


def top_parent_candidates_are_different_item_types(candidates: list[dict]) -> bool:
    """Detecta empate de título explicado por tipos bibliográficos diferentes."""
    item_types = {
        (candidate.get('itemType') or '').strip()
        for candidate in candidates
        if candidate.get('itemType')
    }
    return len(item_types) > 1


def select_parent_for_new_attachment(
    filename: str,
    parent_index: list[dict],
    tie_margin: float = 0.03,
) -> tuple[dict | None, list[dict]]:
    """Seleciona pai único e seguro para anexar PDF novo, ou bloqueia ambiguidade."""
    candidates = find_parent_candidates_for_pdf(filename, parent_index)
    if not candidates:
        return None, []

    best_score = candidates[0]['score']
    top_candidates = [
        candidate for candidate in candidates
        if best_score - candidate['score'] <= tie_margin
    ]
    if len(top_candidates) == 1:
        return top_candidates[0], candidates
    if top_parent_candidates_are_different_item_types(top_candidates):
        return None, []
    return None, candidates


def bibliographic_duplicate_identity(entry: dict) -> tuple[str, str] | None:
    """Retorna identidade conservadora para agrupar duplicatas bibliográficas."""
    doi = entry.get('doi') or ''
    if doi:
        return ('doi', doi)
    title = entry.get('normalized_title') or ''
    item_type = (entry.get('itemType') or '').strip()
    if len(title) >= 20 and item_type:
        return ('title+type', f"{item_type}:{title}")
    if len(title) >= 20:
        return ('title', title)
    return None


def build_bibliographic_duplicate_groups(parent_index: list[dict]) -> list[dict]:
    """Agrupa itens bibliográficos duplicados por DOI ou título normalizado exato."""
    grouped: dict[tuple[str, str], list[dict]] = {}
    for entry in parent_index:
        identity = bibliographic_duplicate_identity(entry)
        if not identity:
            continue
        grouped.setdefault(identity, []).append(entry)

    duplicate_groups: list[dict] = []
    for identity, entries in grouped.items():
        if len(entries) < 2:
            continue
        sorted_entries = sorted(entries, key=lambda entry: (entry.get('dateAdded') or '', entry.get('key') or ''))
        duplicate_groups.append({
            'identity': identity,
            'items': sorted_entries,
        })
    return duplicate_groups


def attachment_is_pdf(item: dict) -> bool:
    """Confirma se um child item é anexo PDF."""
    data = item.get('data', {})
    if data.get('itemType') != 'attachment':
        return False
    if data.get('linkMode') == 'imported_url':
        return False
    filename = get_filename_from_item(item)
    content_type = (data.get('contentType') or '').lower()
    return filename.lower().endswith('.pdf') or content_type == 'application/pdf'


def classify_unsafe_duplicate_child(child: dict) -> dict:
    """Classifica children que impedem limpeza automática de duplicata."""
    data = child.get('data', {})
    child_key = child.get('key') or data.get('key') or '?'
    item_type = (data.get('itemType') or '').lower()
    annotation_type = (data.get('annotationType') or '').lower()
    content_type = (data.get('contentType') or '').lower()
    link_mode = (data.get('linkMode') or '').lower()

    if item_type == 'note':
        return {'key': child_key, 'reason': 'note', 'label': 'nota'}
    if item_type == 'annotation':
        if annotation_type == 'highlight':
            return {'key': child_key, 'reason': 'highlight', 'label': 'highlight'}
        if annotation_type:
            return {
                'key': child_key,
                'reason': f'annotation:{annotation_type}',
                'label': f'anotação {annotation_type}',
            }
        return {'key': child_key, 'reason': 'annotation', 'label': 'anotação'}
    if item_type == 'attachment' and (link_mode == 'imported_url' or content_type == 'text/html'):
        return {'key': child_key, 'reason': 'snapshot', 'label': 'snapshot HTML'}
    if item_type == 'attachment':
        return {'key': child_key, 'reason': 'non_pdf_attachment', 'label': 'anexo não-PDF'}
    if item_type:
        return {'key': child_key, 'reason': f'child:{item_type}', 'label': f'child {item_type}'}
    return {'key': child_key, 'reason': 'unknown_child', 'label': 'child desconhecido'}


def describe_unsafe_duplicate_children(summary: dict) -> str:
    """Explica por que children do item duplicado bloqueiam a deleção."""
    details = summary.get('unsafe_child_details') or []
    if not details:
        return ""
    labels: list[str] = []
    seen: set[str] = set()
    for detail in details:
        label = detail.get('label') or 'child preservado'
        if label in seen:
            continue
        seen.add(label)
        labels.append(label)
    if len(labels) == 1:
        return f"item duplicado tem {labels[0]} filho"
    return f"item duplicado tem filhos preservados: {', '.join(labels)}"


def summarize_duplicate_children(
    children: list[dict],
    key_to_path: dict[str, str] | None = None,
) -> dict:
    """Resume children de item duplicado sem permitir deleção quando há dados únicos."""
    key_to_path = key_to_path or {}
    summary = {
        'pdf_hashes': set(),
        'pdf_filenames': [],
        'unsafe_children': [],
        'unsafe_child_details': [],
        'missing_hash_attachments': [],
    }

    for child in children:
        data = child.get('data', {})
        child_key = child.get('key') or data.get('key')
        if not attachment_is_pdf(child):
            unsafe_detail = classify_unsafe_duplicate_child(child)
            summary['unsafe_children'].append(unsafe_detail['key'])
            summary['unsafe_child_details'].append(unsafe_detail)
            continue

        filename = get_filename_from_item(child)
        summary['pdf_filenames'].append(filename)
        local_path = key_to_path.get(child_key) if child_key else None
        if not local_path:
            local_key_dir = resolve_local_storage_key_dir(child_key) if child_key else None
            local_path = get_latest_pdf_path(local_key_dir) if local_key_dir else None
        if not local_path or not os.path.exists(local_path):
            summary['missing_hash_attachments'].append(child_key or filename or '?')
            continue
        file_hash = compute_sha256(local_path)
        if file_hash:
            summary['pdf_hashes'].add(file_hash)
        else:
            summary['missing_hash_attachments'].append(child_key or filename or '?')

    return summary


def _entry_timestamp(entry: dict) -> float:
    parsed = parse_zotero_date(entry.get('dateAdded') or '')
    return parsed.timestamp() if parsed else float('inf')


def choose_bibliographic_duplicate_keeper(
    entries: list[dict],
    child_summaries: dict[str, dict],
) -> dict:
    """Escolhe item mestre preservando PDFs antes de preferir antiguidade."""
    def score(entry: dict) -> tuple[int, int, float, str]:
        summary = child_summaries.get(entry.get('key'), {})
        has_pdf = 1 if summary.get('pdf_hashes') else 0
        has_non_copy_pdf = 1 if any(
            not is_copy_variant_filename(filename)
            for filename in summary.get('pdf_filenames', [])
        ) else 0
        return (has_pdf, has_non_copy_pdf, -_entry_timestamp(entry), entry.get('key') or '')

    return max(entries, key=score)

def duplicate_summary_has_child_content(summary: dict) -> bool:
    """Indica se o item duplicado tem algum child que precisa ser preservado."""
    return bool(
        summary.get('pdf_hashes')
        or summary.get('pdf_filenames')
        or summary.get('unsafe_child_details')
        or summary.get('unsafe_children')
        or summary.get('missing_hash_attachments')
    )


def duplicate_item_can_be_deleted(
    duplicate_entry: dict,
    keeper_entry: dict,
    duplicate_summary: dict,
    keeper_summary: dict,
) -> tuple[bool, str]:
    """Decide se uma duplicata bibliográfica pode ser apagada sem perder conteúdo."""
    duplicate_has_child_content = duplicate_summary_has_child_content(duplicate_summary)
    keeper_has_child_content = duplicate_summary_has_child_content(keeper_summary)
    if not duplicate_has_child_content and (
        keeper_has_child_content
        or (
            duplicate_entry.get('doi')
            and duplicate_entry.get('doi') == keeper_entry.get('doi')
        )
    ):
        return True, "item duplicado sem anexos"

    if duplicate_entry.get('relations'):
        return False, "item duplicado tem relações Zotero"
    unsafe_reason = describe_unsafe_duplicate_children(duplicate_summary)
    if unsafe_reason:
        return False, unsafe_reason
    if duplicate_summary.get('missing_hash_attachments'):
        return False, "não foi possível validar hash de todos os anexos PDF"

    duplicate_hashes = set(duplicate_summary.get('pdf_hashes') or set())
    keeper_hashes = set(keeper_summary.get('pdf_hashes') or set())
    if not duplicate_entry.get('doi') and not duplicate_hashes and not keeper_hashes:
        return False, "duplicata por título sem DOI nem PDF redundante validado"
    if duplicate_hashes and not duplicate_hashes.issubset(keeper_hashes):
        return False, "item duplicado tem PDF não redundante no mestre"
    return True, "seguro"

def _merge_duplicate_metadata_into_data(
    base_data: dict,
    duplicate_entries: Iterable[dict],
) -> tuple[dict, bool]:
    """Aplica coleções, tags e relações de duplicatas em uma cópia de `base_data`.

    Retorna `(merged_data, changed)`.
    """
    data = dict(base_data)
    changed = False

    current_collections = list(data.get('collections') or [])
    merged_collections_set = set(current_collections)
    for duplicate_entry in duplicate_entries:
        merged_collections_set.update(duplicate_entry.get('collections') or [])
    merged_collections = sorted(merged_collections_set)
    if merged_collections != current_collections:
        data['collections'] = merged_collections
        changed = True

    current_tags = list(data.get('tags') or [])
    by_tag = {
        tag.get('tag'): tag
        for tag in current_tags
        if isinstance(tag, dict) and tag.get('tag')
    }
    tags_changed = False
    for duplicate_entry in duplicate_entries:
        for tag in duplicate_entry.get('tags') or []:
            if not isinstance(tag, dict):
                continue
            tag_name = tag.get('tag')
            if tag_name and tag_name not in by_tag:
                by_tag[tag_name] = tag
                tags_changed = True
    if tags_changed:
        data['tags'] = list(by_tag.values())
        changed = True

    current_relations = dict(data.get('relations') or {})
    merged_relations = {key: value for key, value in current_relations.items()}
    relations_changed = False
    for duplicate_entry in duplicate_entries:
        for predicate, duplicate_value in (duplicate_entry.get('relations') or {}).items():
            if not predicate or not duplicate_value:
                continue
            current_value = merged_relations.get(predicate)
            if not current_value:
                merged_relations[predicate] = duplicate_value
                relations_changed = True
                continue
            current_values = current_value if isinstance(current_value, list) else [current_value]
            duplicate_values = duplicate_value if isinstance(duplicate_value, list) else [duplicate_value]
            combined = list(current_values)
            for value in duplicate_values:
                if value not in combined:
                    combined.append(value)
                    relations_changed = True
            merged_relations[predicate] = combined if len(combined) > 1 else combined[0]
    if relations_changed:
        data['relations'] = merged_relations
        changed = True

    return data, changed


def _make_keeper_metadata_conflict_rebuilder(
    duplicate_entries_by_keeper_key: dict[str, list[dict]],
) -> Callable[[dict, dict], dict | None | bool]:
    """Reconstrói payload de mesclagem do mestre após conflito HTTP 412."""
    def _rebuild(batch_entry: dict, fresh_item: dict) -> dict | None | bool:
        fresh_data = dict(fresh_item.get("data") or fresh_item)
        if fresh_data.get("deleted"):
            return False
        duplicates = duplicate_entries_by_keeper_key.get(batch_entry["key"]) or []
        merged_data, changed = _merge_duplicate_metadata_into_data(fresh_data, duplicates)
        if not changed:
            return None
        return merged_data

    return _rebuild


def merge_duplicate_metadata_into_keeper(
    zot: zotero.Zotero,
    keeper_entry: dict,
    duplicate_entry: dict,
) -> bool:
    """Preserva coleções, tags e relações da duplicata antes de apagá-la."""
    keeper_item = keeper_entry.get('item')
    if not keeper_item:
        return True

    base_data = dict(keeper_item.get('data') or keeper_item)
    merged_data, changed = _merge_duplicate_metadata_into_data(base_data, [duplicate_entry])
    if changed:
        if keeper_item.get('data') is not None:
            keeper_item['data'] = merged_data
        zot.update_item(sanitize_zotero_update_payload(merged_data))
    return True


def sanitize_zotero_update_payload(item_data: dict) -> dict:
    """Remove campos somente leitura antes de chamar zot.update_item()."""
    return {
        key: value
        for key, value in item_data.items()
        if key not in ZOTERO_READONLY_UPDATE_FIELDS
    }


def _is_zotero_batch_item_conflict(detail: object) -> bool:
    """Identifica conflito de versão HTTP 412 em uma entrada `failed` de resposta em lote."""
    if isinstance(detail, dict):
        code = detail.get("code")
        if code == 412 or str(code) == "412":
            return True
        msg = str(detail.get("message") or "").lower()
        return "412" in msg or (
            "modified" in msg and ("version" in msg or "since" in msg)
        )
    if isinstance(detail, BaseException):
        return _is_zotero_precondition_failed(detail)
    msg = str(detail or "").lower()
    return bool(re.search(r"\b412\b", msg)) and any(
        token in msg for token in ("precondition", "http 412", "code: 412", "version", "modified")
    )


def _extract_zotero_batch_response_json(zot: object, result: object, prev_request: object) -> dict | None:
    """Extrai o dicionário JSON da resposta de `zot.update_items`, quando disponível."""
    if isinstance(result, dict):
        return result
    request = getattr(zot, "request", None)
    if request is None or request is prev_request:
        return None
    json_fn = getattr(request, "json", None)
    if not callable(json_fn):
        return None
    try:
        parsed = json_fn()
    except Exception:
        return None
    return parsed if isinstance(parsed, dict) else None


def _retry_single_item_update_after_conflict(
    zot: zotero.Zotero,
    entry: dict,
    rebuild_on_conflict: Callable[[dict, dict], dict | None | bool] | None,
) -> tuple[bool, dict | None, object]:
    """Recarrega um item específico após HTTP 412 e tenta atualizar novamente via `zot.update_item`."""
    key = entry["key"]
    try:
        fresh_item = zot.item(key)
        if not _has_item_data(fresh_item):
            return False, None, f"Recarga do item {key} após HTTP 412 não retornou dados válidos."

        if rebuild_on_conflict is not None:
            retry_payload = rebuild_on_conflict(entry, fresh_item)
        else:
            fresh_data = dict(fresh_item.get("data") or fresh_item)
            retry_payload = dict(entry["payload"])
            if "version" in fresh_data:
                retry_payload["version"] = fresh_data["version"]

        if retry_payload is False:
            return False, None, f"Atualização do item {key} cancelada após recarga de conflito."
        if retry_payload is None:
            fresh_data = dict(fresh_item.get("data") or fresh_item)
            fresh_version = fresh_item.get("version", fresh_data.get("version"))
            return True, {"data": fresh_data, "version": fresh_version, "unchanged": True}, None

        res = zot.update_item(sanitize_zotero_update_payload(retry_payload))
        if res is False:
            return False, None, f"Zotero não confirmou atualização do item {key} após HTTP 412."
        new_version = _extract_last_modified_version(zot)
        return True, {"data": dict(retry_payload), "version": new_version, "unchanged": False}, None
    except Exception as exc:
        return False, None, exc


def _update_single_zotero_item_with_retry(
    zot: zotero.Zotero,
    entry: dict,
    rebuild_on_conflict: Callable[[dict, dict], dict | None | bool] | None,
) -> tuple[bool, dict | None, object]:
    """Atualiza um único item via `zot.update_item`, com recarga otimista em caso de HTTP 412."""
    key = entry["key"]
    payload = entry["payload"]
    try:
        res = zot.update_item(sanitize_zotero_update_payload(payload))
        if res is False:
            return False, None, f"Zotero não confirmou atualização do item {key}."
        new_version = _extract_last_modified_version(zot)
        return True, {"data": dict(payload), "version": new_version, "unchanged": False}, None
    except Exception as exc:
        if _is_zotero_precondition_failed(exc):
            return _retry_single_item_update_after_conflict(zot, entry, rebuild_on_conflict)
        return False, None, exc


def update_zotero_items_batch(
    zot: zotero.Zotero,
    entries: list[dict],
    *,
    batch_size: int = WEB_CACHE_BATCH_SIZE,
    rebuild_on_conflict: Callable[[dict, dict], dict | None | bool] | None = None,
) -> dict[str, dict]:
    """Atualiza itens Zotero em lotes de até 50 objetos via `zot.update_items` (`POST /items/`).

    Cada item em `entries` deve conter ao menos `key` e `payload` (dict de dados do item).
    Inspeciona `successful`, `unchanged` e `failed` por índice na resposta de `zot.request`
    e trata conflitos HTTP 412 por chave via `zot.item` + `zot.update_item` sem falhar o lote.
    """
    confirmed: dict[str, dict] = {}
    failed: dict[str, object] = {}
    if not entries:
        return {"confirmed": confirmed, "failed": failed}

    effective_batch = min(WEB_CACHE_BATCH_SIZE, max(1, int(batch_size)))
    supports_batch = callable(getattr(zot, "update_items", None))

    if not supports_batch:
        for entry in entries:
            key = entry["key"]
            ok, info, err = _update_single_zotero_item_with_retry(zot, entry, rebuild_on_conflict)
            if ok and info is not None:
                confirmed[key] = info
            else:
                failed[key] = err
        return {"confirmed": confirmed, "failed": failed}

    for chunk in _chunked(entries, effective_batch):
        sanitized_payloads = [sanitize_zotero_update_payload(entry["payload"]) for entry in chunk]
        prev_request = getattr(zot, "request", None)
        try:
            result = zot.update_items(sanitized_payloads)
        except Exception as batch_exc:
            if _is_zotero_precondition_failed(batch_exc):
                for entry in chunk:
                    key = entry["key"]
                    ok, info, err = _retry_single_item_update_after_conflict(
                        zot, entry, rebuild_on_conflict
                    )
                    if ok and info is not None:
                        confirmed[key] = info
                    else:
                        failed[key] = err
            else:
                for entry in chunk:
                    key = entry["key"]
                    ok, info, err = _update_single_zotero_item_with_retry(
                        zot, entry, rebuild_on_conflict
                    )
                    if ok and info is not None:
                        confirmed[key] = info
                    else:
                        failed[key] = err
            continue

        chunk_version = _extract_last_modified_version(zot)
        resp_json = _extract_zotero_batch_response_json(zot, result, prev_request)
        if resp_json is None:
            if result is False:
                for entry in chunk:
                    failed[entry["key"]] = "Zotero não confirmou atualização em lote."
            else:
                for entry in chunk:
                    confirmed[entry["key"]] = {
                        "data": dict(entry["payload"]),
                        "version": chunk_version,
                        "unchanged": False,
                    }
            continue

        successful_map = resp_json.get("successful")
        if not isinstance(successful_map, dict):
            successful_map = {}
        success_map = resp_json.get("success")
        if not isinstance(success_map, dict):
            success_map = {}
        unchanged_map = resp_json.get("unchanged")
        if not isinstance(unchanged_map, dict):
            unchanged_map = {}
        failed_map = resp_json.get("failed")
        if not isinstance(failed_map, dict):
            failed_map = {}

        conflict_entries: list[dict] = []
        for idx, entry in enumerate(chunk):
            key = entry["key"]
            idx_str = str(idx)
            succ_obj = successful_map.get(idx_str)
            if succ_obj is None:
                succ_obj = successful_map.get(idx)
            succ_key = success_map.get(idx_str)
            if succ_key is None:
                succ_key = success_map.get(idx)

            if succ_obj is not None or succ_key is not None:
                item_version = chunk_version
                applied_data = dict(entry["payload"])
                if isinstance(succ_obj, dict):
                    if isinstance(succ_obj.get("data"), dict):
                        applied_data = dict(succ_obj["data"])
                    if succ_obj.get("version") is not None:
                        item_version = succ_obj.get("version")
                    elif isinstance(succ_obj.get("data"), dict) and succ_obj["data"].get("version") is not None:
                        item_version = succ_obj["data"].get("version")
                confirmed[key] = {
                    "data": applied_data,
                    "version": item_version,
                    "unchanged": False,
                }
                continue

            if idx_str in unchanged_map or idx in unchanged_map:
                confirmed[key] = {
                    "data": dict(entry["payload"]),
                    "version": chunk_version,
                    "unchanged": True,
                }
                continue

            fail_detail = failed_map.get(idx_str)
            if fail_detail is None:
                fail_detail = failed_map.get(idx)
            if fail_detail is not None and _is_zotero_batch_item_conflict(fail_detail):
                conflict_entries.append(entry)
            else:
                failed[key] = fail_detail or "Zotero não confirmou atualização do item no lote."

        for entry in conflict_entries:
            key = entry["key"]
            ok, info, err = _retry_single_item_update_after_conflict(
                zot, entry, rebuild_on_conflict
            )
            if ok and info is not None:
                confirmed[key] = info
            else:
                failed[key] = err

    return {"confirmed": confirmed, "failed": failed}

def record_current_review_duplicate(stats: dict, item_key: str) -> None:
    """Registra item que ainda precisa manter tag de revisão nesta execução."""
    if item_key:
        stats.setdefault('current_review_duplicate_keys', set()).add(item_key)


def clear_stale_review_duplicate_tags(
    zot: zotero.Zotero,
    parent_index: list[dict],
    stats: dict,
    tag_name: str = REVIEW_DUPLICATE_TAG,
    mutate_items: bool = True,
) -> None:
    """Remove tags antigas dos itens que não foram marcados como risco nesta execução."""
    current_keys = stats.setdefault('current_review_duplicate_keys', set())
    stats.setdefault('review_tags_removed', 0)
    candidates: list[tuple[str, dict]] = []
    seen_keys: set[str] = set()
    for entry in parent_index:
        if not isinstance(entry, dict):
            continue
        item_obj = entry.get('item') if 'item' in entry else entry
        raw_data = (item_obj or {}).get('data') or item_obj or {}
        if not isinstance(raw_data, dict):
            continue
        item_key = entry.get('key') or (item_obj or {}).get('key') or raw_data.get('key')
        if not item_key or item_key in current_keys or item_key in seen_keys:
            continue
        tags = raw_data.get('tags')
        if not tags or not any(isinstance(tag, dict) and tag.get("tag") == tag_name for tag in tags):
            continue
        seen_keys.add(item_key)
        candidates.append((item_key, item_obj))

    for item_key in _batch_mutate_item_tag(
        zot,
        candidates,
        tag_name,
        remove=True,
        failure_log_format="[TAG] Failed to remove review tag from item %s: %s",
        mutate_items=mutate_items,
        replace_item_data=False,
    ):
        stats['review_tags_removed'] += 1
        logging.info("[TAG] Item %s no longer matches as duplicate; tag '%s' removed.", item_key, tag_name)



def add_review_tag_to_item(
    zot: zotero.Zotero,
    item_key: str,
    reason: str,
    item: dict | None = None,
    tag_name: str = REVIEW_DUPLICATE_TAG,
) -> bool:
    """Marca um item Zotero para revisão manual de duplicidade."""
    if not item_key:
        return False
    try:
        current_item = item if item and item.get("data") else zot.item(item_key)
        item_data = dict(current_item.get("data") or current_item)
        tags = list(item_data.get("tags") or [])
        if any(tag.get("tag") == tag_name for tag in tags if isinstance(tag, dict)):
            return False
        tags.append({"tag": tag_name})
        item_data["tags"] = tags
        zot.update_item(sanitize_zotero_update_payload(item_data))
        if item is not None:
            item.setdefault("data", {})["tags"] = tags
        logging.info("[TAG] Item %s tagged with '%s' for manual review: %s", item_key, tag_name, reason)
        return True
    except Exception as exc:
        logging.warning("[TAG] Failed to tag item %s for manual review: %s", item_key, exc)
        return False


class DriveScan:
    """Uma varredura recursiva de PDFs por execução, reaproveitada pelas etapas do sync.

    Cada varredura custa dezenas de segundos num mount rclone. Quem move, renomeia ou apaga
    PDFs deve chamar `replace()` com a lista resultante ou `invalidate()`; nenhuma etapa
    deve reutilizar a lista depois de mutar o drive sem fazer isso.
    """

    def __init__(self, root: str, stats: dict):
        self.root = root
        self.stats = stats
        self.scans = 0
        self.revision = 0
        self._paths: list[str] | None = None
        self._stats: dict[str, os.stat_result] = {}

    def paths(self) -> list[str]:
        if self._paths is None:
            stat_map: dict[str, os.stat_result] = {}
            self._paths = collect_all_pdfs(self.root, self.stats, stat_map=stat_map)
            self._stats = stat_map
            self.scans += 1
            self.revision += 1
        return self._paths

    def stat_for(self, path: str) -> os.stat_result | None:
        return self._stats.get(path)

    def replace(
        self,
        paths: list[str],
        stat_map: dict[str, os.stat_result] | None = None,
    ) -> None:
        self._paths = list(paths)
        self._stats = dict(stat_map) if stat_map is not None else {}
        self.revision += 1

    def invalidate(self) -> None:
        self._paths = None
        self._stats.clear()
        self.revision += 1


def _is_skipped_drive_dir(name: str) -> bool:
    """Retorna True para diretórios ocultos ou auxiliares que nunca devem ser percorridos no drive."""
    return name.startswith('.') or name in {'__pycache__', 'trash'}


def _is_managed_drive_ocr_dir(root_dir: str, current_dir: str, name: str) -> bool:
    """Retorna True apenas para a pasta OCR gerenciada na raiz de TARGET_FOLDER."""
    return (
        name == DRIVE_OCR_SHORTCUT_FOLDER_NAME
        and os.path.abspath(current_dir) == os.path.abspath(root_dir)
    )


def collect_all_pdfs(
    directory: str,
    stats: dict,
    stat_map: dict[str, os.stat_result] | None = None,
) -> list[str]:
    """Retorna todos os PDFs da pasta, incluindo subpastas, ordenados do mais recente ao mais antigo."""
    logging.info("[SCAN] Starting recursive PDF scan in %s", directory)

    entries: list[tuple[float, str]] = []

    try:
        for root, dirnames, filenames in os.walk(directory):
            dirnames[:] = [
                name for name in dirnames
                if not _is_skipped_drive_dir(name)
                and not _is_managed_drive_ocr_dir(directory, root, name)
            ]
            for name in filenames:
                if not name.lower().endswith('.pdf'):
                    continue
                file_path = os.path.join(root, name)
                try:
                    file_stat = os.stat(file_path)
                except OSError as exc:
                    logging.warning("[SCAN] Could not read mtime of '%s': %s", file_path, exc)
                    continue
                if stat_map is not None:
                    stat_map[file_path] = file_stat
                entries.append((file_stat.st_mtime, file_path))
    except FileNotFoundError:
        logging.error("Target folder not found: %s", directory)
        return []
    except PermissionError:
        logging.error("Permission denied accessing folder: %s", directory)
        return []
    except Exception as exc:
        logging.error("Error scanning folder '%s': %s", directory, exc)
        return []

    if not entries:
        logging.info("[SCAN] No PDFs found in %s.", directory)
        return []

    entries.sort(key=lambda x: x[0], reverse=True)

    stats['folder_total_pdfs'] = len(entries)
    stats['folder_checked_pdfs'] = len(entries)

    logging.info("[SCAN] PDFs found: %d", len(entries))

    return [path for _, path in entries]


def preprocess_drive_copy_variants(
    file_paths: list[str],
    stats: dict,
    trust_existing: bool = False,
) -> list[str]:
    """Normaliza nomes com marcador de cópia antes do loop principal do sync."""
    stats.setdefault('preprocessed_drive_copy_variants', 0)
    stats.setdefault('blocked_drive_copy_variants', 0)
    seen_paths: set[str] = set()
    normalized_paths: list[str] = []
    for file_path in file_paths:
        if not file_path:
            continue
        current_path = file_path
        file_name = os.path.basename(file_path)
        is_copy = is_copy_variant_filename(file_name)
        if not trust_existing or is_copy:
            if not os.path.exists(file_path):
                continue
        if is_copy:
            desired_name = canonical_duplicate_filename(file_name)
            desired_path = os.path.join(os.path.dirname(file_path), desired_name)
            new_path = relocate_drive_file(file_path, desired_path, None, stats)
            if new_path != file_path:
                stats['preprocessed_drive_copy_variants'] += 1
                current_path = new_path
                logging.info(
                    "[PRE-COPY] Copy marker consolidated before sync: '%s' -> '%s'.",
                    file_path,
                    new_path,
                )
            elif is_copy_variant_filename(os.path.basename(new_path)):
                stats['blocked_drive_copy_variants'] += 1
                logging.warning(
                    "[PRE-COPY] Could not consolidate copy marker for '%s'.",
                    file_path,
                )
            if not os.path.exists(current_path):
                continue
        abs_path = os.path.abspath(current_path)
        if abs_path in seen_paths:
            continue
        seen_paths.add(abs_path)
        normalized_paths.append(current_path)
    return normalized_paths


# Snapshot local da biblioteca Zotero. Listar a biblioteca inteira custa dezenas de
# segundos por chamada; com o snapshot, uma execução sem mudanças custa uma requisição.
LIBRARY_SNAPSHOT_FILE = os.path.join(CACHE_DIR, "library_snapshot.json")
LIBRARY_SNAPSHOT_SCHEMA = 2
LIBRARY_SNAPSHOT_FULL_REFRESH_DAYS = get_env_int("ZOTERO_SNAPSHOT_FULL_REFRESH_DAYS", 7)
# Anotações de leitor são numerosas e nenhum fluxo do sync as usa.
LIBRARY_SNAPSHOT_ITEM_FILTER = "-annotation"


class ZoteroLibraryCache:
    """Snapshot incremental dos itens da biblioteca, mantido por `since` e feed de apagados.

    Itens na lixeira só chegam com `includeTrashed=1` (marcados `deleted`); exclusões
    permanentes só aparecem no feed `deleted`. Os dois precisam ser aplicados, senão o
    snapshot acumula itens que já não existem. Qualquer falha incremental cai numa
    recarga completa; o chamador decide o que fazer se a recarga completa também falhar.
    """

    def __init__(
        self,
        zot: zotero.Zotero,
        path: str | None = None,
        full_refresh_days: int | None = None,
        now=None,
    ):
        self.zot = zot
        self.path = path or LIBRARY_SNAPSHOT_FILE
        self.full_refresh_days = (
            LIBRARY_SNAPSHOT_FULL_REFRESH_DAYS if full_refresh_days is None else full_refresh_days
        )
        self._now = now or (lambda: datetime.now(UTC))
        self.library = f"{zot.library_type}/{zot.library_id}"
        self.version = 0
        self.full_at: datetime | None = None
        self.items: dict[str, dict] = {}
        self.collections_by_key: dict[str, dict] = {}
        self.last_mode = "none"
        self._loaded = False
        self._revision = 0
        self._views: dict[str, tuple[int, list[dict]]] = {}
        self._defer_save_depth = 0
        self._dirty_on_disk = False

    _DOMAIN_VIEWS: dict[str, tuple[str, ...]] = {
        "attachments": ("attachments", "all_items"),
        "bibliographic": (
            "bibliographic_items",
            "bibliographic_items_with_untitled",
            "bibliographic_parent_index",
            "all_items",
        ),
        "other_items": ("all_items",),
        "collections": ("collections",),
    }

    @classmethod
    def _classify_item_domain(cls, item: dict) -> str:
        data = item.get("data") or {}
        if data.get("itemType") == "attachment":
            return "attachments"
        if cls._is_bibliographic_item(item, include_untitled=True):
            return "bibliographic"
        return "other_items"

    def _bump_revision(self, *, domains: Iterable[str] | None = None) -> None:
        self._revision += 1
        if domains is None:
            self._views.clear()
            return
        invalidated: set[str] = set()
        for domain in domains:
            invalidated.update(self._DOMAIN_VIEWS.get(domain, ()))
        for view_name in invalidated:
            self._views.pop(view_name, None)
        for view_name, (_, view) in list(self._views.items()):
            self._views[view_name] = (self._revision, view)

    @property
    def defer_saves(self) -> bool:
        return self._defer_save_depth > 0

    def _persist_or_mark_dirty(self) -> None:
        if self._defer_save_depth > 0:
            self._dirty_on_disk = True
        else:
            self._save()
            self._dirty_on_disk = False

    def flush(self) -> bool:
        """Persiste o snapshot no disco se houver alterações pendentes em memória."""
        if not self._dirty_on_disk:
            return False
        self._save()
        self._dirty_on_disk = False
        return True

    @contextmanager
    def deferred_persistence(self) -> Iterator[ZoteroLibraryCache]:
        """Adia gravações em disco durante o bloco e faz flush único ao sair."""
        self._defer_save_depth += 1
        try:
            yield self
        finally:
            self._defer_save_depth = max(0, self._defer_save_depth - 1)
            if self._defer_save_depth == 0:
                self.flush()

    def has_snapshot(self) -> bool:
        return self._loaded and (self.last_mode != "none" or self.version > 0 or self._revision > 0)

    def _load(self) -> None:
        """Lê o snapshot do disco; qualquer inconsistência descarta tudo e força recarga completa."""
        self._loaded = True
        try:
            with open(self.path, encoding="utf-8") as handle:
                payload = json.load(handle)
            if payload.get("schema") != LIBRARY_SNAPSHOT_SCHEMA:
                raise ValueError("incompatible schema version")
            if payload.get("library") != self.library:
                raise ValueError("snapshot belongs to another library")
            items = payload["items"]
            collections = payload["collections"]
            version = int(payload["version"])
            full_at = datetime.fromisoformat(payload["full_at"])
            if not isinstance(items, dict) or not isinstance(collections, dict) or version <= 0:
                raise ValueError("invalid snapshot content")
        except FileNotFoundError:
            return
        except (OSError, ValueError, KeyError, TypeError) as exc:
            logging.warning("[SNAPSHOT] Snapshot ignored (%s); performing full reload.", exc)
            return
        self.items, self.collections_by_key, self.version, self.full_at = items, collections, version, full_at
        self._dirty_on_disk = False
        self._bump_revision()

    def _save(self) -> None:
        payload = {
            "schema": LIBRARY_SNAPSHOT_SCHEMA,
            "library": self.library,
            "version": self.version,
            "full_at": self.full_at.isoformat() if self.full_at else None,
            "items": self.items,
            "collections": self.collections_by_key,
        }
        temp_path = f"{self.path}.tmp"
        try:
            os.makedirs(os.path.dirname(self.path), exist_ok=True)
            with open(temp_path, "w", encoding="utf-8") as handle:
                json.dump(payload, handle, ensure_ascii=False)
            os.replace(temp_path, self.path)
        except OSError as exc:
            logging.warning("[SNAPSHOT] Could not write snapshot: %s", exc)

    def _full_refresh_due(self) -> bool:
        if not self.version or not self.full_at:
            return True
        return (self._now() - self.full_at).days >= self.full_refresh_days

    def _fetch_full(self, version: int) -> None:
        fetched = self.zot.everything(self.zot.items(itemType=LIBRARY_SNAPSHOT_ITEM_FILTER))
        fetched_collections = self.zot.everything(self.zot.collections())
        self.items = {item["key"]: item for item in fetched if item.get("key")}
        self.collections_by_key = {
            col["key"]: col for col in fetched_collections if isinstance(col, dict) and col.get("key")
        }
        self.version = version
        self.full_at = self._now()
        self.last_mode = "full"
        self._bump_revision()
        self._persist_or_mark_dirty()
        logging.info(
            "[SNAPSHOT] Full reload: %d items, %d collections at version %d.",
            len(self.items), len(self.collections_by_key), version,
        )

    def _fetch_incremental(self, version: int) -> None:
        changed = self.zot.everything(self.zot.items(
            since=self.version,
            includeTrashed=1,
            itemType=LIBRARY_SNAPSHOT_ITEM_FILTER,
        ))
        changed_collections = self.zot.everything(self.zot.collections(since=self.version))
        deleted_feed = self.zot.deleted(since=self.version) or {}
        removed = 0
        affected_collections: set[str] = set()
        changed_domains: set[str] = set()
        for item in changed:
            key = item.get("key")
            if not key:
                continue
            old_item = self.items.get(key)
            old_cols = set((old_item.get("data") or {}).get("collections") or []) if isinstance(old_item, dict) else set()
            data = item.get("data") or {}
            new_cols = set(data.get("collections") or [])
            if data.get("deleted"):
                affected_collections.update(old_cols | new_cols)
                if self.items.pop(key, None) is not None:
                    removed += 1
                    changed_domains.add(self._classify_item_domain(old_item))
            else:
                if old_cols != new_cols:
                    affected_collections.update(old_cols ^ new_cols)
                if old_item is not None:
                    changed_domains.add(self._classify_item_domain(old_item))
                changed_domains.add(self._classify_item_domain(item))
                self.items[key] = item
        for key in deleted_feed.get("items", []):
            old_item = self.items.pop(key, None)
            if old_item is not None:
                removed += 1
                changed_domains.add(self._classify_item_domain(old_item))
                affected_collections.update((old_item.get("data") or {}).get("collections") or [])
        removed_collections = 0
        for col in changed_collections:
            if not isinstance(col, dict):
                continue
            key = col.get("key")
            if not key:
                continue
            if (col.get("data") or {}).get("deleted"):
                if self.collections_by_key.pop(key, None) is not None:
                    removed_collections += 1
                    changed_domains.add("collections")
            else:
                self.collections_by_key[key] = col
                changed_domains.add("collections")
        for key in deleted_feed.get("collections", []):
            if self.collections_by_key.pop(key, None) is not None:
                removed_collections += 1
                changed_domains.add("collections")
        for col_key in affected_collections:
            col = self.collections_by_key.get(col_key)
            if isinstance(col, dict):
                meta = col.get("meta")
                if isinstance(meta, dict) and "numItems" in meta:
                    updated_col = dict(col)
                    updated_meta = dict(meta)
                    updated_meta.pop("numItems", None)
                    updated_col["meta"] = updated_meta
                    self.collections_by_key[col_key] = updated_col
                    changed_domains.add("collections")
        self.version = version
        self.last_mode = "incremental"
        self._bump_revision(domains=changed_domains)
        self._persist_or_mark_dirty()
        logging.info(
            "[SNAPSHOT] Incremental: %d items updated, %d items deleted, %d collections updated, %d collections deleted, %d items and %d collections at version %d.",
            len(changed), removed, len(changed_collections), removed_collections,
            len(self.items), len(self.collections_by_key), version,
        )

    def refresh(self) -> str:
        """Atualiza o snapshot até a versão atual. Retorna 'unchanged', 'incremental' ou 'full'."""
        if not self._loaded:
            self._load()
        # A versão é lida antes da busca: itens alterados durante a paginação têm versão
        # maior e voltam no próximo `since`, então nada se perde por concorrência.
        current = int(self.zot.last_modified_version())
        if not self._full_refresh_due():
            if current == self.version:
                self.last_mode = "unchanged"
                return self.last_mode
            if current > self.version:
                try:
                    self._fetch_incremental(current)
                    return self.last_mode
                except Exception as exc:
                    logging.warning("[SNAPSHOT] Incremental update failed (%s); performing full reload.", exc)
            else:
                logging.warning(
                    "[SNAPSHOT] Library version (%d) is lower than snapshot version (%d); performing full reload.",
                    current, self.version,
                )
        self._fetch_full(current)
        return self.last_mode

    def attachments(self, read_only: bool = False) -> list[dict]:
        """Anexos do mais recente ao mais antigo; por padrão devolve cópias independentes do snapshot."""
        view = self._get_view(
            "attachments",
            lambda: [item for item in self.items.values() if (item.get("data") or {}).get("itemType") == "attachment"],
        )
        return view if read_only else copy.deepcopy(view)

    @staticmethod
    def _is_bibliographic_item(item: dict, *, include_untitled: bool = False) -> bool:
        data = item.get("data") or {}
        if data.get("parentItem"):
            return False
        if data.get("itemType") in ("attachment", "note", "annotation"):
            return False
        if not include_untitled and not data.get("title"):
            return False
        return True

    def bibliographic_items(self, read_only: bool = False, *, include_untitled: bool = False) -> list[dict]:
        """Itens top-level não-anexo (com título por padrão), do mais recente ao mais antigo."""
        if include_untitled:
            view = self._get_view(
                "bibliographic_items_with_untitled",
                lambda: [
                    item for item in self.items.values()
                    if self._is_bibliographic_item(item, include_untitled=True)
                ],
            )
            return view if read_only else copy.deepcopy(view)
        view = self._get_view(
            "bibliographic_items",
            lambda: [
                item for item in self.items.values()
                if self._is_bibliographic_item(item, include_untitled=False)
            ],
        )
        return view if read_only else copy.deepcopy(view)

    def bibliographic_items_by_keys(
        self,
        keys,
        *,
        read_only: bool = False,
        include_untitled: bool = False,
    ) -> dict[str, dict]:
        """Busca direta O(K) de itens bibliográficos por chave no snapshot."""
        matched: dict[str, dict] = {}
        seen: set[str] = set()
        for key in keys:
            if not key or key in seen:
                continue
            seen.add(key)
            item = self.items.get(key)
            if item is None or not self._is_bibliographic_item(item, include_untitled=include_untitled):
                continue
            matched[key] = item if read_only else copy.deepcopy(item)
        return matched

    def bibliographic_parent_index(self, read_only: bool = False) -> list[dict]:
        """Índice de itens bibliográficos para parent matching, em cache em memória por revisão."""
        cached = self._views.get("bibliographic_parent_index")
        if cached is not None and cached[0] == self._revision:
            view = cached[1]
        else:
            view = build_bibliographic_parent_index(self.bibliographic_items(read_only=True))
            self._views["bibliographic_parent_index"] = (self._revision, view)
        return view if read_only else copy.deepcopy(view)

    def all_items(self, read_only: bool = False) -> list[dict]:
        """Todos os itens do snapshot, sem anotações; por padrão devolve cópias independentes."""
        view = self._get_view("all_items", lambda: list(self.items.values()))
        return view if read_only else copy.deepcopy(view)

    def collections(self, read_only: bool = False) -> list[dict]:
        """Todas as coleções do snapshot; por padrão devolve cópias independentes."""
        cached = self._views.get("collections")
        if cached is not None and cached[0] == self._revision:
            view = cached[1]
        else:
            view = sorted(self.collections_by_key.values(), key=lambda col: col.get("key") or "")
            self._views["collections"] = (self._revision, view)
        return view if read_only else copy.deepcopy(view)

    def _get_view(self, view_name: str, builder) -> list[dict]:
        cached = self._views.get(view_name)
        if cached is not None and cached[0] == self._revision:
            return cached[1]
        ordered = self._sort_items(builder())
        self._views[view_name] = (self._revision, ordered)
        return ordered

    @staticmethod
    def _sort_items(items: list[dict]) -> list[dict]:
        ordered = sorted(items, key=lambda item: item.get("key") or "")
        ordered.sort(key=lambda item: (item.get("data") or {}).get("dateAdded") or "", reverse=True)
        return ordered

    def children_for_parents(self, parent_keys) -> dict[str, list[dict]]:
        """Agrupa filhos não apagados dos pais pedidos em uma única varredura, como cópias independentes."""
        requested = {key for key in parent_keys if key}
        if not requested:
            return {}
        grouped: dict[str, list[dict]] = {key: [] for key in requested}
        for item in self.items.values():
            data = item.get("data") or {}
            parent_key = data.get("parentItem")
            if not parent_key or parent_key not in grouped:
                continue
            if data.get("deleted"):
                continue
            grouped[parent_key].append(item)
        return {
            parent_key: self._sorted_copies(children)
            for parent_key, children in grouped.items()
        }

    @staticmethod
    def _sorted_copies(items: list[dict]) -> list[dict]:
        # Os chamadores alteram os itens que recebem; cópias impedem que isso vaze para o snapshot.
        return copy.deepcopy(ZoteroLibraryCache._sort_items(items))


_LIBRARY_CACHE: ZoteroLibraryCache | None = None


def get_library_cache(zot: zotero.Zotero) -> ZoteroLibraryCache:
    """Cache único por cliente Zotero, reaproveitado entre as coletas de uma execução."""
    global _LIBRARY_CACHE
    if _LIBRARY_CACHE is None or _LIBRARY_CACHE.zot is not zot:
        _LIBRARY_CACHE = ZoteroLibraryCache(zot)
    return _LIBRARY_CACHE


def _cache_has_snapshot(cache: ZoteroLibraryCache) -> bool:
    """Retorna se o cache já possui snapshot carregado, com fallback para mocks sem has_snapshot."""
    if hasattr(cache, "has_snapshot"):
        return bool(cache.has_snapshot())
    return bool(getattr(cache, "_loaded", False))


def _get_loaded_library_cache(zot: zotero.Zotero, *, refresh: bool = True) -> ZoteroLibraryCache:
    """Obtém o cache da biblioteca e atualiza o snapshot quando solicitado ou ainda frio."""
    cache = get_library_cache(zot)
    if refresh or not _cache_has_snapshot(cache):
        cache.refresh()
    return cache


def index_attachment_items(items: list[dict], stats: dict) -> tuple[list[dict], dict, dict]:
    """Indexa nomes de arquivo sem mutar os itens recebidos; o primeiro nome encontrado (mais recente) vence."""
    existing_filenames: dict = {}
    existing_filenames_aggressive: dict = {}
    for item in items:
        data = item.get('data', {})

        filename = get_filename_from_item(item)
        if filename:
            info = {
                'original': filename,
                'key': item['key'],
                'dateModified': data.get('dateModified'),
            }
            norm_file = normalize_filename(filename)
            norm_agg_file = normalize_aggressive(filename)
            if norm_file and norm_file not in existing_filenames:
                existing_filenames[norm_file] = info
            if norm_agg_file and norm_agg_file not in existing_filenames_aggressive:
                existing_filenames_aggressive[norm_agg_file] = info

    stats['zotero_attachments_scanned'] = len(items)
    logging.info(
        "[ZOT] Attachments: %d | Unique names (basic): %d | (aggressive): %d",
        len(items),
        len(existing_filenames),
        len(existing_filenames_aggressive),
    )
    # Retorna tupla consistente mesmo quando vazio.
    return items, existing_filenames, existing_filenames_aggressive


def collect_all_attachments_full(
    zot: zotero.Zotero,
    stats: dict,
) -> tuple[list[dict], dict, dict]:
    """Lista TODOS os anexos paginando a API, sem snapshot. Falha de página encerra a lista."""
    page_size = 100
    start = 0
    all_items: list[dict] = []

    logging.info("[ZOT] Starting full attachment scan (no limit).")

    while True:
        try:
            items = zot.items(
                itemType='attachment',
                limit=page_size,
                start=start,
                sort='dateAdded',
                direction='desc',
            )
        except Exception as exc:
            logging.error("[ZOT] Failed to fetch attachments (start=%d): %s", start, exc)
            break

        if not items:
            break

        logging.debug("[ZOT] Page received. start=%d | items=%d | total=%d", start, len(items), len(all_items) + len(items))
        all_items.extend(items)

        if len(items) < page_size:
            break
        start += page_size

    return index_attachment_items(all_items, stats)


def collect_all_attachments(
    zot: zotero.Zotero,
    stats: dict,
    refresh: bool = True,
    read_only: bool = False,
    include_indexes: bool = True,
) -> tuple[list[dict], dict, dict]:
    """Anexos da biblioteca inteira, a partir do snapshot incremental.

    existing_filenames / existing_filenames_aggressive indexam TODOS os anexos: uma janela
    de "recentes" deixava anexos antigos fora da comparação e gerava duplicatas. Se o
    snapshot falhar de qualquer forma, volta à listagem completa pela API.
    """
    try:
        cache = _get_loaded_library_cache(zot, refresh=refresh)
        items = cache.attachments(read_only=read_only)
    except Exception as exc:
        logging.warning("[SNAPSHOT] Snapshot unavailable (%s); falling back to full attachment listing.", exc)
        return collect_all_attachments_full(zot, stats)
    stats['library_fetch_mode'] = cache.last_mode
    if not include_indexes:
        stats['zotero_attachments_scanned'] = len(items)
        return items, {}, {}
    return index_attachment_items(items, stats)


def collect_all_bibliographic_items_full(
    zot: zotero.Zotero,
    stats: dict,
    *,
    include_untitled: bool = False,
) -> list[dict]:
    """Lista itens bibliográficos top-level paginando a API, sem snapshot."""
    page_size = 100
    start = 0
    all_items: list[dict] = []

    logging.info("[BIB] Starting full scan of top-level bibliographic items.")

    while True:
        try:
            items = zot.top(
                limit=page_size,
                start=start,
                sort='dateAdded',
                direction='desc',
            )
        except Exception as exc:
            logging.error("[BIB] Failed to fetch bibliographic items (start=%d): %s", start, exc)
            raise

        if not items:
            break

        logging.debug("[BIB] Page received. start=%d | items=%d.", start, len(items))
        for item in items:
            data = item.get('data', {})
            if data.get('itemType') in ('attachment', 'note', 'annotation'):
                continue
            if include_untitled or data.get('title'):
                all_items.append(item)

        if len(items) < page_size:
            break
        start += page_size

    return all_items


def collect_all_bibliographic_items(
    zot: zotero.Zotero,
    stats: dict,
    refresh: bool = True,
    read_only: bool = False,
    *,
    include_untitled: bool = False,
) -> list[dict]:
    """Itens bibliográficos top-level, a partir do snapshot incremental, para evitar anexos soltos duplicadores."""
    try:
        cache = _get_loaded_library_cache(zot, refresh=refresh)
        if include_untitled:
            try:
                all_items = cache.bibliographic_items(read_only=read_only, include_untitled=True)
            except TypeError:
                all_items = cache.bibliographic_items(read_only=read_only)
        else:
            all_items = cache.bibliographic_items(read_only=read_only)
        stats['library_fetch_mode'] = cache.last_mode
    except Exception as exc:
        logging.warning("[SNAPSHOT] Snapshot unavailable (%s); falling back to full item listing.", exc)
        stats['library_fetch_mode'] = 'fallback'
        all_items = collect_all_bibliographic_items_full(zot, stats, include_untitled=include_untitled)

    stats['zotero_bibliographic_scanned'] = len(all_items)
    logging.info("[BIB] Bibliographic items: %d.", len(all_items))
    return all_items


def collect_bibliographic_parent_index(
    zot: zotero.Zotero,
    stats: dict,
    refresh: bool = True,
    read_only: bool = False,
) -> list[dict]:
    """Índice de itens bibliográficos top-level, a partir da visão em cache por revisão."""
    try:
        cache = _get_loaded_library_cache(zot, refresh=refresh)
        parent_index = cache.bibliographic_parent_index(read_only=read_only)
        stats['library_fetch_mode'] = cache.last_mode
        return parent_index
    except Exception as exc:
        logging.warning("[SNAPSHOT] Snapshot unavailable (%s); falling back to full item listing.", exc)
        stats['library_fetch_mode'] = 'fallback'
        return build_bibliographic_parent_index(
            collect_all_bibliographic_items_full(zot, stats)
        )


def _resolve_bibliographic_parent_index(
    zot: zotero.Zotero,
    stats: dict,
    bibliographic_items: list[dict],
    *,
    read_only: bool = True,
) -> list[dict]:
    """Reusa a visão em cache do índice quando bibliographic_items veio do snapshot ativo."""
    if stats.get('library_fetch_mode') in {'full', 'incremental', 'unchanged'}:
        try:
            cache = get_library_cache(zot)
            if _cache_has_snapshot(cache) and cache.bibliographic_items(read_only=True) is bibliographic_items:
                return collect_bibliographic_parent_index(
                    zot,
                    stats,
                    refresh=False,
                    read_only=read_only,
                )
        except Exception:
            pass
    return build_bibliographic_parent_index(bibliographic_items)


_DUP_UNVERIFIED_REASON_KEYS: dict[str, str] = {
    "missing_local": "dup.unverified_reason.missing_local",
    "hash_unavailable": "dup.unverified_reason.hash_unavailable",
    "unsafe_path": "dup.unverified_reason.unsafe_path",
    "no_fingerprint": "dup.unverified_reason.no_fingerprint",
}


def _resolve_confined_local_storage_pdf(
    key: str,
    filename: str,
    *,
    log_prefix: str = "[PREVIEW]",
) -> tuple[str | None, str]:
    """Resolve a confined local storage PDF path and return (path_or_none, status_reason)."""
    if not is_safe_zotero_key(key) or not is_safe_storage_filename(filename):
        logging.warning("%s Path rejected: key=%r filename=%r", log_prefix, key, filename)
        return None, "unsafe_path"
    if not (LOCAL_COPY_DIR and str(LOCAL_COPY_DIR).strip()):
        return None, "missing_local"
    key_dir = resolve_local_storage_key_dir(key)
    if not key_dir:
        logging.warning("%s Path outside LOCAL_COPY_DIR: key=%r filename=%r", log_prefix, key, filename)
        return None, "unsafe_path"
    pdf_path = resolve_confined_path(key_dir, filename)
    if not pdf_path:
        logging.warning("%s Path outside LOCAL_COPY_DIR/%s: filename=%r", log_prefix, key, filename)
        return None, "unsafe_path"
    if not os.path.isfile(pdf_path):
        return None, "missing_local"
    return pdf_path, "ok"


def _normalize_zotero_md5(value: object) -> str:
    """Normalize Zotero attachment MD5 metadata for case-insensitive comparison."""
    return str(value or "").strip().lower()


def _compute_local_attachment_sha256(
    key: str,
    filename: str,
    *,
    hash_cache: dict[str, dict] | None = None,
) -> tuple[str | None, str]:
    """Compute SHA-256 of a confined local storage PDF without ever escaping LOCAL_COPY_DIR."""
    pdf_path, path_reason = _resolve_confined_local_storage_pdf(
        key,
        filename,
        log_prefix="[DUP-HASH]",
    )
    if not pdf_path:
        return None, path_reason
    digest = compute_sha256(pdf_path, cache=hash_cache)
    if not digest:
        return None, "hash_unavailable"
    return digest, "ok"


def classify_duplicate_candidate(
    keeper: dict,
    candidate: dict,
    *,
    local_hash_memo: dict[str, tuple[str | None, str]] | None = None,
    hash_cache: dict[str, dict] | None = None,
) -> tuple[str, str]:
    """Verify duplicate identity via Zotero MD5 first, confined local SHA-256 second, else fail closed.

    Returns (classification, reason) where classification is one of:
      - 'true_duplicate'
      - 'different_content'
      - 'unverified'
    """
    keeper_md5 = _normalize_zotero_md5(keeper.get("md5"))
    cand_md5 = _normalize_zotero_md5(candidate.get("md5"))
    if keeper_md5 and cand_md5:
        if keeper_md5 == cand_md5:
            return "true_duplicate", "md5_match"
        return "different_content", "md5_mismatch"

    memo = local_hash_memo if local_hash_memo is not None else {}

    def _get_local_hash(entry: dict) -> tuple[str | None, str]:
        entry_key = str(entry.get("key") or "")
        if entry_key not in memo:
            memo[entry_key] = _compute_local_attachment_sha256(
                entry_key,
                str(entry.get("filename") or ""),
                hash_cache=hash_cache,
            )
        return memo[entry_key]

    keeper_sha, keeper_reason = _get_local_hash(keeper)
    cand_sha, cand_reason = _get_local_hash(candidate)
    if keeper_sha and cand_sha:
        if keeper_sha == cand_sha:
            return "true_duplicate", "sha256_match"
        return "different_content", "sha256_mismatch"

    if "unsafe_path" in (keeper_reason, cand_reason):
        return "unverified", "unsafe_path"
    if "hash_unavailable" in (keeper_reason, cand_reason):
        return "unverified", "hash_unavailable"
    if "missing_local" in (keeper_reason, cand_reason):
        return "unverified", "missing_local"
    return "unverified", "no_fingerprint"


def extract_pdf_content_preview(
    key: str,
    filename: str,
    max_lines: int = 5,
    *,
    pdftotext_bin: str | None | object = _PDF_BIN_UNSET,
) -> dict[str, str]:
    """Extrai as primeiras linhas de texto de um PDF no storage local para preview estruturado."""
    pdf_path, path_reason = _resolve_confined_local_storage_pdf(
        key,
        filename,
        log_prefix="[PREVIEW]",
    )
    if not pdf_path:
        return {
            "status": "unverified",
            "reason": path_reason,
            "text": i18n.t("dup.preview_missing_local"),
        }
    if pdftotext_bin is _PDF_BIN_UNSET:
        executable = "pdftotext"
    elif not pdftotext_bin:
        return {
            "status": "unverified",
            "reason": "pdftotext_missing",
            "text": i18n.t("dup.preview_pdftotext_missing"),
        }
    else:
        executable = str(pdftotext_bin)
    try:
        result = subprocess.run(
            [executable, pdf_path, "-", "-l", "1"],
            capture_output=True, text=True, timeout=10,
        )
        if result.returncode != 0:
            return {
                "status": "unverified",
                "reason": "extract_error",
                "text": i18n.t("dup.preview_extract_error"),
            }
        lines = [line.strip() for line in result.stdout.splitlines() if line.strip()]
        if not lines:
            return {
                "status": "unverified",
                "reason": "no_extractable_text",
                "text": i18n.t("dup.preview_no_text"),
            }
        return {
            "status": "ok",
            "reason": "extracted",
            "text": " | ".join(lines[:max_lines]),
        }
    except FileNotFoundError:
        return {
            "status": "unverified",
            "reason": "pdftotext_missing",
            "text": i18n.t("dup.preview_pdftotext_missing"),
        }
    except Exception:
        return {
            "status": "unverified",
            "reason": "extract_error",
            "text": i18n.t("dup.preview_extract_error"),
        }


_EXTRACT_PDF_PREVIEW_IMPL = extract_pdf_content_preview


def build_duplicate_groups(attachments: list[dict]) -> list[dict]:
    """Agrupa anexos PDF duplicados por nome normalizado."""
    by_basic: dict[str, list[dict]] = {}
    by_aggressive: dict[str, list[dict]] = {}

    def push(bucket: dict[str, list[dict]], norm_name: str, info: dict) -> None:
        bucket.setdefault(norm_name, []).append(info)

    for item in attachments:
        filename = get_filename_from_item(item)
        if not filename or not filename.lower().endswith('.pdf'):
            continue
        data = item.get('data', {}) or {}
        info = {
            'key': item.get('key', '?'),
            'filename': filename,
            'dateAdded': data.get('dateAdded', '?'),
            'parentItem': data.get('parentItem', ''),
            'item': item,
            'md5': str(data.get('md5') or '').strip(),
        }
        norm_basic = normalize_filename(filename)
        norm_aggressive = normalize_aggressive(filename)
        if norm_basic:
            push(by_basic, norm_basic, info)
        if norm_aggressive and norm_aggressive != norm_basic:
            push(by_aggressive, norm_aggressive, info)

    groups: list[dict] = []
    seen_key_pairs: set[frozenset[str]] = set()

    def add_group(norm_name: str, items: list[dict], method: str) -> None:
        keys = frozenset(entry['key'] for entry in items)
        if len(keys) < 2 or keys in seen_key_pairs:
            return
        seen_key_pairs.add(keys)
        sorted_items = sorted(items, key=lambda entry: entry['dateAdded'])
        groups.append({
            'norm': norm_name,
            'method': method,
            'items': sorted_items,
            'keeper': sorted_items[0],
            'to_delete': sorted_items[1:],
        })

    for norm_name, items in by_basic.items():
        add_group(norm_name, items, 'nome normalizado')
    for norm_name, items in by_aggressive.items():
        add_group(norm_name, items, 'nome agressivo')

    return groups


def find_missing_drive_pdfs_in_zotero(
    attachments: list[dict],
    folder: str,
    ) -> dict:
    """Lista PDFs do drive que ainda não têm correspondência nominal no Zotero."""
    zotero_names_basic: set[str] = set()
    zotero_names_aggressive: set[str] = set()

    for item in attachments:
        filename = get_filename_from_item(item)
        if not filename:
            continue
        zotero_names_basic.add(normalize_filename(filename))
        zotero_names_aggressive.add(normalize_aggressive(filename))

    missing: list[dict] = []
    errors: list[str] = []
    if not os.path.isdir(folder):
        return {'scan_ok': False, 'missing': [], 'errors': [i18n.t('diag.folder_not_found', folder=folder)], 'folder': folder}

    try:
        pdf_entries = [
            entry for entry in os.scandir(folder)
            if entry.is_file() and entry.name.lower().endswith('.pdf')
        ]
    except OSError as exc:
        return {'scan_ok': False, 'missing': [], 'errors': [f'Falha ao ler pasta {folder}: {exc}'], 'folder': folder}

    for entry in pdf_entries:
        norm_basic = normalize_filename(entry.name)
        norm_aggressive = normalize_aggressive(entry.name)
        if norm_basic in zotero_names_basic or norm_aggressive in zotero_names_aggressive:
            continue
        try:
            size_kb = entry.stat().st_size // 1024
        except OSError:
            size_kb = -1
        missing.append({'filename': entry.name, 'path': entry.path, 'size_kb': size_kb})

    return {
        'scan_ok': True,
        'missing': missing,
        'errors': errors,
        'folder': folder,
        'total_pdfs': len(pdf_entries),
        'total_missing': len(missing),
    }


def print_diagnostic_report(duplicate_groups: list[dict], missing_result: dict) -> None:
    print(f"\n{'═'*60}")
    print(i18n.t("diag.title"))
    print(f"{'═'*60}")

    print(f"\n{'━'*60}")
    print(i18n.tn("diag.section_duplicates_one", "diag.section_duplicates_many", len(duplicate_groups)))
    print(f"{'━'*60}")
    if not duplicate_groups:
        print(i18n.t("diag.no_duplicates"))
    else:
        for index, group in enumerate(duplicate_groups, start=1):
            print(i18n.t("diag.group_header", index=index, method=group["method"], norm=group["norm"]))
            for item in group['items']:
                parent = f"  parent={item['parentItem']}" if item['parentItem'] else f"  {i18n.t('dup.no_parent')}"
                print(i18n.t("diag.item_key", key=item["key"], date_added=item["dateAdded"]))
                print(i18n.t("diag.item_filename", filename=item["filename"], parent=parent))

    print(f"\n{'━'*60}")
    print(i18n.t("diag.section_missing"))
    print(i18n.t("diag.missing_folder_label", folder=missing_result["folder"]))
    print(
        i18n.t(
            "diag.missing_totals",
            total=missing_result.get("total_pdfs", "?"),
            missing=missing_result.get("total_missing", "?"),
        )
    )
    print(f"{'━'*60}")
    for error in missing_result.get('errors', []):
        print(f'  ⚠️  {error}')
    if not missing_result.get('scan_ok', True):
        print(i18n.t("diag.check_drive_failed"))
    elif not missing_result.get('missing'):
        print(i18n.t("diag.all_pdfs_in_zotero"))
    else:
        for item in missing_result['missing']:
            print(i18n.t("diag.missing_item_line", filename=item["filename"], size_kb=item["size_kb"]))
            print(f"    {item['path']}")
    print(f"\n{'═'*60}\n")


def zotero_library_prefix(zot: zotero.Zotero) -> str:
    """Prefixo da biblioteca na API web, por exemplo https://api.zotero.org/users/123.

    O pyzotero já guarda `library_type` no plural ('users' ou 'groups').
    """
    return f"{zot.endpoint}/{zot.library_type}/{zot.library_id}"


def patch_item_deleted_flag(zot: zotero.Zotero, item_key: str, version: int | None) -> None:
    """Move um único item para a lixeira do Zotero.

    Só um PATCH direto com `deleted: 1` faz isso: o pyzotero rejeita o campo na validação
    local e `delete_item` apaga de forma permanente. A API não leva os filhos junto.
    """
    if not version:
        raise ValueError(f"missing version for item {item_key}")
    response = zot.client.patch(
        f"{zotero_library_prefix(zot)}/items/{item_key}",
        headers={
            **zot.default_headers(),
            "If-Unmodified-Since-Version": str(version),
            "Content-Type": "application/json",
        },
        json={"deleted": 1},
    )
    response.raise_for_status()


def _supports_batch_trash_post(zot: object) -> bool:
    """Retorna True quando `zot` expõe transporte HTTP `client.post` e prefixo válido de biblioteca."""
    client = getattr(zot, "client", None)
    if not callable(getattr(client, "post", None)):
        return False
    endpoint = getattr(zot, "endpoint", None)
    library_type = getattr(zot, "library_type", None)
    library_id = getattr(zot, "library_id", None)
    if not (
        isinstance(endpoint, str)
        and endpoint.strip()
        and isinstance(library_type, str)
        and library_type.strip()
        and isinstance(library_id, (str, int))
        and str(library_id).strip()
    ):
        return False
    default_headers_fn = getattr(zot, "default_headers", None)
    if callable(default_headers_fn):
        try:
            headers = default_headers_fn()
        except Exception:
            return False
        if not isinstance(headers, dict):
            return False
    return True


def _build_zotero_trash_payload(item: dict | None, key: str) -> tuple[dict | None, int | None]:
    """Monta payload sanitizado com `deleted: 1` e extrai a versão do item."""
    if not isinstance(item, dict):
        return None, None
    raw_data = dict(item.get("data") or item)
    if not raw_data.get("key") and key:
        raw_data["key"] = key
    version = item.get("version") or raw_data.get("version")
    if version:
        raw_data["version"] = version
    raw_data["deleted"] = 1
    return sanitize_zotero_update_payload(raw_data), version


def _retry_single_item_trash_after_conflict(
    zot: zotero.Zotero,
    key: str,
) -> tuple[bool, object]:
    """Recarrega um item específico após HTTP 412 e tenta movê-lo à lixeira via PATCH."""
    try:
        fresh_item = zot.item(key)
        if not isinstance(fresh_item, dict):
            return False, f"Recarga do item {key} após HTTP 412 não retornou dados válidos."
        fresh_data = fresh_item.get("data") or {}
        if isinstance(fresh_data, dict) and fresh_data.get("deleted"):
            return True, None
        fresh_version = fresh_item.get("version") or (
            fresh_data.get("version") if isinstance(fresh_data, dict) else None
        )
        patch_item_deleted_flag(zot, key, fresh_version)
        return True, None
    except Exception as exc:
        return False, exc


def _trash_single_zotero_item_with_retry(
    zot: zotero.Zotero,
    key: str,
    version: int | None,
) -> tuple[bool, object]:
    """Move um único item à lixeira via `patch_item_deleted_flag`, com recarga otimista em HTTP 412."""
    try:
        if not version:
            fresh_item = zot.item(key)
            if not isinstance(fresh_item, dict):
                raise ValueError(f"missing version for item {key}")
            fresh_data = fresh_item.get("data") or {}
            if isinstance(fresh_data, dict) and fresh_data.get("deleted"):
                return True, None
            version = fresh_item.get("version") or (
                fresh_data.get("version") if isinstance(fresh_data, dict) else None
            )
        patch_item_deleted_flag(zot, key, version)
        return True, None
    except Exception as exc:
        if _is_zotero_precondition_failed(exc):
            return _retry_single_item_trash_after_conflict(zot, key)
        return False, exc


def trash_zotero_items_batch(
    zot: zotero.Zotero,
    entries: list[dict],
    *,
    batch_size: int = WEB_CACHE_BATCH_SIZE,
) -> dict[str, set[str] | dict[str, object]]:
    """Move itens Zotero para a lixeira em lotes de até 50 via `POST /items` com `deleted: 1`.

    Não usa `zot.update_items` (pyzotero rejeita `deleted: 1` localmente) nem `zot.delete_item`
    (exclusão permanente). Em conflito HTTP 412 por item, recarrega com `zot.item` e tenta
    novamente via `patch_item_deleted_flag`. Em erro de transporte no lote, recorre ao PATCH
    individual por item.
    """
    confirmed: set[str] = set()
    failed: dict[str, object] = {}
    if not entries:
        return {"confirmed": confirmed, "failed": failed}

    effective_batch = min(WEB_CACHE_BATCH_SIZE, max(1, int(batch_size)))
    if not _supports_batch_trash_post(zot):
        for entry in entries:
            key = entry["key"]
            _, version = _build_zotero_trash_payload(entry.get("item"), key)
            ok, err = _trash_single_zotero_item_with_retry(zot, key, version)
            if ok:
                confirmed.add(key)
            else:
                failed[key] = err
        return {"confirmed": confirmed, "failed": failed}

    for chunk in _chunked(entries, effective_batch):
        batch_entries: list[dict] = []
        sanitized_payloads: list[dict] = []
        for entry in chunk:
            key = entry["key"]
            payload, version = _build_zotero_trash_payload(entry.get("item"), key)
            if payload is None or not version:
                ok, err = _trash_single_zotero_item_with_retry(zot, key, version)
                if ok:
                    confirmed.add(key)
                else:
                    failed[key] = err
                continue
            batch_entries.append({"key": key, "version": version, "payload": payload})
            sanitized_payloads.append(payload)

        if not batch_entries:
            continue

        default_headers_fn = getattr(zot, "default_headers", None)
        base_headers = default_headers_fn() if callable(default_headers_fn) else {}
        headers = {
            **base_headers,
            "Content-Type": "application/json",
        }
        try:
            response = zot.client.post(
                f"{zotero_library_prefix(zot)}/items",
                headers=headers,
                json=sanitized_payloads,
            )
            response.raise_for_status()
        except Exception as batch_exc:
            if _is_zotero_precondition_failed(batch_exc):
                for entry in batch_entries:
                    key = entry["key"]
                    ok, err = _retry_single_item_trash_after_conflict(zot, key)
                    if ok:
                        confirmed.add(key)
                    else:
                        failed[key] = err
            else:
                for entry in batch_entries:
                    key = entry["key"]
                    ok, err = _trash_single_zotero_item_with_retry(zot, key, entry["version"])
                    if ok:
                        confirmed.add(key)
                    else:
                        failed[key] = err
            continue

        resp_json: dict | None = None
        json_fn = getattr(response, "json", None)
        if callable(json_fn):
            try:
                parsed = json_fn()
                if isinstance(parsed, dict):
                    resp_json = parsed
            except Exception:
                resp_json = None

        if resp_json is None:
            for entry in batch_entries:
                confirmed.add(entry["key"])
            continue

        successful_map = resp_json.get("successful")
        if not isinstance(successful_map, dict):
            successful_map = {}
        success_map = resp_json.get("success")
        if not isinstance(success_map, dict):
            success_map = {}
        unchanged_map = resp_json.get("unchanged")
        if not isinstance(unchanged_map, dict):
            unchanged_map = {}
        failed_map = resp_json.get("failed")
        if not isinstance(failed_map, dict):
            failed_map = {}

        conflict_entries: list[dict] = []
        for idx, entry in enumerate(batch_entries):
            key = entry["key"]
            idx_str = str(idx)
            succ_obj = successful_map.get(idx_str)
            if succ_obj is None:
                succ_obj = successful_map.get(idx)
            succ_key = success_map.get(idx_str)
            if succ_key is None:
                succ_key = success_map.get(idx)

            if succ_obj is not None or succ_key is not None:
                confirmed.add(key)
                continue

            if idx_str in unchanged_map or idx in unchanged_map:
                confirmed.add(key)
                continue

            fail_detail = failed_map.get(idx_str)
            if fail_detail is None:
                fail_detail = failed_map.get(idx)
            if fail_detail is not None and _is_zotero_batch_item_conflict(fail_detail):
                conflict_entries.append(entry)
            else:
                failed[key] = fail_detail or "Zotero não confirmou envio do item à lixeira no lote."

        for entry in conflict_entries:
            key = entry["key"]
            ok, err = _retry_single_item_trash_after_conflict(zot, key)
            if ok:
                confirmed.add(key)
            else:
                failed[key] = err

    return {"confirmed": confirmed, "failed": failed}


def move_item_to_zotero_trash(
    zot: zotero.Zotero,
    item_key: str,
    *,
    action: str,
    reason: str,
    kept_key: str | None = None,
    title: str = "",
    children: list[dict] | None = None,
    item: dict | None = None,
) -> list[str]:
    """Move um item e seus filhos para a lixeira do Zotero, recuperável pela interface.

    Os filhos vão primeiro: se o pai falhar, o item fica sem anexos e a próxima limpeza o
    reenvia à lixeira. A ordem inversa deixaria anexos vivos presos a um pai na lixeira.
    Retorna as chaves dos filhos movidos. Qualquer falha propaga para o chamador.
    """
    trashed_children: list[str] = []
    if children is not None and all(
        isinstance(child, dict)
        and (
            (child.get("data") or {}).get("deleted")
            or child.get("version")
            or (child.get("data") or {}).get("version")
        )
        for child in children
    ):
        child_items = children
    else:
        child_items = zot.children(item_key)

    for child in child_items:
        child_data = child.get("data") or {}
        if child_data.get("deleted"):
            continue
        child_key = child.get("key") or child_data.get("key")
        patch_item_deleted_flag(zot, child_key, child.get("version") or child_data.get("version"))
        trashed_children.append(child_key)

    record = {
        "reason": reason,
        "item_key": item_key,
        "kept_key": kept_key,
        "title": title[:200],
        "children_trashed": trashed_children,
    }
    try:
        target_item = item
        item_version = (
            target_item.get("version") or (target_item.get("data") or {}).get("version")
            if isinstance(target_item, dict)
            else None
        )
        if not item_version:
            target_item = zot.item(item_key)
            item_version = target_item.get("version") or (target_item.get("data") or {}).get("version")
        patch_item_deleted_flag(zot, item_key, item_version)
    except Exception:
        record_duplicate_action({**record, "action": f"{action}_partial"})
        raise
    record_duplicate_action({**record, "action": action})
    return trashed_children


def delete_attachment_keys(
    zot: zotero.Zotero,
    keys: list[str],
    dry_run: bool,
    *,
    items_by_key: dict[str, dict] | None = None,
) -> tuple[int, int]:
    """Move attachments to the Zotero trash by key, with optional dry-run."""
    deleted_ok = 0
    deleted_err = 0
    if dry_run:
        for key in keys:
            print(i18n.t("dup.delete_dry_run", key=key))
            deleted_ok += 1
        return deleted_ok, deleted_err

    if not keys:
        return 0, 0

    if not _supports_batch_trash_post(zot):
        for key in keys:
            try:
                item_obj = items_by_key.get(key) if isinstance(items_by_key, dict) else None
                trash_kwargs: dict[str, object] = {
                    "action": "manual_duplicate_attachment",
                    "reason": "remove-duplicatas --apply",
                }
                if isinstance(item_obj, dict):
                    trash_kwargs["item"] = item_obj
                move_item_to_zotero_trash(zot, key, **trash_kwargs)
                print(i18n.t("dup.delete_moved", key=key))
                deleted_ok += 1
            except Exception as exc:
                print(i18n.t("dup.delete_failed", key=key, error=exc))
                deleted_err += 1
        return deleted_ok, deleted_err

    resolved_items: dict[str, dict] = {}
    if isinstance(items_by_key, dict):
        for key, item_obj in items_by_key.items():
            if isinstance(item_obj, dict):
                resolved_items[key] = item_obj

    missing_keys = [key for key in keys if key not in resolved_items]
    if missing_keys:
        fetched_items = _fetch_zotero_items_by_keys(
            zot,
            missing_keys,
            log_prefix="[DUP]",
            item_label="anexo",
        )
        resolved_items.update(fetched_items)

    children_by_parent: dict[str, list[dict]] = {}
    try:
        cache = get_library_cache(zot)
        if cache.last_mode in {'full', 'incremental', 'unchanged'}:
            children_by_parent = cache.children_for_parents(set(keys))
    except Exception:
        children_by_parent = {}

    # Phase 1: batch-trash any non-deleted child items (e.g., annotations) found in warm cache.
    non_deleted_children_by_key: dict[str, list[dict]] = {}
    phase1_entries: list[dict] = []
    phase1_seen: set[str] = set()
    for key in keys:
        non_deleted_children: list[dict] = []
        for child in children_by_parent.get(key) or []:
            if not isinstance(child, dict):
                continue
            child_data = child.get("data") or {}
            if isinstance(child_data, dict) and child_data.get("deleted"):
                continue
            child_key = child.get("key") or (child_data.get("key") if isinstance(child_data, dict) else None)
            if not child_key:
                continue
            non_deleted_children.append(child)
            if child_key not in phase1_seen:
                phase1_seen.add(child_key)
                phase1_entries.append({"key": child_key, "item": child})
        non_deleted_children_by_key[key] = non_deleted_children

    if phase1_entries:
        phase1_result = trash_zotero_items_batch(zot, phase1_entries)
        phase1_confirmed: set[str] = phase1_result["confirmed"]
        phase1_failed: dict[str, object] = phase1_result["failed"]
    else:
        phase1_confirmed = set()
        phase1_failed = {}

    child_failure_by_key: dict[str, tuple[object, list[str]]] = {}
    trashed_children_by_key: dict[str, list[str]] = {}
    phase2_entries: list[dict] = []
    phase2_seen: set[str] = set()
    for key in keys:
        child_keys = [
            child.get("key") or (child.get("data") or {}).get("key")
            for child in non_deleted_children_by_key.get(key) or []
        ]
        confirmed_child_keys = [ck for ck in child_keys if ck in phase1_confirmed]
        failed_child_keys = [ck for ck in child_keys if ck not in phase1_confirmed]
        trashed_children_by_key[key] = confirmed_child_keys
        if failed_child_keys:
            first_failed = failed_child_keys[0]
            err = phase1_failed.get(first_failed, "falha ao mover filho do anexo para a lixeira")
            child_failure_by_key[key] = (err, confirmed_child_keys)
            continue
        if key not in phase2_seen:
            phase2_seen.add(key)
            phase2_entries.append({"key": key, "item": resolved_items.get(key)})

    # Phase 2: batch-trash eligible attachments whose children all succeeded.
    if phase2_entries:
        phase2_result = trash_zotero_items_batch(zot, phase2_entries)
        phase2_confirmed: set[str] = phase2_result["confirmed"]
        phase2_failed: dict[str, object] = phase2_result["failed"]
    else:
        phase2_confirmed = set()
        phase2_failed = {}

    for key in keys:
        if key in child_failure_by_key:
            err, confirmed_child_keys = child_failure_by_key[key]
            if confirmed_child_keys:
                record_duplicate_action(
                    {
                        "action": "manual_duplicate_attachment_partial",
                        "reason": "remove-duplicatas --apply",
                        "item_key": key,
                        "kept_key": None,
                        "title": "",
                        "children_trashed": list(confirmed_child_keys),
                    }
                )
            print(i18n.t("dup.delete_failed", key=key, error=err))
            deleted_err += 1
            continue

        record_base = {
            "reason": "remove-duplicatas --apply",
            "item_key": key,
            "kept_key": None,
            "title": "",
            "children_trashed": list(trashed_children_by_key.get(key) or []),
        }
        if key in phase2_confirmed:
            record_duplicate_action({**record_base, "action": "manual_duplicate_attachment"})
            print(i18n.t("dup.delete_moved", key=key))
            deleted_ok += 1
        else:
            err = phase2_failed.get(key, "falha ao mover anexo para a lixeira")
            record_duplicate_action({**record_base, "action": "manual_duplicate_attachment_partial"})
            print(i18n.t("dup.delete_failed", key=key, error=err))
            deleted_err += 1

    return deleted_ok, deleted_err


def run_safe_bibliographic_duplicate_cleanup(
    zot: zotero.Zotero,
    stats: dict,
    key_to_path: dict[str, str],
    refresh: bool = True,
) -> bool:
    """Remove automaticamente duplicatas bibliográficas comprovadamente redundantes."""
    stats.setdefault('bibliographic_duplicate_groups', 0)
    stats.setdefault('auto_removed_bibliographic_duplicates', 0)
    stats.setdefault('auto_duplicate_cleanup_skipped', 0)
    stats.setdefault('merged_duplicate_metadata', 0)
    stats.setdefault('review_tags_applied', 0)

    try:
        bibliographic_items = collect_all_bibliographic_items(
            zot,
            stats,
            refresh=refresh,
            read_only=True,
        )
        parent_index = _resolve_bibliographic_parent_index(
            zot,
            stats,
            bibliographic_items,
            read_only=True,
        )
    except Exception as exc:
        stats['errors'] += 1
        logging.error("[DUP-BIB] Failed to collect bibliographic items for automatic cleanup: %s", exc)
        return False

    groups = build_bibliographic_duplicate_groups(parent_index)
    stats['bibliographic_duplicate_groups'] = len(groups)
    if not groups:
        logging.info("[DUP-BIB] No bibliographic duplicates detected for automatic cleanup.")
        return False

    logging.info("[DUP-BIB] %d bibliographic duplicate group(s) detected.", len(groups))
    changed = False

    cached_children_by_parent: dict[str, list[dict]] | None = None
    if stats.get('library_fetch_mode') in {'full', 'incremental', 'unchanged'}:
        try:
            cache = get_library_cache(zot)
            if cache.last_mode in {'full', 'incremental', 'unchanged'}:
                all_group_keys = {
                    entry['key']
                    for group in groups
                    for entry in group['items']
                    if entry.get('key')
                }
                cached_children_by_parent = cache.children_for_parents(all_group_keys)
        except Exception as exc:
            logging.warning("[DUP-BIB] Failed to read children from snapshot (%s); falling back to zot.children().", exc)

    # Phase 1: classify all duplicate groups in memory and consolidate keeper metadata merges.
    preserved_review_entries: list[dict] = []
    group_deletion_plans: list[dict] = []

    for group in groups:
        child_summaries: dict[str, dict] = {}
        children_by_key: dict[str, list[dict]] = {}
        failed_children = False
        for entry in group['items']:
            key = entry['key']
            if cached_children_by_parent is not None and key in cached_children_by_parent:
                children = cached_children_by_parent[key]
            else:
                try:
                    children = zot.children(key)
                except Exception as exc:
                    stats['errors'] += 1
                    stats['auto_duplicate_cleanup_skipped'] += 1
                    failed_children = True
                    logging.warning("[DUP-BIB] Failed to fetch children of %s: %s", key, exc)
                    break
            children_by_key[key] = children
            child_summaries[key] = summarize_duplicate_children(children, key_to_path)

        if failed_children:
            continue

        keeper = choose_bibliographic_duplicate_keeper(group['items'], child_summaries)
        keeper_key = keeper['key']
        keeper_summary = child_summaries.get(keeper_key, {})
        logging.info(
            "[DUP-BIB] Group %s: selected master key=%s title='%s'.",
            group['identity'],
            keeper_key,
            keeper.get('title', '')[:120],
        )

        group_deletable_duplicates: list[dict] = []
        for duplicate in group['items']:
            duplicate_key = duplicate['key']
            if duplicate_key == keeper_key:
                continue

            duplicate_summary = child_summaries.get(duplicate_key, {})
            title_only_reason = bibliographic_group_auto_delete_block_reason(group['identity'])
            if title_only_reason:
                can_delete, reason = False, title_only_reason
            else:
                can_delete, reason = duplicate_item_can_be_deleted(
                    duplicate,
                    keeper,
                    duplicate_summary,
                    keeper_summary,
                )
            if not can_delete:
                stats['auto_duplicate_cleanup_skipped'] += 1
                record_current_review_duplicate(stats, duplicate_key)
                preserved_review_entries.append(
                    {
                        "key": duplicate_key,
                        "reason": reason,
                        "item": duplicate.get('item'),
                    }
                )
                logging.warning(
                    "[DUP-BIB] Duplicate key=%s not removed: %s.",
                    duplicate_key,
                    reason,
                )
                continue

            group_deletable_duplicates.append(duplicate)

        if group_deletable_duplicates:
            keeper_item = keeper.get('item')
            if keeper_item:
                base_data = dict(keeper_item.get('data') or keeper_item)
                merged_data, keeper_changed = _merge_duplicate_metadata_into_data(
                    base_data,
                    group_deletable_duplicates,
                )
            else:
                merged_data, keeper_changed = None, False
            group_deletion_plans.append(
                {
                    "keeper": keeper,
                    "keeper_key": keeper_key,
                    "keeper_changed": keeper_changed,
                    "merged_data": merged_data,
                    "duplicates": group_deletable_duplicates,
                    "children_by_key": children_by_key,
                    "keeper_update_ok": not keeper_changed,
                    "keeper_update_error": None,
                }
            )

    # Phase 2: apply consolidated keeper metadata merges and preserved-duplicate review tags.
    supports_batch_update = callable(getattr(zot, "update_items", None))
    if supports_batch_update:
        pending_updates: list[dict] = []
        seen_update_keys: set[str] = set()
        duplicates_by_keeper_key: dict[str, list[dict]] = {}

        for plan in group_deletion_plans:
            if not plan["keeper_changed"] or plan["merged_data"] is None:
                continue
            keeper_key = plan["keeper_key"]
            duplicates_by_keeper_key[keeper_key] = plan["duplicates"]
            if keeper_key not in seen_update_keys:
                seen_update_keys.add(keeper_key)
                pending_updates.append(
                    {
                        "kind": "keeper_merge",
                        "key": keeper_key,
                        "payload": plan["merged_data"],
                        "plan": plan,
                    }
                )

        review_missing_data_keys = [
            entry["key"]
            for entry in preserved_review_entries
            if not (isinstance(entry.get("item"), dict) and entry["item"].get("data"))
        ]
        fetched_review_items = (
            _fetch_zotero_items_by_keys(
                zot,
                review_missing_data_keys,
                log_prefix="[DUP-BIB]",
                item_label="item",
            )
            if review_missing_data_keys
            else {}
        )

        for entry in preserved_review_entries:
            item_key = entry["key"]
            item_obj = entry.get("item")
            if not (isinstance(item_obj, dict) and item_obj.get("data")):
                item_obj = fetched_review_items.get(item_key)
                entry["item"] = item_obj
            if not isinstance(item_obj, dict):
                logging.warning(
                    "[TAG] Failed to tag item %s for manual review: item not found.",
                    item_key,
                )
                continue
            if _item_has_tag(item_obj, REVIEW_DUPLICATE_TAG):
                continue
            item_data = dict(item_obj.get("data") or item_obj)
            tags = list(item_data.get("tags") or [])
            tags.append({"tag": REVIEW_DUPLICATE_TAG})
            item_data["tags"] = tags
            if item_key not in seen_update_keys:
                seen_update_keys.add(item_key)
                pending_updates.append(
                    {
                        "kind": "review_tag",
                        "key": item_key,
                        "payload": item_data,
                        "entry": entry,
                    }
                )

        if pending_updates:
            tag_rebuilder = _make_tag_conflict_rebuilder(REVIEW_DUPLICATE_TAG)
            keeper_rebuilder = _make_keeper_metadata_conflict_rebuilder(duplicates_by_keeper_key)

            def _rebuild_cleanup_update(batch_entry: dict, fresh_item: dict) -> dict | None | bool:
                if batch_entry.get("kind") == "review_tag":
                    return tag_rebuilder(batch_entry, fresh_item)
                return keeper_rebuilder(batch_entry, fresh_item)

            update_result = update_zotero_items_batch(
                zot,
                pending_updates,
                rebuild_on_conflict=_rebuild_cleanup_update,
            )
            confirmed_updates = update_result["confirmed"]
            failed_updates = update_result["failed"]

            for update_entry in pending_updates:
                key = update_entry["key"]
                confirmed_info = confirmed_updates.get(key)
                if update_entry["kind"] == "keeper_merge":
                    plan = update_entry["plan"]
                    if confirmed_info is not None:
                        keeper = plan["keeper"]
                        keeper_item = keeper.get("item")
                        if isinstance(keeper_item, dict):
                            applied_data = dict(confirmed_info["data"])
                            if keeper_item.get("data") is not None:
                                keeper_item["data"] = applied_data
                            _propagate_confirmed_version(
                                keeper_item,
                                keeper_item.get("data") if isinstance(keeper_item.get("data"), dict) else applied_data,
                                confirmed_info["version"],
                            )
                        plan["keeper_update_ok"] = True
                        if not confirmed_info.get("unchanged"):
                            stats['merged_duplicate_metadata'] += 1
                    else:
                        plan["keeper_update_ok"] = False
                        plan["keeper_update_error"] = failed_updates.get(
                            key,
                            "failed to update master metadata",
                        )
                else:
                    review_entry = update_entry["entry"]
                    if confirmed_info is not None:
                        if not confirmed_info.get("unchanged"):
                            item_obj = review_entry.get("item")
                            if isinstance(item_obj, dict):
                                target_data = item_obj.setdefault("data", {})
                                target_data["tags"] = list(
                                    confirmed_info["data"].get("tags", update_entry["payload"]["tags"])
                                )
                                _propagate_confirmed_version(item_obj, target_data, confirmed_info["version"])
                            stats['review_tags_applied'] += 1
                            logging.info(
                                "[TAG] Item %s tagged with '%s' for manual review: %s",
                                key,
                                REVIEW_DUPLICATE_TAG,
                                f"duplicata bibliográfica preservada: {review_entry['reason']}",
                            )
                    else:
                        exc = failed_updates.get(key)
                        logging.warning(
                            "[TAG] Failed to tag item %s for manual review: %s",
                            key,
                            exc,
                        )
    else:
        for entry in preserved_review_entries:
            if add_review_tag_to_item(
                zot,
                entry["key"],
                f"duplicata bibliográfica preservada: {entry['reason']}",
                item=copy.deepcopy(entry.get("item")),
            ):
                stats['review_tags_applied'] += 1

        for plan in group_deletion_plans:
            if not plan["keeper_changed"]:
                plan["keeper_update_ok"] = True
                continue
            keeper = plan["keeper"]
            keeper_copy = dict(keeper)
            if keeper.get('item') is not None:
                keeper_copy['item'] = copy.deepcopy(keeper['item'])
            consolidated_duplicate = {
                "collections": sorted(
                    {
                        col
                        for dup in plan["duplicates"]
                        for col in (dup.get("collections") or [])
                    }
                ),
                "tags": [
                    tag
                    for dup in plan["duplicates"]
                    for tag in (dup.get("tags") or [])
                ],
                "relations": (plan["merged_data"] or {}).get("relations") or {},
            }
            try:
                merge_duplicate_metadata_into_keeper(zot, keeper_copy, consolidated_duplicate)
                if keeper_copy.get('item') is not None:
                    keeper['item'] = keeper_copy['item']
                plan["keeper_update_ok"] = True
                stats['merged_duplicate_metadata'] += 1
            except Exception as exc:
                plan["keeper_update_ok"] = False
                plan["keeper_update_error"] = exc

    # Phase 3: gate duplicate deletion on keeper merge confirmation.
    eligible_deletions: list[dict] = []
    for plan in group_deletion_plans:
        if not plan["keeper_update_ok"]:
            for duplicate in plan["duplicates"]:
                stats['errors'] += 1
                stats['auto_duplicate_cleanup_skipped'] += 1
                logging.error(
                    "[DUP-BIB] Failed to remove duplicate key=%s: %s",
                    duplicate['key'],
                    plan["keeper_update_error"],
                )
            continue

        keeper_key = plan["keeper_key"]
        children_by_key = plan["children_by_key"]
        for duplicate in plan["duplicates"]:
            dup_key = duplicate['key']
            dup_children = children_by_key.get(dup_key) or []
            non_deleted_children = [
                child
                for child in dup_children
                if isinstance(child, dict)
                and not (child.get("data") or {}).get("deleted")
                and (child.get("key") or (child.get("data") or {}).get("key"))
            ]
            eligible_deletions.append(
                {
                    "duplicate": duplicate,
                    "duplicate_key": dup_key,
                    "keeper_key": keeper_key,
                    "children": dup_children,
                    "non_deleted_children": non_deleted_children,
                }
            )

    if not eligible_deletions:
        return changed

    # Phase 4: trash eligible duplicates in two batch phases (children first, then parents).
    if not _supports_batch_trash_post(zot):
        for del_plan in eligible_deletions:
            duplicate = del_plan["duplicate"]
            duplicate_key = del_plan["duplicate_key"]
            keeper_key = del_plan["keeper_key"]
            try:
                move_item_to_zotero_trash(
                    zot,
                    duplicate_key,
                    action="bibliographic_duplicate_trashed",
                    reason=f"duplicata por DOI; mestre={keeper_key}",
                    kept_key=keeper_key,
                    title=duplicate.get('title', ''),
                    children=del_plan["children"],
                    item=duplicate.get('item'),
                )
                stats['auto_removed_bibliographic_duplicates'] += 1
                changed = True
                logging.info(
                    "[DUP-BIB] Bibliographic duplicate moved to Zotero trash: key=%s title='%s' | master=%s.",
                    duplicate_key,
                    duplicate.get('title', '')[:120],
                    keeper_key,
                )
            except Exception as exc:
                stats['errors'] += 1
                stats['auto_duplicate_cleanup_skipped'] += 1
                logging.error("[DUP-BIB] Failed to remove duplicate key=%s: %s", duplicate_key, exc)
        return changed

    # Phase 4a: batch-trash all non-deleted child items across eligible duplicates.
    child_entries: list[dict] = []
    child_seen: set[str] = set()
    for del_plan in eligible_deletions:
        for child in del_plan["non_deleted_children"]:
            child_key = child.get("key") or (child.get("data") or {}).get("key")
            if child_key and child_key not in child_seen:
                child_seen.add(child_key)
                child_entries.append({"key": child_key, "item": child})

    if child_entries:
        child_result = trash_zotero_items_batch(zot, child_entries)
        confirmed_children: set[str] = child_result["confirmed"]
        failed_children: dict[str, object] = child_result["failed"]
    else:
        confirmed_children = set()
        failed_children = {}

    # Phase 4b: keep only duplicate parents whose children were all confirmed trashed.
    phase2_deletions: list[dict] = []
    phase2_entries: list[dict] = []
    for del_plan in eligible_deletions:
        duplicate = del_plan["duplicate"]
        duplicate_key = del_plan["duplicate_key"]
        keeper_key = del_plan["keeper_key"]
        child_keys = [
            child.get("key") or (child.get("data") or {}).get("key")
            for child in del_plan["non_deleted_children"]
        ]
        trashed_child_keys = [ck for ck in child_keys if ck in confirmed_children]
        failed_child_keys = [ck for ck in child_keys if ck not in confirmed_children]
        if failed_child_keys:
            first_failed = failed_child_keys[0]
            err = failed_children.get(first_failed, "failed to move duplicate child to trash")
            if trashed_child_keys:
                record_duplicate_action(
                    {
                        "action": "bibliographic_duplicate_trashed_partial",
                        "reason": f"duplicata por DOI; mestre={keeper_key}",
                        "item_key": duplicate_key,
                        "kept_key": keeper_key,
                        "title": duplicate.get('title', '')[:200],
                        "children_trashed": list(trashed_child_keys),
                    }
                )
            stats['errors'] += 1
            stats['auto_duplicate_cleanup_skipped'] += 1
            logging.error("[DUP-BIB] Failed to remove duplicate key=%s: %s", duplicate_key, err)
            continue
        del_plan["trashed_child_keys"] = trashed_child_keys
        phase2_deletions.append(del_plan)
        phase2_entries.append({"key": duplicate_key, "item": duplicate.get("item")})

    # Phase 4c: batch-trash eligible duplicate parents.
    if phase2_entries:
        parent_result = trash_zotero_items_batch(zot, phase2_entries)
        confirmed_parents: set[str] = parent_result["confirmed"]
        failed_parents: dict[str, object] = parent_result["failed"]

        for del_plan in phase2_deletions:
            duplicate = del_plan["duplicate"]
            duplicate_key = del_plan["duplicate_key"]
            keeper_key = del_plan["keeper_key"]
            record_base = {
                "reason": f"duplicata por DOI; mestre={keeper_key}",
                "item_key": duplicate_key,
                "kept_key": keeper_key,
                "title": duplicate.get('title', '')[:200],
                "children_trashed": list(del_plan["trashed_child_keys"]),
            }
            if duplicate_key in confirmed_parents:
                record_duplicate_action({**record_base, "action": "bibliographic_duplicate_trashed"})
                stats['auto_removed_bibliographic_duplicates'] += 1
                changed = True
                logging.info(
                    "[DUP-BIB] Bibliographic duplicate moved to Zotero trash: key=%s title='%s' | master=%s.",
                    duplicate_key,
                    duplicate.get('title', '')[:120],
                    keeper_key,
                )
            else:
                record_duplicate_action({**record_base, "action": "bibliographic_duplicate_trashed_partial"})
                err = failed_parents.get(duplicate_key, "failed to move duplicate to trash")
                stats['errors'] += 1
                stats['auto_duplicate_cleanup_skipped'] += 1
                logging.error("[DUP-BIB] Failed to remove duplicate key=%s: %s", duplicate_key, err)

    return changed


def bibliographic_group_auto_delete_block_reason(identity: tuple[str, str] | None) -> str | None:
    """Só duplicatas confirmadas por DOI podem ser removidas automaticamente."""
    if identity and identity[0] == 'doi':
        return None
    return "duplicata identificada só pelo título; revisão manual necessária"


def classify_duplicate_copies(copies: list[str], owners: list[dict]) -> dict:
    """Classifica cópias de conteúdo idêntico contra as coleções dos itens Zotero que as usam.

    `copies` são caminhos relativos ao drive. `owners` são itens Zotero com `collections`
    como caminhos relativos de coleção. Vereditos:
      stray    um item Zotero e exatamente uma cópia dentro de coleção dele; as outras são sobras
      conflict itens distintos, cópias em várias coleções ou nenhuma em coleção: decisão humana
      unowned  nenhum item Zotero referencia as cópias
    """
    review_roles = {path: 'review' for path in copies}
    if not owners:
        return {
            'verdict': 'unowned',
            'roles': review_roles,
            'reason': 'nenhum item do Zotero referencia estas cópias',
        }
    if len(owners) > 1:
        return {
            'verdict': 'conflict',
            'roles': review_roles,
            'reason': f'{len(owners)} itens distintos do Zotero usam este conteúdo',
        }
    collection_keys = {normalize_relative_path_key(path) for path in owners[0].get('collections', [])}
    in_collection = [
        path for path in copies
        if normalize_relative_path_key(os.path.dirname(path)) in collection_keys
    ]
    if len(in_collection) == 1:
        keeper = in_collection[0]
        return {
            'verdict': 'stray',
            'roles': {path: ('keep' if path == keeper else 'stray') for path in copies},
            'reason': 'uma cópia está numa coleção do item; as outras estão fora das coleções dele',
        }
    reason = (
        'nenhuma cópia está numa coleção do item'
        if not in_collection
        else 'o item tem cópias em mais de uma das suas coleções'
    )
    return {'verdict': 'conflict', 'roles': review_roles, 'reason': reason}


def build_duplicates_report(
    pdf_paths: list[str],
    drive_root: str,
    attachments: list[dict],
    parent_items_by_key: dict[str, dict],
    collection_by_key: dict[str, dict],
    hash_fn=None,
) -> list[dict]:
    """Agrupa PDFs do drive por conteúdo e por nome e classifica cada grupo. Não altera nada."""
    from collections import defaultdict

    hash_fn = hash_fn or compute_sha256
    relative = {path: relpath_from_root(drive_root, path) for path in pdf_paths}

    owners_by_name: dict[str, dict[str, dict]] = defaultdict(dict)
    for attachment in attachments:
        if not attachment_is_pdf(attachment):
            continue
        name = normalize_aggressive(os.path.basename(get_filename_from_item(attachment)))
        if not name:
            continue
        data = attachment.get('data', {})
        parent_key = data.get('parentItem')
        owner_key = parent_key or attachment.get('key') or data.get('key')
        owner_item = parent_items_by_key.get(parent_key) if parent_key else attachment
        collection_keys = item_collection_keys_from_context(attachment, parent_items_by_key)
        owners_by_name[name][owner_key] = {
            'key': owner_key,
            'title': ((owner_item or attachment).get('data', {}).get('title') or ''),
            'collections': [
                collection_by_key[key]['relative_path']
                for key in collection_keys
                if key in collection_by_key
            ],
        }

    def owners_for(paths: list[str]) -> list[dict]:
        merged: dict[str, dict] = {}
        for path in paths:
            merged.update(owners_by_name.get(normalize_aggressive(os.path.basename(path)), {}))
        return list(merged.values())

    by_size: dict[int, list[str]] = defaultdict(list)
    for path in pdf_paths:
        try:
            by_size[os.path.getsize(path)].append(path)
        except OSError as exc:
            logging.warning("[REPORT] Could not read size of '%s': %s", path, exc)
    by_hash: dict[str, list[str]] = defaultdict(list)
    for same_size in by_size.values():
        if len(same_size) < 2:
            continue
        for path in same_size:
            digest = hash_fn(path)
            if digest:
                by_hash[digest].append(path)

    groups: list[dict] = []
    for digest, paths in sorted(by_hash.items()):
        if len(paths) < 2:
            continue
        copies = sorted(relative[path] for path in paths)
        owners = owners_for(paths)
        verdict = classify_duplicate_copies(copies, owners)
        groups.append({
            'kind': 'same_content',
            'sha256': digest,
            'verdict': verdict['verdict'],
            'reason': verdict['reason'],
            'copies': [{'path': path, 'role': verdict['roles'][path]} for path in copies],
            'owners': owners,
        })

    ambiguous = find_ambiguous_drive_names(pdf_paths, drive_root)
    by_name: dict[str, list[str]] = defaultdict(list)
    for path in pdf_paths:
        name = normalize_aggressive(os.path.basename(path))
        if name in ambiguous:
            by_name[name].append(path)
    for _name, paths in sorted(by_name.items()):
        digests = {hash_fn(path) for path in paths}
        if None in digests:
            verdict, reason = 'unverified', 'não foi possível calcular o hash de todas as cópias'
        elif len(digests) > 1:
            verdict, reason = 'conflict', 'mesmo nome em pastas diferentes com conteúdo diferente'
        else:
            continue
        groups.append({
            'kind': 'name_collision',
            'sha256': None,
            'verdict': verdict,
            'reason': reason,
            'copies': [{'path': relative[path], 'role': 'review'} for path in sorted(paths)],
            'owners': owners_for(paths),
        })
    return groups


def summarize_bibliographic_duplicate_groups(groups: list[dict]) -> list[dict]:
    """Resume grupos de duplicatas bibliográficas e indica se a limpeza automática os tocaria."""
    return [
        {
            'identity_kind': group['identity'][0],
            'auto_removable': bibliographic_group_auto_delete_block_reason(group['identity']) is None,
            'items': [{'key': entry['key'], 'title': entry.get('title', '')[:90]} for entry in group['items']],
        }
        for group in groups
    ]


def print_duplicates_report(groups: list[dict], bibliographic_groups: list[dict]) -> None:
    verdict_labels = {
        'stray': i18n.t("dup.report.verdict.stray"),
        'conflict': i18n.t("dup.report.verdict.conflict"),
        'unowned': i18n.t("dup.report.verdict.unowned"),
        'unverified': i18n.t("dup.report.verdict.unverified"),
    }
    role_labels = {
        'keep': i18n.t("dup.report.role.keep"),
        'stray': i18n.t("dup.report.role.stray"),
        'review': i18n.t("dup.report.role.review"),
    }
    print(i18n.tn("dup.report.drive_header_one", "dup.report.drive_header_many", len(groups)))
    for group in groups:
        digest = f" sha256 {group['sha256'][:12]}" if group['sha256'] else ''
        print(f"\n[{verdict_labels.get(group['verdict'], group['verdict'])}] {group['kind']}{digest}")
        print(f"  {group['reason']}")
        for entry in group['copies']:
            print(f"  {role_labels[entry['role']]:>8}  {entry['path']}")
        for owner in group['owners']:
            collections = '; '.join(owner['collections']) or i18n.t("dup.report.no_collection")
            print(i18n.t("dup.report.owner_line", key=owner["key"], title=owner["title"][:60], collections=collections))
    strays = sum(1 for group in groups if group['verdict'] == 'stray')
    print(i18n.tn("dup.report.summary_one", "dup.report.summary_many", strays, manual=len(groups) - strays))
    print(i18n.t("dup.report.note"))
    print(i18n.tn("dup.report.bib_header_one", "dup.report.bib_header_many", len(bibliographic_groups)))
    for group in bibliographic_groups:
        mode = i18n.t("dup.report.bib_auto") if group['auto_removable'] else i18n.t("dup.report.bib_report_only")
        print(f"\n[{group['identity_kind']}] {mode}")
        for item in group['items']:
            print(f"  {item['key']}  {item['title']}")
    print()


def run_duplicates_report_mode() -> None:
    """Relatório somente leitura: não altera o drive nem o Zotero."""
    from collections import defaultdict

    zot = connect_zotero_client()
    if not os.path.isdir(TARGET_FOLDER):
        raise SystemExit(f'Target folder not found: {TARGET_FOLDER}')
    stats: dict = defaultdict(int)
    attachments, _, _ = collect_all_attachments(zot, stats, read_only=True, include_indexes=False)
    bibliographic_items = collect_all_bibliographic_items(zot, stats, refresh=False, read_only=True)
    parent_items_by_key = build_item_by_key(bibliographic_items)
    collection_by_key, _, _ = build_collection_path_model(
        fetch_zotero_collections(zot, refresh=False, read_only=True)
    )
    pdf_paths = collect_all_pdfs(TARGET_FOLDER, stats)
    groups = build_duplicates_report(
        pdf_paths, TARGET_FOLDER, attachments, parent_items_by_key, collection_by_key,
    )
    bibliographic_groups = summarize_bibliographic_duplicate_groups(
        build_bibliographic_duplicate_groups(build_bibliographic_parent_index(bibliographic_items))
    )
    print_duplicates_report(groups, bibliographic_groups)


def connect_zotero_client(require_target: bool = True) -> zotero.Zotero:
    """Conecta na API do Zotero usando a configuração ativa.

    `require_target=False` dispensa a pasta do drive, para modos que só usam a API.
    """
    check_environment_requirements(require_target=require_target)
    _zotero, _ = _require_pyzotero()
    client = _zotero.Zotero(
        LIBRARY_ID,
        LIBRARY_TYPE,
        API_KEY,
        upload_timeout=resolve_pyzotero_upload_timeout(),
    )
    client.key_info()
    return client


def build_library_health_report(items: list[dict], collections: list[dict]) -> dict:
    """Saúde da biblioteca a partir de todos os itens e coleções: só contagens e chaves.

    Nunca devolve títulos, nomes de arquivo nem nomes de coleção. O relatório pode rodar em
    repositório público (GitHub Actions), onde log e resumo são visíveis a qualquer pessoa;
    uma chave de item não identifica nada sem acesso à biblioteca.
    """
    def data_of(item: dict) -> dict:
        return item.get('data') or {}

    attachments = [item for item in items if data_of(item).get('itemType') == 'attachment']
    pdfs = [item for item in attachments if attachment_is_pdf(item)]
    standalone_pdfs = sorted(item['key'] for item in pdfs if not data_of(item).get('parentItem'))
    bibliographic = [
        item for item in items
        if not data_of(item).get('parentItem')
        and data_of(item).get('itemType') != 'attachment'
        and data_of(item).get('title')
    ]
    duplicate_groups = [
        {
            'kind': group['identity'][0],
            'auto_removable': bibliographic_group_auto_delete_block_reason(group['identity']) is None,
            'keys': [entry['key'] for entry in group['items']],
        }
        for group in build_bibliographic_duplicate_groups(build_bibliographic_parent_index(bibliographic))
    ]

    collection_keys = {col['key'] for col in collections if col.get('key')}
    used_collections = {key for item in items for key in (data_of(item).get('collections') or [])}
    parent_collections = {
        (col.get('data') or {}).get('parentCollection') for col in collections
    } - {None, False, ''}
    empty_collections = sorted(collection_keys - used_collections - parent_collections)

    siblings: dict[tuple, list[str]] = {}
    for col in collections:
        data = col.get('data') or {}
        core = normalize_duplicate_collection_core_name(data.get('name', ''))
        if col.get('key') and core:
            siblings.setdefault((data.get('parentCollection') or None, core), []).append(col['key'])

    return {
        'counts': {
            'items': len(items),
            'bibliographic': len(bibliographic),
            'attachments': len(attachments),
            'pdf_attachments': len(pdfs),
            'collections': len(collection_keys),
            'unfiled_bibliographic': sum(1 for item in bibliographic if not data_of(item).get('collections')),
        },
        'standalone_pdf_attachments': standalone_pdfs,
        'bibliographic_duplicate_groups': duplicate_groups,
        'empty_collections': empty_collections,
        'sibling_duplicate_collections': [sorted(keys) for keys in siblings.values() if len(keys) > 1],
        'review_tagged_items': sorted(
            item['key'] for item in items
            if REVIEW_DUPLICATE_TAG in {tag.get('tag') for tag in (data_of(item).get('tags') or [])}
        ),
        'title_review_tagged_items': sorted(
            item['key'] for item in items
            if REVIEW_TITLE_TAG in {tag.get('tag') for tag in (data_of(item).get('tags') or [])}
        ),
        'no_ocr_tagged_items': sorted(
            item['key'] for item in items
            if NO_OCR_TAG in {tag.get('tag') for tag in (data_of(item).get('tags') or [])}
        ),
    }


def render_library_health_markdown(report: dict, fetch_mode: str | None = None, max_keys: int = 15) -> str:
    """Markdown library health report, ready for GitHub Actions job summary."""
    counts = report['counts']

    def keys_cell(groups: list) -> str:
        flat = ['+'.join(group) if isinstance(group, list) else group for group in groups]
        shown = ', '.join(f'`{value}`' for value in flat[:max_keys])
        return (
            shown + (i18n.t('health.more_keys', count=len(flat) - max_keys) if len(flat) > max_keys else '')
            if flat
            else '-'
        )

    duplicate_keys = [group['keys'] for group in report['bibliographic_duplicate_groups']]
    checks = [
        (i18n.t('health.check.standalone_pdfs'), report['standalone_pdf_attachments']),
        (i18n.t('health.check.duplicate_groups'), duplicate_keys),
        (i18n.t('health.check.empty_collections'), report['empty_collections']),
        (i18n.t('health.check.sibling_collections'), report['sibling_duplicate_collections']),
        (i18n.t('health.check.review_tagged'), report['review_tagged_items']),
        (i18n.t('health.check.title_review_tagged'), report.get('title_review_tagged_items') or []),
        (i18n.t('health.check.no_ocr_tagged'), report.get('no_ocr_tagged_items') or []),
    ]
    lines = [
        i18n.t('health.title'),
        '',
        i18n.t('health.intro'),
        '',
        i18n.t('health.table.header'),
        '|---|---:|',
        i18n.t('health.row.items', count=counts['items']),
        i18n.t('health.row.bibliographic', count=counts['bibliographic']),
        i18n.t('health.row.attachments', count=counts['attachments']),
        i18n.t('health.row.pdf_attachments', count=counts['pdf_attachments']),
        i18n.t('health.row.collections', count=counts['collections']),
        i18n.t('health.row.unfiled', count=counts['unfiled_bibliographic']),
        '',
    ]
    findings = [(label, values) for label, values in checks if values]
    if findings:
        lines += [i18n.t('health.findings.header'), '', i18n.t('health.findings.table_header'), '|---|---:|---|']
        lines += [f'| {label} | {len(values)} | {keys_cell(values)} |' for label, values in findings]
    else:
        lines += [i18n.t('health.findings.header'), '', i18n.t('health.findings.none')]
    if fetch_mode:
        lines += ['', i18n.t('health.fetch_mode', mode=fetch_mode)]
    return '\n'.join(lines) + '\n'


def run_library_health_mode() -> None:
    """Library health report: read-only and Zotero API only.

    Does not touch Drive, local storage, or the sync lock, so it can run anywhere
    (such as GitHub Actions). Only warnings/errors are logged, and no titles are emitted.
    """
    logging.getLogger().setLevel(logging.WARNING)
    try:
        zot = connect_zotero_client(require_target=False)
        cache = get_library_cache(zot)
        cache.refresh()
        try:
            health_items = cache.all_items(read_only=True)
        except TypeError:
            health_items = cache.all_items()
        report = build_library_health_report(
            health_items,
            fetch_zotero_collections(zot, refresh=False, read_only=True),
        )
    except Exception as exc:
        # Only the error type: the message may echo request details in a public log.
        print(i18n.t('health.api_error', error_type=type(exc).__name__))
        raise SystemExit(1)
    print(render_library_health_markdown(report, fetch_mode=cache.last_mode))


def run_diagnostic_mode() -> None:
    check_environment_requirements()
    print(i18n.t('common.connecting_zotero_detail', library_id=LIBRARY_ID, library_type=LIBRARY_TYPE))
    try:
        client = connect_zotero_client()
        print(i18n.t('common.connection_ok'))
    except Exception as exc:
        raise SystemExit(i18n.t('common.connection_failed', error=exc))

    print(i18n.t('diag.fetching_attachments'))
    attachments, _, _ = collect_all_attachments(
        client,
        {'zotero_attachments_scanned': 0},
        read_only=True,
        include_indexes=False,
    )
    print(i18n.t('diag.checking_duplicates'))
    duplicate_groups = build_duplicate_groups(attachments)
    print(i18n.t('diag.checking_missing', folder=TARGET_FOLDER))
    missing_result = find_missing_drive_pdfs_in_zotero(attachments, TARGET_FOLDER)
    print_diagnostic_report(duplicate_groups, missing_result)



def _is_dir_empty(path: str) -> bool:
    """Verifica se um diretório está vazio (sem arquivos nem subpastas com conteúdo)."""
    try:
        for _current, dirnames, filenames in os.walk(path):
            if filenames:
                return False
            # Filter out hidden/protected dirs
            dirnames[:] = [d for d in dirnames if not d.startswith('.')]
        return True
    except OSError:
        return False


def find_empty_and_duplicate_drive_folders(
    target_folder: str,
    collection_by_key: dict[str, dict],
    path_to_key: dict[str, str],
) -> tuple[list[dict], list[dict]]:
    """Detecta pastas vazias e duplicadas no drive.

    Retorna:
        duplicate_groups: pastas com mesmo nome normalizado (pelo menos uma vazia)
        orphan_empties: pastas vazias sem coleção Zotero correspondente ou com coleção vazia
    """
    if not os.path.isdir(target_folder):
        return [], []

    protected_names = {'.obsidian', '.trash', '.git', '__pycache__', DRIVE_OCR_SHORTCUT_FOLDER_NAME}
    entries: list[dict] = []
    for entry_name in os.listdir(target_folder):
        full_path = os.path.join(target_folder, entry_name)
        if not os.path.isdir(full_path):
            continue
        if entry_name in protected_names:
            continue
        is_empty = _is_dir_empty(full_path)
        norm_key = normalize_aggressive(entry_name)
        entries.append({
            'name': entry_name,
            'path': full_path,
            'empty': is_empty,
            'norm_key': norm_key,
        })

    # Group by normalized name to find duplicates
    from collections import defaultdict
    norm_groups: dict[str, list[dict]] = defaultdict(list)
    for entry in entries:
        if entry['norm_key']:
            norm_groups[entry['norm_key']].append(entry)

    duplicate_groups: list[dict] = []
    seen_paths: set[str] = set()
    for norm_key, members in norm_groups.items():
        if len(members) < 2:
            continue
        # Check: at least one non-empty and at least one empty
        empties = [m for m in members if m['empty']]
        non_empties = [m for m in members if not m['empty']]
        if empties and non_empties:
            for e in empties:
                seen_paths.add(e['path'])
            duplicate_groups.append({
                'norm_key': norm_key,
                'keeper': non_empties[0],
                'to_delete': empties,
            })
        elif len(members) > 1 and all(m['empty'] for m in members):
            # All empty: keep the one with shorter/simpler name, delete the rest
            sorted_members = sorted(members, key=lambda m: (len(m['name']), m['name']))
            keeper = sorted_members[0]
            to_del = sorted_members[1:]
            for e in to_del:
                seen_paths.add(e['path'])
            duplicate_groups.append({
                'norm_key': norm_key,
                'keeper': keeper,
                'to_delete': to_del,
            })

    # Orphan empties: empty folders not already covered by duplicate groups
    # that have no Zotero collection OR whose Zotero collection is also empty
    orphan_empties: list[dict] = []
    for entry in entries:
        if entry['path'] in seen_paths:
            continue
        if not entry['empty']:
            continue
        # Check if this folder matches a Zotero collection
        rel = entry['name']
        rel_norm = normalize_relative_path_key(rel)
        matched_key = path_to_key.get(rel_norm)
        if matched_key:
            # Collection exists in Zotero — only delete if the collection has no items
            # We can't check item count here without an API call, so we leave it to caller
            entry['collection_key'] = matched_key
            entry['reason'] = 'empty_folder_with_collection'
        else:
            entry['reason'] = 'empty_folder_no_collection'
        orphan_empties.append(entry)

    return duplicate_groups, orphan_empties


def plan_empty_drive_folders_cleanup(
    zot: zotero.Zotero,
    target_folder: str,
) -> dict:
    """Planeja, em modo somente leitura, pastas duplicadas vazias e órfãs vazias no drive."""
    collections = fetch_zotero_collections(zot, refresh=True, read_only=True)
    raw_by_key = {col['key']: col for col in collections if isinstance(col, dict) and col.get('key')}
    collection_by_key, _children, path_to_key = build_collection_path_model(collections)

    duplicate_groups, orphan_empties = find_empty_and_duplicate_drive_folders(
        target_folder, collection_by_key, path_to_key,
    )

    skipped = 0
    # For orphan empties, check Zotero collection item count before deleting
    deletable_orphans: list[dict] = []
    for entry in orphan_empties:
        col_key = entry.get('collection_key')
        if col_key:
            # Check if the Zotero collection has items
            try:
                if _collection_has_items(zot, raw_by_key.get(col_key), key=col_key):
                    # Collection has items — skip, the folder should exist
                    skipped += 1
                    continue
            except Exception:
                # Can't verify — skip to be safe
                skipped += 1
                continue
        deletable_orphans.append(entry)

    candidate_paths: list[str] = [
        folder['path']
        for group in duplicate_groups
        for folder in group['to_delete']
    ]
    candidate_paths.extend(entry['path'] for entry in deletable_orphans)

    return {
        'duplicate_groups': duplicate_groups,
        'deletable_orphans': deletable_orphans,
        'skipped': skipped,
        'candidate_paths': candidate_paths,
    }


def print_empty_drive_folders_plan(plan: dict, dry_run: bool) -> None:
    """Display the preview of duplicate and empty orphan folders scheduled for removal."""
    duplicate_groups = plan['duplicate_groups']
    deletable_orphans = plan['deletable_orphans']
    action_label = i18n.t("dup.folder_action_would_remove") if dry_run else i18n.t("dup.folder_action_candidate")

    if duplicate_groups:
        print(f"\n{'─'*60}")
        print(i18n.tn("dup.folders_duplicate_header_one", "dup.folders_duplicate_header_many", len(duplicate_groups)))
        print(f"{'─'*60}\n")
        for group in duplicate_groups:
            keeper = group['keeper']
            print(i18n.t("dup.folder_norm_name", norm_key=group["norm_key"]))
            keeper_state = i18n.t("dup.folder_state_empty") if keeper['empty'] else i18n.t("dup.folder_state_nonempty")
            print(i18n.t("dup.folder_keeping", name=keeper["name"], state=keeper_state))
            for folder in group['to_delete']:
                print(
                    i18n.t(
                        "dup.folder_removing",
                        action=action_label,
                        name=folder["name"],
                        reason=i18n.t("dup.folder_state_empty"),
                        path=folder["path"],
                    )
                )
            print()

    if deletable_orphans:
        print(f"\n{'─'*60}")
        print(i18n.t("dup.folders_empty_header", count=len(deletable_orphans)))
        print(f"{'─'*60}\n")
        for entry in deletable_orphans:
            reason_label = (
                i18n.t("dup.folder_orphan_reason_no_coll")
                if entry['reason'] == 'empty_folder_no_collection'
                else i18n.t("dup.folder_orphan_reason_empty")
            )
            print(
                i18n.t(
                    "dup.folder_removing",
                    action=action_label,
                    name=entry["name"],
                    reason=reason_label,
                    path=entry["path"],
                )
            )


def execute_empty_drive_folders_cleanup(
    plan: dict,
    dry_run: bool,
) -> tuple[int, int]:
    """Executa a remoção planejada de pastas vazias no drive.

    Retorna (removed_ok, skipped).
    """
    removed = 0
    skipped = int(plan.get('skipped', 0))

    for group in plan['duplicate_groups']:
        for folder in group['to_delete']:
            if not dry_run:
                try:
                    shutil.rmtree(folder['path'])
                    removed += 1
                    logging.info("[DUP-FOLDER] Removed empty duplicate folder: '%s'", folder['path'])
                except OSError as exc:
                    logging.error("[DUP-FOLDER] Failed to remove '%s': %s", folder['path'], exc)
                    skipped += 1
            else:
                removed += 1

    for entry in plan['deletable_orphans']:
        reason_label = (
            'sem coleção no Zotero'
            if entry['reason'] == 'empty_folder_no_collection'
            else 'coleção Zotero também vazia'
        )
        if not dry_run:
            try:
                shutil.rmtree(entry['path'])
                removed += 1
                logging.info("[EMPTY-FOLDER] Removed empty folder: '%s' (%s)", entry['path'], reason_label)
            except OSError as exc:
                logging.error("[EMPTY-FOLDER] Failed to remove '%s': %s", entry['path'], exc)
                skipped += 1
        else:
            removed += 1

    return removed, skipped


def run_duplicate_cleanup_mode(execute: bool) -> int:
    dry_run = not execute
    mode_label = i18n.t("dup.mode_dry_run") if dry_run else i18n.t("dup.mode_apply")

    print(i18n.t("common.connecting_zotero"))
    try:
        client = connect_zotero_client()
        print(i18n.t("common.connection_ok") + "\n")
    except Exception as exc:
        raise SystemExit(i18n.t("common.connection_failed", error=exc))

    print(f"\n{'═'*60}")
    print(i18n.t("dup.header", mode=mode_label))
    print(f'  library_id={LIBRARY_ID}, type={LIBRARY_TYPE}')
    print(f"{'═'*60}\n")

    print(i18n.t("dup.fetching_attachments"))
    attachments, _, _ = collect_all_attachments(
        client,
        {'zotero_attachments_scanned': 0},
        read_only=True,
        include_indexes=False,
    )
    print(i18n.t("dup.detecting_pdfs"))
    groups = build_duplicate_groups(attachments)

    analyzed_groups: list[dict] = []
    all_true_duplicates: list[dict] = []
    total_different = 0
    total_unverified = 0

    preview_targets: list[tuple[str, str]] = []
    seen_preview_targets: set[tuple[str, str]] = set()
    for group in groups:
        for item in [group['keeper']] + group['to_delete']:
            target = (item['key'], item['filename'])
            if target not in seen_preview_targets:
                seen_preview_targets.add(target)
                preview_targets.append(target)

    previews_by_target: dict[tuple[str, str], dict[str, str] | str] = {}
    if preview_targets:
        use_default_preview = extract_pdf_content_preview is _EXTRACT_PDF_PREVIEW_IMPL
        pdftotext_bin: str | None = shutil.which("pdftotext") if use_default_preview else None

        def _extract_preview_job(target: tuple[str, str]) -> dict[str, str] | str:
            key, filename = target
            if use_default_preview:
                return extract_pdf_content_preview(key, filename, pdftotext_bin=pdftotext_bin)
            return extract_pdf_content_preview(key, filename)

        with ThreadPoolExecutor(max_workers=OCR_SCAN_WORKERS) as executor:
            preview_results = list(executor.map(_extract_preview_job, preview_targets))
        previews_by_target = dict(zip(preview_targets, preview_results))

    for group in groups:
        keeper = group['keeper']
        all_items = [keeper] + group['to_delete']
        # Build content preview for each item (for human inspection only)
        item_previews: dict[str, dict[str, str]] = {}
        for item in all_items:
            raw_preview = previews_by_target[(item['key'], item['filename'])]
            if isinstance(raw_preview, dict):
                item_previews[item['key']] = raw_preview
            else:
                item_previews[item['key']] = {
                    'status': 'unverified',
                    'reason': 'legacy_preview',
                    'text': str(raw_preview),
                }
        # Determine duplicate identity using layered hash verification (fail closed)
        local_hash_memo: dict[str, tuple[str | None, str]] = {}
        true_duplicates: list[dict] = []
        different_content: list[dict] = []
        unverified_items: list[dict] = []
        unverified_reasons: dict[str, str] = {}
        for item in group['to_delete']:
            classification, reason = classify_duplicate_candidate(
                keeper,
                item,
                local_hash_memo=local_hash_memo,
            )
            if classification == 'true_duplicate':
                true_duplicates.append(item)
            elif classification == 'different_content':
                different_content.append(item)
            else:
                unverified_items.append(item)
                unverified_reasons[item['key']] = reason
        all_true_duplicates.extend(true_duplicates)
        total_different += len(different_content)
        total_unverified += len(unverified_items)
        analyzed_groups.append({
            'group': group,
            'keeper': keeper,
            'all_items': all_items,
            'item_previews': item_previews,
            'true_duplicates': true_duplicates,
            'different_content': different_content,
            'unverified': unverified_items,
            'unverified_reasons': unverified_reasons,
        })

    if analyzed_groups:
        print(
            i18n.t(
                "dup.found_groups",
                groups=i18n.tn("dup.found_groups_count_one", "dup.found_groups_count_many", len(analyzed_groups)),
                confirmed=i18n.tn("dup.found_confirmed_one", "dup.found_confirmed_many", len(all_true_duplicates)),
                different=i18n.tn("dup.found_different_one", "dup.found_different_many", total_different),
                unverified=i18n.tn("dup.found_unverified_one", "dup.found_unverified_many", total_unverified),
            )
        )
    else:
        print(i18n.t("dup.no_duplicates"))

    for index, analyzed in enumerate(analyzed_groups, start=1):
        group = analyzed['group']
        keeper = analyzed['keeper']
        all_items = analyzed['all_items']
        item_previews = analyzed['item_previews']
        different_content = analyzed['different_content']
        unverified_items = analyzed['unverified']
        unverified_reasons = analyzed['unverified_reasons']
        true_duplicates = analyzed['true_duplicates']
        different_keys = {entry['key'] for entry in different_content}
        unverified_keys = {entry['key'] for entry in unverified_items}
        has_different_content = len(different_content) > 0
        has_unverified = len(unverified_items) > 0

        print(i18n.t("dup.group_header", index=index, method=group["method"]))
        print(i18n.t("dup.file_label", filename=keeper["filename"]))
        for item in all_items:
            is_keeper = item['key'] == keeper['key']
            if is_keeper:
                marker = i18n.t("dup.marker_keeping")
            elif item['key'] in different_keys:
                marker = i18n.t("dup.marker_protected")
            elif item['key'] in unverified_keys:
                reason_code = unverified_reasons.get(item['key'], 'no_fingerprint')
                reason_label = i18n.t(
                    _DUP_UNVERIFIED_REASON_KEYS.get(reason_code, "dup.unverified_reason.no_fingerprint")
                )
                marker = i18n.t("dup.marker_unverified", reason=reason_label)
            else:
                marker = i18n.t("dup.marker_removing")
            print(
                i18n.t(
                    "dup.item_line",
                    marker=marker,
                    key=item["key"],
                    date_added=item["dateAdded"],
                    parent=item["parentItem"] or i18n.t("dup.no_parent"),
                )
            )
            preview_info = item_previews[item['key']]
            preview_text = preview_info['text'] if isinstance(preview_info, dict) else str(preview_info)
            print(f"    📄 {preview_text}")
        if has_different_content:
            print(i18n.tn("dup.protected_notice_one", "dup.protected_notice_many", len(different_content)))
        if has_unverified:
            print(i18n.tn("dup.unverified_notice_one", "dup.unverified_notice_many", len(unverified_items)))
        if not true_duplicates and not has_different_content and not has_unverified:
            print(i18n.t("dup.nothing_to_remove"))
        print()

    deleted_ok = 0
    deleted_err = 0
    attachments_cancelled = False
    keys_to_delete = [item['key'] for item in all_true_duplicates]
    items_by_key = {
        item['key']: item['item']
        for item in all_true_duplicates
        if isinstance(item.get('item'), dict)
    }

    if keys_to_delete:
        if dry_run:
            deleted_ok, deleted_err = delete_attachment_keys(client, keys_to_delete, dry_run=True)
        else:
            print(f"\n{'─'*60}")
            print(i18n.t("dup.confirm_attachments_header"))
            print(f"{'─'*60}")
            print(i18n.t("dup.confirm_attachments_count", count=len(all_true_duplicates)))
            print(i18n.t("dup.confirm_attachments_protected", count=total_different))
            print(i18n.t("dup.confirm_attachments_unverified", count=total_unverified))
            print(i18n.t("dup.confirm_attachments_targets"))
            for item in all_true_duplicates:
                print(f"    - {item['filename']} (key={item['key']})")
            print(i18n.t("dup.confirm_attachments_info"))
            if not _is_interactive_stdin():
                attachments_cancelled = True
                print(i18n.t("dup.confirm_attachments_non_interactive"))
            else:
                try:
                    confirm = input(i18n.t("dup.confirm_attachments_prompt")).strip().lower()
                except (EOFError, KeyboardInterrupt):
                    print()
                    attachments_cancelled = True
                    print(i18n.t("dup.confirm_attachments_interrupted"))
                else:
                    if confirm in ('sim', 's', 'yes', 'y'):
                        print()
                        if items_by_key:
                            deleted_ok, deleted_err = delete_attachment_keys(
                                client,
                                keys_to_delete,
                                dry_run=False,
                                items_by_key=items_by_key,
                            )
                        else:
                            deleted_ok, deleted_err = delete_attachment_keys(
                                client,
                                keys_to_delete,
                                dry_run=False,
                            )
                    else:
                        attachments_cancelled = True
                        print(i18n.t("dup.confirm_attachments_cancelled"))

    print(f"\n{'═'*60}")
    if dry_run:
        print(i18n.t("dup.attachments_dry_run_header"))
        print(i18n.tn("dup.attachments_dry_run_count_one", "dup.attachments_dry_run_count_many", deleted_ok))
    elif attachments_cancelled:
        print(i18n.t("dup.attachments_cancelled"))
    else:
        print(
            i18n.t(
                "dup.attachments_done",
                moved=i18n.tn("dup.attachments_moved_one", "dup.attachments_moved_many", deleted_ok),
                errors=i18n.tn("dup.attachments_errors_one", "dup.attachments_errors_many", deleted_err),
            )
        )
    print(f"{'═'*60}")

    # --- Duplicate/empty Drive folder cleanup ---
    print(f"\n{'═'*60}")
    print(i18n.t("dup.folder_cleanup_header", mode=mode_label))
    print(f"{'═'*60}")
    folder_plan = plan_empty_drive_folders_cleanup(client, TARGET_FOLDER)
    print_empty_drive_folders_plan(folder_plan, dry_run=dry_run)

    candidate_paths = folder_plan['candidate_paths']
    folders_cancelled = False
    if candidate_paths:
        if dry_run:
            folders_removed, folders_skipped = execute_empty_drive_folders_cleanup(
                folder_plan, dry_run=True,
            )
        else:
            print(f"\n{'─'*60}")
            print(i18n.t("dup.confirm_folders_header"))
            print(f"{'─'*60}")
            print(i18n.t("dup.confirm_folders_count", count=len(candidate_paths)))
            for path in candidate_paths:
                print(f'    - {path}')
            print(i18n.t("dup.confirm_folders_warning"))
            if not _is_interactive_stdin():
                folders_cancelled = True
                folders_removed = 0
                folders_skipped = int(folder_plan['skipped']) + len(candidate_paths)
                print(i18n.t("dup.confirm_folders_non_interactive"))
            else:
                try:
                    confirm_folders = input(i18n.t("dup.confirm_folders_prompt")).strip().lower()
                except (EOFError, KeyboardInterrupt):
                    print()
                    folders_cancelled = True
                    folders_removed = 0
                    folders_skipped = int(folder_plan['skipped']) + len(candidate_paths)
                    print(i18n.t("dup.confirm_folders_interrupted"))
                else:
                    if confirm_folders in ('sim', 's', 'yes', 'y'):
                        print()
                        folders_removed, folders_skipped = execute_empty_drive_folders_cleanup(
                            folder_plan, dry_run=False,
                        )
                    else:
                        folders_cancelled = True
                        folders_removed = 0
                        folders_skipped = int(folder_plan['skipped']) + len(candidate_paths)
                        print(i18n.t("dup.confirm_folders_cancelled"))
    else:
        folders_removed = 0
        folders_skipped = int(folder_plan['skipped'])

    if folders_removed == 0 and folders_skipped == 0:
        print(i18n.t("dup.no_empty_folders"))
    else:
        print(f"\n{'─'*60}")
        if dry_run:
            print(
                i18n.t(
                    "dup.folders_dry_run",
                    would_remove=i18n.tn("dup.folders_would_remove_one", "dup.folders_would_remove_many", folders_removed),
                    preserved=i18n.tn("dup.folders_preserved_one", "dup.folders_preserved_many", folders_skipped),
                )
            )
        elif folders_cancelled:
            print(i18n.tn("dup.folders_cancelled_one", "dup.folders_cancelled_many", folders_skipped))
        else:
            print(
                i18n.t(
                    "dup.folders_done",
                    removed=i18n.tn("dup.folders_removed_one", "dup.folders_removed_many", folders_removed),
                    preserved=i18n.tn("dup.folders_preserved_one", "dup.folders_preserved_many", folders_skipped),
                )
            )
        print(f"{'─'*60}")
    if dry_run:
        print(i18n.t("dup.dry_run_complete"))
        print(i18n.t("dup.dry_run_apply_hint"))
        print(f'    python3 {Path(__file__).name} remove-duplicates --apply')
    print(f"\n{'═'*60}\n")
    return 1 if deleted_err > 0 else 0


_ENV_API_KEY_DISALLOWED_RE = re.compile(r'[\s\x00-\x1f\x7f$`"\'\\;&|<>(){}\[\]*?~!#]')
_ENV_MOUNT_UNIT_ALLOWED_RE = re.compile(r"^[A-Za-z0-9@._:-]+$")


def _sanitize_env_value(value: str) -> str:
    return value.replace("\r", "").replace("\n", "").strip()


def _validate_mount_unit(mount_unit: str) -> str:
    """Validate an optional systemd unit name for ZOTERO_MOUNT_UNIT."""
    if "\r" in mount_unit or "\n" in mount_unit:
        raise ValueError("Invalid ZOTERO_MOUNT_UNIT: must not contain newlines.")
    clean = _sanitize_env_value(mount_unit)
    if clean and not _ENV_MOUNT_UNIT_ALLOWED_RE.fullmatch(clean):
        raise ValueError(
            "Invalid ZOTERO_MOUNT_UNIT: must be a valid systemd unit name "
            "(letters, digits, @, ., _, :, -)."
        )
    return clean


def _escape_env_quoted_value(value: str) -> str:
    return (
        _sanitize_env_value(value)
        .replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("$", "\\$")
        .replace("`", "\\`")
    )


def _normalize_env_target_folder(target_folder: str) -> str:
    """Sanitize a target folder path and expand a leading tilde for env storage."""
    clean = _sanitize_env_value(target_folder)
    return os.path.expanduser(clean) if clean else ""


def write_zotero_env_file(
    env_file: Path,
    library_id: str,
    api_key: str,
    target_folder: str,
    library_type: str = "user",
    *,
    mount_unit: str | None = None,
    storage_dir: str | None = None,
    profile_root: str | None = None,
    preserve_existing: bool = True,
) -> Path:
    """Write zotero_sync.env with restricted permissions (0o700 dir / 0o600 file).

    Preserves unrelated user-added keys and comments when updating an existing file.
    """
    if "\r" in library_id or "\n" in library_id:
        raise ValueError("Invalid ZOTERO_LIBRARY_ID: must contain digits only.")
    clean_lib_id = _sanitize_env_value(library_id)
    if not re.fullmatch(r"[0-9]+", clean_lib_id):
        raise ValueError("Invalid ZOTERO_LIBRARY_ID: must contain digits only.")

    if "\r" in library_type or "\n" in library_type:
        raise ValueError("Invalid ZOTERO_LIBRARY_TYPE: must be 'user' or 'group'.")
    clean_lib_type = _sanitize_env_value(library_type) or "user"
    if clean_lib_type not in {"user", "group"}:
        raise ValueError("Invalid ZOTERO_LIBRARY_TYPE: must be 'user' or 'group'.")

    if "\r" in api_key or "\n" in api_key:
        raise ValueError(
            "Invalid ZOTERO_API_KEY: must not contain newlines, spaces, or shell metacharacters."
        )
    clean_api_key = _sanitize_env_value(api_key)
    if not clean_api_key or _ENV_API_KEY_DISALLOWED_RE.search(clean_api_key):
        raise ValueError(
            "Invalid ZOTERO_API_KEY: must not contain spaces or shell metacharacters."
        )

    clean_mount_unit: str | None = None
    if mount_unit is not None:
        clean_mount_unit = _validate_mount_unit(mount_unit)

    normalized_target = _normalize_env_target_folder(target_folder)
    clean_target = _escape_env_quoted_value(normalized_target)

    updates: dict[str, str] = {
        "ZOTERO_LIBRARY_ID": clean_lib_id,
        "ZOTERO_LIBRARY_TYPE": clean_lib_type,
        "ZOTERO_API_KEY": clean_api_key,
        "ZOTERO_SYNC_TARGET_FOLDER": f'"{clean_target}"',
    }
    if clean_mount_unit is not None:
        updates["ZOTERO_MOUNT_UNIT"] = clean_mount_unit
    elif not (preserve_existing and env_file.is_file()):
        updates["ZOTERO_MOUNT_UNIT"] = ""

    if storage_dir is not None:
        clean_storage = _sanitize_env_value(storage_dir)
        updates["ZOTERO_STORAGE_DIR"] = (
            f'"{_escape_env_quoted_value(clean_storage)}"' if clean_storage else ""
        )
    if profile_root is not None:
        clean_profile = _sanitize_env_value(profile_root)
        updates["ZOTERO_PROFILE_ROOT"] = (
            f'"{_escape_env_quoted_value(clean_profile)}"' if clean_profile else ""
        )

    output_lines: list[str] = []
    seen_keys: set[str] = set()
    if preserve_existing and env_file.is_file():
        try:
            existing_lines = env_file.read_text(encoding="utf-8").splitlines()
        except OSError:
            existing_lines = []
        for raw_line in existing_lines:
            stripped = raw_line.strip()
            if stripped and not stripped.startswith("#") and "=" in stripped:
                key, _, _ = stripped.partition("=")
                key = key.strip()
                if key in updates:
                    if key not in seen_keys:
                        output_lines.append(f"{key}={updates[key]}")
                        seen_keys.add(key)
                    continue
                if key == "ZOTERO_MOUNT_UNIT":
                    seen_keys.add(key)
            output_lines.append(raw_line)

    for key, formatted_val in updates.items():
        if key not in seen_keys:
            output_lines.append(f"{key}={formatted_val}")
            seen_keys.add(key)

    env_content = "\n".join(output_lines) + "\n"
    write_secret_env_file(env_file, env_content, restrict_parent_dir=True)
    return env_file


def _is_interactive_stdin() -> bool:
    """Return True when sys.stdin is an interactive TTY."""
    return sys.stdin is not None and bool(getattr(sys.stdin, "isatty", lambda: False)())


def _redact_secret(text: str, secret: str) -> str:
    """Remove any literal occurrence of the secret before displaying error messages."""
    if secret and secret in text:
        return text.replace(secret, "***")
    return text


def _prompt_yes_no(prompt: str, *, default: bool = False) -> bool:
    """Prompt for a yes/no confirmation in the terminal."""
    answer = _sanitize_env_value(input(prompt)).lower()
    if not answer:
        return default
    return answer in ("y", "yes", "s", "sim")


def _resolve_config_env_values(
    *,
    home_dir: Path | None = None,
    cwd: Path | None = None,
) -> tuple[dict[str, str], Path | None]:
    """Resolve configuration variables using the same precedence as load_config().

    Precedence (without mutating os.environ):
    1. If ZOTERO_ENV_FILE is set, it overrides environment values.
    2. Otherwise, ~/.config/zotero_sync_webdav/zotero_sync.env overrides environment values,
       and the project-local .env fills only keys that are still missing.
    """
    home = Path(home_dir) if home_dir is not None else Path.home()
    working_dir = Path(cwd) if cwd is not None else Path.cwd()
    config_env = home / ".config" / "zotero_sync_webdav" / "zotero_sync.env"
    local_env = working_dir / ".env"

    env_keys = (
        "ZOTERO_LIBRARY_ID",
        "ZOTERO_LIBRARY_TYPE",
        "ZOTERO_API_KEY",
        "ZOTERO_SYNC_TARGET_FOLDER",
        "ZOTERO_MOUNT_UNIT",
        "ZOTERO_STORAGE_DIR",
        "ZOTERO_PROFILE_ROOT",
        "ZOTERO_DESKTOP_BINARY",
    )
    values: dict[str, str] = {}
    for key in env_keys:
        raw = _sanitize_env_value(os.environ.get(key, ""))
        if raw:
            values[key] = raw

    active_source: Path | None = None
    explicit_env_raw = _sanitize_env_value(os.environ.get("ZOTERO_ENV_FILE", ""))
    if explicit_env_raw:
        explicit_env = Path(explicit_env_raw).expanduser()
        if explicit_env.is_file():
            active_source = explicit_env
            for key, val in _parse_env_file_values(explicit_env).items():
                values[key] = _sanitize_env_value(val)
        return values, active_source

    if config_env.is_file():
        active_source = config_env
        for key, val in _parse_env_file_values(config_env).items():
            values[key] = _sanitize_env_value(val)

    fallback_candidates: list[Path] = []
    if local_env.is_file():
        fallback_candidates.append(local_env)
    if PROJECT_ENV_FILE.is_file():
        try:
            same_as_local = local_env.is_file() and PROJECT_ENV_FILE.resolve() == local_env.resolve()
        except OSError:
            same_as_local = False
        if not same_as_local:
            fallback_candidates.append(PROJECT_ENV_FILE)

    for candidate in fallback_candidates:
        if active_source is None:
            active_source = candidate
        for key, val in _parse_env_file_values(candidate).items():
            clean_val = _sanitize_env_value(val)
            if clean_val and not values.get(key):
                values[key] = clean_val

    return values, active_source


def _validate_zotero_credentials(
    library_id: str,
    library_type: str,
    api_key: str,
) -> tuple[bool, str]:
    """Validate credentials via pyzotero.zotero.Zotero.key_info() without exposing the key."""
    clean_lib_id = _sanitize_env_value(library_id)
    clean_lib_type = _sanitize_env_value(library_type) or "user"
    clean_api_key = _sanitize_env_value(api_key)
    if not clean_lib_id or not clean_api_key:
        return False, "ZOTERO_LIBRARY_ID or ZOTERO_API_KEY is empty"
    try:
        from pyzotero import zotero as _z

        prev_level = logging.getLogger().getEffectiveLevel()
        logging.getLogger().setLevel(logging.WARNING)
        try:
            _zot = _z.Zotero(clean_lib_id, clean_lib_type, clean_api_key)
            _zot.key_info()
        finally:
            logging.getLogger().setLevel(prev_level)
        return True, ""
    except Exception as exc:
        return False, _redact_secret(str(exc), clean_api_key)


def _prompt_and_validate_bootstrap_credentials(
    *,
    env_file: Path,
    default_target_folder: str = "",
    default_library_type: str = "user",
    existing_values: dict[str, str] | None = None,
    can_validate_api: bool = True,
) -> tuple[bool, bool, dict[str, str]]:
    """Prompt for, validate via Zotero API, and save settings to env_file with inline retry.

    Pre-fills existing values as defaults so pressing Enter keeps unchanged fields.
    Returns (saved_ok, api_validated, saved_values).
    """
    if not _is_interactive_stdin():
        print(i18n.t("bootstrap.creds.non_interactive"))
        print(i18n.t("bootstrap.creds.non_interactive_hint"))
        print(f"    {env_file}")
        return False, False, {}

    if not can_validate_api:
        print(i18n.t("bootstrap.creds.pyzotero_missing"))
        return False, False, {}

    existing = existing_values or {}
    default_lib_id = _sanitize_env_value(existing.get("ZOTERO_LIBRARY_ID", ""))
    default_api_key = _sanitize_env_value(existing.get("ZOTERO_API_KEY", ""))
    default_target = _sanitize_env_value(
        default_target_folder or existing.get("ZOTERO_SYNC_TARGET_FOLDER", "")
    )
    default_mount_unit = _sanitize_env_value(existing.get("ZOTERO_MOUNT_UNIT", ""))
    clean_lib_type = _sanitize_env_value(
        existing.get("ZOTERO_LIBRARY_TYPE", default_library_type)
    ) or "user"

    while True:
        try:
            lib_prompt = (
                i18n.t("bootstrap.creds.lib_id_prompt_default", default=default_lib_id)
                if default_lib_id
                else i18n.t("bootstrap.creds.lib_id_prompt")
            )
            entered_lib_id = _sanitize_env_value(input(lib_prompt))
            lib_id = entered_lib_id or default_lib_id
            if not lib_id:
                print(i18n.t("bootstrap.creds.lib_id_required"))
                if not _prompt_yes_no(i18n.t("bootstrap.creds.retry_prompt"), default=False):
                    return False, False, {}
                continue

            api_prompt = (
                i18n.t("bootstrap.creds.api_key_prompt_default")
                if default_api_key
                else i18n.t("bootstrap.creds.api_key_prompt")
            )
            entered_api_key = _sanitize_env_value(_prompt_secret(api_prompt))
            api_key = entered_api_key or default_api_key
            if not api_key:
                print(i18n.t("bootstrap.creds.api_key_required"))
                if not _prompt_yes_no(i18n.t("bootstrap.creds.retry_prompt"), default=False):
                    return False, False, {}
                continue

            target_prompt = (
                i18n.t("bootstrap.creds.target_prompt_default", default=default_target)
                if default_target
                else i18n.t("bootstrap.creds.target_prompt")
            )
            entered_target = _sanitize_env_value(input(target_prompt))
            target = _normalize_env_target_folder(entered_target or default_target)
            if not target:
                print(i18n.t("bootstrap.creds.target_required"))
                if not _prompt_yes_no(i18n.t("bootstrap.creds.retry_prompt"), default=False):
                    return False, False, {}
                continue

            mount_display = default_mount_unit or "none"
            mount_prompt = i18n.t("bootstrap.creds.mount_prompt", default=mount_display)
            entered_mount = _sanitize_env_value(input(mount_prompt))
            if entered_mount.lower() in ("none", "-"):
                mount_unit = ""
            elif entered_mount:
                mount_unit = entered_mount
            else:
                mount_unit = default_mount_unit

            ok, err_msg = _validate_zotero_credentials(lib_id, clean_lib_type, api_key)
            if ok:
                try:
                    write_zotero_env_file(
                        env_file=env_file,
                        library_id=lib_id,
                        api_key=api_key,
                        target_folder=target,
                        library_type=clean_lib_type,
                        mount_unit=mount_unit,
                        preserve_existing=True,
                    )
                except ValueError as exc:
                    print(f"  ✗ {_redact_secret(str(exc), api_key)}")
                    print(i18n.t("bootstrap.creds.no_file_written"))
                    if not _prompt_yes_no(i18n.t("bootstrap.creds.retry_prompt"), default=False):
                        return False, False, {}
                    continue
                print(i18n.t("bootstrap.creds.saved", path=env_file))
                return (
                    True,
                    True,
                    {
                        "ZOTERO_LIBRARY_ID": lib_id,
                        "ZOTERO_LIBRARY_TYPE": clean_lib_type,
                        "ZOTERO_API_KEY": api_key,
                        "ZOTERO_SYNC_TARGET_FOLDER": target,
                        "ZOTERO_MOUNT_UNIT": mount_unit,
                    },
                )

            print(i18n.t("bootstrap.creds.validation_failed", error=err_msg))
            print(i18n.t("bootstrap.creds.no_file_written"))
            if not _prompt_yes_no(i18n.t("bootstrap.creds.retry_prompt"), default=False):
                return False, False, {}
        except (EOFError, KeyboardInterrupt):
            print()
            print(i18n.t("bootstrap.creds.input_interrupted"))
            print(f"    {env_file}")
            return False, False, {}


def _parse_env_file_values(env_file: Path) -> dict[str, str]:
    """Lê pares chave=valor de um arquivo .env sem modificar os.environ."""
    values: dict[str, str] = {}
    if not env_file.is_file():
        return values
    try:
        values.update(_iter_env_file_items(env_file))
    except OSError as exc:
        logging.warning("Failed to read %s: %s", env_file, exc)
    return values


def render_launcher_script(source_script: Path, python_bin: str) -> str:
    """Gera o script launcher ~/.local/bin/run_zotero_sync.sh sem copiar o script principal."""
    resolved_script = Path(source_script).resolve()
    quoted_python = shlex.quote(python_bin)
    quoted_script = shlex.quote(str(resolved_script))
    return (
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        "\n"
        'ENV_FILE="$HOME/.config/zotero_sync_webdav/zotero_sync.env"\n'
        '[[ -f "$ENV_FILE" ]] || { echo "Arquivo de configuração não encontrado: $ENV_FILE" >&2; exit 1; }\n'
        "\n"
        f"PYTHON_BIN={quoted_python}\n"
        f"SOURCE_SCRIPT={quoted_script}\n"
        '[[ -f "$SOURCE_SCRIPT" ]] || { echo "Script fonte não encontrado: $SOURCE_SCRIPT" >&2; exit 1; }\n'
        "\n"
        'exec "$PYTHON_BIN" "$SOURCE_SCRIPT" "$@"\n'
    )


def render_sync_service_unit(
    launcher_path: Path,
    bin_dir: Path,
    mount_unit: str = "",
) -> str:
    """Render the zotero-sync.service user unit, wiring an optional mount unit when set."""
    clean_mount = _validate_mount_unit(mount_unit) if mount_unit else ""
    after_targets = (
        f"network-online.target {clean_mount}" if clean_mount else "network-online.target"
    )
    wants_targets = (
        f"network-online.target {clean_mount}" if clean_mount else "network-online.target"
    )
    return (
        "[Unit]\n"
        "Description=Zotero WebDAV Sync (Python)\n"
        f"After={after_targets}\n"
        f"Wants={wants_targets}\n"
        "\n"
        "[Service]\n"
        "Type=oneshot\n"
        "Environment=PYTHONUNBUFFERED=1\n"
        f'Environment="PATH={bin_dir}:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"\n'
        "EnvironmentFile=%h/.config/zotero_sync_webdav/zotero_sync.env\n"
        "ExecStartPre=/usr/bin/env python3 -c \"import os, sys; "
        "p = os.environ.get('ZOTERO_SYNC_TARGET_FOLDER', ''); "
        "sys.exit(0 if p and os.path.isdir(os.path.expanduser(p)) else 1)\"\n"
        f"ExecStart={launcher_path}\n"
        "\n"
        "[Install]\n"
        "WantedBy=default.target\n"
    )


def render_sync_timer_unit() -> str:
    """Render the zotero-sync.timer user unit (runs every 2 hours)."""
    return (
        "[Unit]\n"
        "Description=Zotero Sync Timer (every 2 hours)\n"
        "\n"
        "[Timer]\n"
        "OnCalendar=*-*-* 0/2:00:00\n"
        "RandomizedDelaySec=5min\n"
        "Persistent=true\n"
        "\n"
        "[Install]\n"
        "WantedBy=timers.target\n"
    )


def render_watch_service_unit(launcher_path: Path, bin_dir: Path) -> str:
    """Render the zotero-sync-watch.service user unit."""
    return (
        "[Unit]\n"
        "Description=Zotero Desktop open watcher\n"
        "After=graphical-session.target\n"
        "Wants=graphical-session.target\n"
        "\n"
        "[Service]\n"
        "Type=simple\n"
        "Environment=PYTHONUNBUFFERED=1\n"
        f'Environment="PATH={bin_dir}:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"\n'
        "EnvironmentFile=%h/.config/zotero_sync_webdav/zotero_sync.env\n"
        "Restart=always\n"
        "RestartSec=15\n"
        f"ExecStart={launcher_path} watch-zotero\n"
        "\n"
        "[Install]\n"
        "WantedBy=default.target\n"
    )


def generate_autostart_units(
    home_dir: Path | None = None,
    source_script: Path | None = None,
    python_bin: str | None = None,
    mount_unit: str | None = None,
) -> dict[str, Path]:
    """Generate the launcher script and user systemd units without copying the main script."""
    home = Path(home_dir) if home_dir is not None else Path.home()
    resolved_script = Path(source_script).resolve() if source_script is not None else Path(__file__).resolve()
    resolved_python = python_bin or sys.executable or shutil.which("python3") or "python3"

    if mount_unit is None:
        env_file = home / ".config" / "zotero_sync_webdav" / "zotero_sync.env"
        resolved_mount_unit = _sanitize_env_value(
            _parse_env_file_values(env_file).get("ZOTERO_MOUNT_UNIT", "")
        )
    else:
        resolved_mount_unit = _sanitize_env_value(mount_unit)

    bin_dir = home / ".local" / "bin"
    systemd_dir = home / ".config" / "systemd" / "user"
    bin_dir.mkdir(parents=True, exist_ok=True)
    systemd_dir.mkdir(parents=True, exist_ok=True)

    launcher_path = bin_dir / "run_zotero_sync.sh"
    launcher_path.write_text(
        render_launcher_script(resolved_script, resolved_python),
        encoding="utf-8",
    )
    os.chmod(launcher_path, 0o755)

    sync_service_path = systemd_dir / "zotero-sync.service"
    sync_service_path.write_text(
        render_sync_service_unit(launcher_path, bin_dir, mount_unit=resolved_mount_unit),
        encoding="utf-8",
    )

    sync_timer_path = systemd_dir / "zotero-sync.timer"
    sync_timer_path.write_text(
        render_sync_timer_unit(),
        encoding="utf-8",
    )

    watch_service_path = systemd_dir / "zotero-sync-watch.service"
    watch_service_path.write_text(
        render_watch_service_unit(launcher_path, bin_dir),
        encoding="utf-8",
    )

    return {
        "launcher": launcher_path,
        "sync_service": sync_service_path,
        "sync_timer": sync_timer_path,
        "watch_service": watch_service_path,
    }


def _query_systemd_user_unit(subcommand: str, unit: str) -> str:
    """Query a systemd --user unit state, returning stripped stdout or empty string."""
    try:
        result = subprocess.run(
            ["systemctl", "--user", subcommand, unit],
            capture_output=True,
            text=True,
            check=False,
        )
    except FileNotFoundError:
        return ""
    return (result.stdout or "").strip()


_SYSTEMD_UNAVAILABLE_HINTS = (
    "failed to connect to bus",
    "system has not been booted with systemd",
    "no medium found",
    "cannot connect to bus",
    "dbus_session_bus_address",
)


def _is_systemd_unavailable_stderr(stderr_text: str) -> bool:
    lowered = (stderr_text or "").lower()
    return any(hint in lowered for hint in _SYSTEMD_UNAVAILABLE_HINTS)


def _check_systemd_user_available() -> tuple[bool, str]:
    """Return (available, reason) for systemd --user on the current host."""
    if sys.platform != "linux":
        return False, f"systemd --user is not available on {sys.platform}"
    try:
        result = subprocess.run(
            ["systemctl", "--user", "show-environment"],
            capture_output=True,
            text=True,
            check=False,
        )
    except FileNotFoundError:
        return False, "systemctl command not found"
    if result.returncode != 0:
        stderr = (getattr(result, "stderr", "") or "").strip()
        if _is_systemd_unavailable_stderr(stderr):
            return False, stderr or "systemd --user session is unavailable"
        return False, stderr or f"systemctl --user exited with code {result.returncode}"
    return True, ""


def _print_manual_scheduling_guidance(script_path: Path) -> None:
    """Print localized instructions for manual or scheduled sync without systemd."""
    print(i18n.t("setup.manual.header"))
    print(i18n.t("setup.manual.run_sync", script=script_path))
    print(i18n.t("setup.manual.cron", script=script_path))
    print(i18n.t("setup.manual.macos"))
    print(i18n.t("setup.manual.windows"))


def run_setup_autostart_mode(
    extra_args: list[str] | None = None,
    *,
    dry_run: bool = False,
    home_dir: Path | None = None,
    source_script: Path | None = None,
    python_bin: str | None = None,
) -> int:
    """Configure launcher and user systemd units in pure Python.

    Returns an integer exit code (0 on success, != 0 on error) without raising SystemExit,
    allowing direct invocation from `run_bootstrap` and the `setup-autostart` subcommand.
    """
    args_list = list(extra_args or [])
    unknown_args = [arg for arg in args_list if arg != "--dry-run"]
    if unknown_args:
        unknown_display = " ".join(unknown_args)
        print(
            i18n.tn("setup.error.unknown_args_one", "setup.error.unknown_args_many", len(unknown_args), args=unknown_display),
            file=sys.stderr,
        )
        return 2

    if hasattr(os, "geteuid") and os.geteuid() == 0:
        print(i18n.t("setup.error.root_forbidden"), file=sys.stderr)
        return 1

    dry_run = bool(dry_run or ("--dry-run" in args_list))

    home = Path(home_dir) if home_dir is not None else Path.home()
    resolved_script = Path(source_script).resolve() if source_script is not None else Path(__file__).resolve()
    if not resolved_script.is_file():
        print(i18n.t("setup.error.script_not_found", path=resolved_script), file=sys.stderr)
        return 1

    env_file = home / ".config" / "zotero_sync_webdav" / "zotero_sync.env"

    existing_values = _parse_env_file_values(env_file)
    mount_unit = _sanitize_env_value(existing_values.get("ZOTERO_MOUNT_UNIT", ""))
    if env_file.is_file():
        try:
            os.chmod(env_file.parent, 0o700)
            os.chmod(env_file, 0o600)
        except OSError:
            pass
        if not existing_values.get("ZOTERO_LIBRARY_ID"):
            print(
                i18n.t("setup.error.lib_id_missing_env", env_file=env_file),
                file=sys.stderr,
            )
            return 1
    else:
        resolved_values, _ = _resolve_config_env_values(home_dir=home)
        lib_id = _sanitize_env_value(resolved_values.get("ZOTERO_LIBRARY_ID", ""))
        lib_type = _sanitize_env_value(resolved_values.get("ZOTERO_LIBRARY_TYPE", "user")) or "user"
        api_key = _sanitize_env_value(resolved_values.get("ZOTERO_API_KEY", ""))
        target_folder = _sanitize_env_value(resolved_values.get("ZOTERO_SYNC_TARGET_FOLDER", ""))
        mount_unit = _sanitize_env_value(resolved_values.get("ZOTERO_MOUNT_UNIT", ""))
        storage_dir = _sanitize_env_value(resolved_values.get("ZOTERO_STORAGE_DIR", ""))
        profile_root = _sanitize_env_value(resolved_values.get("ZOTERO_PROFILE_ROOT", ""))

        needs_prompt = not lib_id or not api_key or not target_folder
        if needs_prompt and not _is_interactive_stdin():
            missing_fields = [
                name
                for name, val in (
                    ("ZOTERO_LIBRARY_ID", lib_id),
                    ("ZOTERO_API_KEY", api_key),
                    ("ZOTERO_SYNC_TARGET_FOLDER", target_folder),
                )
                if not val
            ]
            print(
                i18n.t("setup.error.non_interactive", fields=", ".join(missing_fields), env_file=env_file),
                file=sys.stderr,
            )
            return 1
        if needs_prompt:
            try:
                if not lib_id:
                    lib_id = _sanitize_env_value(input(i18n.t("setup.prompt.lib_id")))
                if not lib_id:
                    print(i18n.t("setup.error.lib_id_required"), file=sys.stderr)
                    return 1
                if not api_key:
                    api_key = _sanitize_env_value(_prompt_secret(i18n.t("setup.prompt.api_key")))
                if not api_key:
                    print(i18n.t("setup.error.api_key_required"), file=sys.stderr)
                    return 1
                if not target_folder:
                    target_folder = _sanitize_env_value(
                        input(i18n.t("setup.prompt.target_folder"))
                    )
                if not target_folder:
                    print(i18n.t("setup.error.target_required"), file=sys.stderr)
                    return 1
                if not mount_unit:
                    entered_mount = _sanitize_env_value(
                        input(i18n.t("setup.prompt.mount_unit"))
                    )
                    mount_unit = "" if entered_mount.lower() in ("none", "-") else entered_mount
            except (EOFError, KeyboardInterrupt):
                print(i18n.t("setup.error.input_interrupted"), file=sys.stderr)
                return 1

        if not lib_id:
            print(i18n.t("setup.error.lib_id_required"), file=sys.stderr)
            return 1
        if not api_key:
            print(i18n.t("setup.error.api_key_required"), file=sys.stderr)
            return 1
        if not target_folder:
            print(i18n.t("setup.error.target_required"), file=sys.stderr)
            return 1

        if not dry_run:
            try:
                write_zotero_env_file(
                    env_file=env_file,
                    library_id=lib_id,
                    api_key=api_key,
                    target_folder=target_folder,
                    library_type=lib_type,
                    mount_unit=mount_unit,
                    storage_dir=storage_dir or None,
                    profile_root=profile_root or None,
                    preserve_existing=True,
                )
            except ValueError as exc:
                print(i18n.t("setup.error.generic", error=exc), file=sys.stderr)
                return 1

    if dry_run:
        print(i18n.t("setup.dry_run_notice"))
        return 0

    stage_desktop_recognizer_assets(home_dir=home)

    if sys.platform != "linux":
        print(
            f"Skipping systemd installation: systemd --user is not available on {sys.platform}."
        )
        _print_manual_scheduling_guidance(resolved_script)
        return 0

    generated = generate_autostart_units(
        home_dir=home,
        source_script=resolved_script,
        python_bin=python_bin,
        mount_unit=mount_unit,
    )

    systemctl_commands = [
        ["systemctl", "--user", "daemon-reload"],
        ["systemctl", "--user", "enable", "zotero-sync.service"],
        ["systemctl", "--user", "enable", "--now", "zotero-sync.timer"],
        ["systemctl", "--user", "enable", "--now", "zotero-sync-watch.service"],
    ]
    for idx, cmd in enumerate(systemctl_commands):
        try:
            res = subprocess.run(cmd, check=False)
        except FileNotFoundError:
            print(i18n.t("setup.skip_systemd_missing_systemctl"))
            _print_manual_scheduling_guidance(resolved_script)
            return 0
        if res.returncode != 0:
            stderr = (getattr(res, "stderr", "") or "").strip()
            if idx == 0 and _is_systemd_unavailable_stderr(stderr):
                print(i18n.t("setup.skip_systemd_unavailable"))
                _print_manual_scheduling_guidance(resolved_script)
                return 0
            print(i18n.t("setup.error.systemctl_failed", cmd=" ".join(cmd), code=res.returncode), file=sys.stderr)
            return res.returncode

    print()
    print(i18n.t("setup.completed"))
    print(i18n.t("setup.python_script", path=resolved_script))
    print(i18n.t("setup.launcher", path=generated["launcher"]))
    print(i18n.t("setup.config_file", path=env_file))
    print(i18n.t("setup.services_enabled"))
    return 0


def _normalize_cache_path(path: str) -> str:
    return os.path.abspath(path)


def load_hash_cache() -> dict[str, dict]:
    """Carrega o cache de hashes persistido em disco."""
    try:
        with open(CACHE_FILE, encoding="utf-8") as fh:
            payload = json.load(fh)
    except FileNotFoundError:
        return {}
    except Exception as exc:
        logging.warning("[CACHE] Failed to load cache: %s", exc)
        return {}

    if not isinstance(payload, dict):
        return {}

    version = payload.get("version")
    entries = payload.get("entries")
    if version != CACHE_VERSION or not isinstance(entries, dict):
        return {}
    return entries


def save_hash_cache(cache: dict[str, dict]) -> None:
    """Persiste o cache de hashes em disco de forma atômica."""
    global _HASH_CACHE_DIRTY
    tmp_path: str | None = None
    try:
        cache_dir = os.path.dirname(CACHE_FILE) or CACHE_DIR
        os.makedirs(cache_dir, exist_ok=True)
        payload = {
            "version": CACHE_VERSION,
            "updated": datetime.now(UTC).isoformat(),
            "entries": cache,
        }
        fd, tmp_path = tempfile.mkstemp(
            dir=cache_dir,
            prefix=f".{os.path.basename(CACHE_FILE)}.",
            suffix=".tmp",
        )
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, ensure_ascii=True, indent=2)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, CACHE_FILE)
        tmp_path = None
        if cache is HASH_CACHE:
            _HASH_CACHE_DIRTY = False
    except Exception as exc:
        logging.warning("[CACHE] Failed to save cache: %s", exc)
    finally:
        if tmp_path:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def ensure_hash_cache_loaded() -> dict[str, dict]:
    """Carrega HASH_CACHE do disco sob demanda e registra flush condicional no atexit."""
    global _HASH_CACHE_LOADED, _HASH_CACHE_ATEXIT_REGISTERED
    if HASH_CACHE is not _DEFAULT_HASH_CACHE:
        return HASH_CACHE
    if not _HASH_CACHE_LOADED:
        loaded = load_hash_cache()
        if loaded:
            for key, value in loaded.items():
                HASH_CACHE.setdefault(key, value)
        _HASH_CACHE_LOADED = True
    if not _HASH_CACHE_ATEXIT_REGISTERED:
        atexit.register(flush_hash_cache_if_dirty)
        _HASH_CACHE_ATEXIT_REGISTERED = True
    return HASH_CACHE


def _mark_hash_cache_dirty(cache: dict[str, dict]) -> None:
    """Marca o HASH_CACHE global como sujo quando modificado."""
    global _HASH_CACHE_DIRTY
    if cache is HASH_CACHE:
        _HASH_CACHE_DIRTY = True


def _ensure_loaded_before_global_mutation(cache: dict[str, dict]) -> None:
    """Carrega o cache do disco antes de mutar o HASH_CACHE global vazio e ainda não carregado."""
    if (
        cache is HASH_CACHE
        and HASH_CACHE is _DEFAULT_HASH_CACHE
        and not _HASH_CACHE_LOADED
        and not HASH_CACHE
    ):
        ensure_hash_cache_loaded()


def flush_hash_cache_if_dirty() -> bool:
    """Persiste HASH_CACHE em disco somente quando houve alterações."""
    if not _HASH_CACHE_DIRTY:
        return False
    save_hash_cache(HASH_CACHE)
    return not _HASH_CACHE_DIRTY


def hash_quarantine_expired(entry: dict, now: float | None = None) -> bool:
    """Uma entrada de quarentena sem carimbo (formato antigo) conta como vencida."""
    quarantined_at = entry.get("quarantined_at")
    if not quarantined_at:
        return True
    return ((now if now is not None else time.time()) - quarantined_at) >= HASH_QUARANTINE_TTL_HOURS * 3600


def get_cached_hash(path: str, cache: dict[str, dict], stat_result: os.stat_result | None = None) -> str | None:
    """Recupera um hash do cache se mtime e tamanho coincidirem."""
    abspath = _normalize_cache_path(path)
    entry = cache.get(abspath)
    if not entry:
        return None

    try:
        stat = stat_result or os.stat(abspath)
    except OSError:
        return None

    size = entry.get("size")
    cached_mtime_ns = entry.get("mtime_ns")
    cached_mtime = entry.get("mtime")

    if size is None:
        return None

    if cached_mtime_ns is not None:
        if getattr(stat, "st_mtime_ns", None) != cached_mtime_ns or stat.st_size != size:
            return None
    elif cached_mtime is not None:
        if abs(stat.st_mtime - cached_mtime) > 1e-6 or stat.st_size != size:
            return None
    else:
        return None

    cached = entry.get("hash")
    if cached == HASH_TIMEOUT_QUARANTINE_MARK and hash_quarantine_expired(entry):
        # Quarentena vencida: o arquivo volta a ser tentado. O contador de falhas acompanha a mesma
        # entrada (mesmo tamanho e data); se o arquivo mudar, a entrada inteira deixa de valer.
        return None
    return cached


def set_cached_hash(
    path: str,
    file_hash: str,
    cache: dict[str, dict],
    stat_result: os.stat_result | None = None,
    quarantined_at: float | None = None,
    timeout_count: int = 0,
) -> None:
    """Armazena no cache o hash calculado para um arquivo."""
    abspath = _normalize_cache_path(path)
    try:
        stat = stat_result or os.stat(abspath)
    except OSError:
        return

    entry = {
        "hash": file_hash,
        "size": stat.st_size,
    }
    if hasattr(stat, "st_mtime_ns"):
        entry["mtime_ns"] = stat.st_mtime_ns  # type: ignore[attr-defined]
    else:
        entry["mtime"] = stat.st_mtime
    if quarantined_at is not None:
        entry["quarantined_at"] = quarantined_at
    if timeout_count:
        entry["timeout_count"] = timeout_count
    _ensure_loaded_before_global_mutation(cache)
    if cache.get(abspath) != entry:
        cache[abspath] = entry
        _mark_hash_cache_dirty(cache)


def rename_cache_entry(cache: dict[str, dict], old_path: str, new_path: str) -> None:
    """Atualiza o cache quando um arquivo é renomeado."""
    old_abs = _normalize_cache_path(old_path)
    new_abs = _normalize_cache_path(new_path)
    if old_abs == new_abs:
        return
    _ensure_loaded_before_global_mutation(cache)
    entry = cache.pop(old_abs, None)
    if entry:
        cache[new_abs] = entry
        _mark_hash_cache_dirty(cache)


def remove_cache_entry(cache: dict[str, dict], path: str) -> None:
    """Remove uma entrada do cache quando um arquivo deixa de existir."""
    _ensure_loaded_before_global_mutation(cache)
    if cache.pop(_normalize_cache_path(path), None) is not None:
        _mark_hash_cache_dirty(cache)


def record_duplicate_action(entry: dict) -> bool:
    """Acrescenta uma linha JSON ao registro de auditoria de duplicatas."""
    record = {"timestamp": datetime.now(UTC).isoformat(), **entry}
    try:
        os.makedirs(os.path.dirname(DUPLICATE_ACTIONS_LOG), exist_ok=True)
        with open(DUPLICATE_ACTIONS_LOG, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")
        return True
    except OSError as exc:
        logging.warning("[QUARANTINE] Could not write audit record: %s", exc)
        return False


def quarantine_file(
    path: str,
    *,
    action: str,
    reason: str,
    kept_path: str | None = None,
    file_hash: str | None = None,
) -> str | None:
    """Move um arquivo para a quarentena local, verificando o conteúdo antes de remover o original.

    Retorna o caminho na quarentena. Retorna None quando qualquer etapa falha; nesse
    caso o original permanece intacto e nenhuma cópia parcial fica na quarentena.
    """
    quarantine_path: str | None = None
    try:
        original_hash = file_hash or compute_sha256(path)
        if not original_hash:
            logging.warning("[QUARANTINE] Missing hash for '%s'; keeping file.", path)
            return None
        day_dir = os.path.join(QUARANTINE_DIR, datetime.now().strftime("%Y-%m-%d"))
        os.makedirs(day_dir, exist_ok=True)
        base_name = f"{original_hash[:12]}_{os.path.basename(path)}"
        quarantine_path = os.path.join(day_dir, base_name)
        counter = 1
        while os.path.exists(quarantine_path):
            stem, ext = os.path.splitext(base_name)
            quarantine_path = os.path.join(day_dir, f"{stem} ({counter}){ext}")
            counter += 1
        shutil.copy2(path, quarantine_path)
        if compute_sha256(quarantine_path, cache={}) != original_hash:
            raise OSError("quarantine copy does not match original hash")
        os.remove(path)
    except OSError as exc:
        logging.warning("[QUARANTINE] Failed to quarantine '%s'; keeping original: %s", path, exc)
        if quarantine_path and os.path.exists(quarantine_path):
            try:
                os.remove(quarantine_path)
            except OSError as cleanup_exc:
                logging.warning("[QUARANTINE] Partial copy '%s' not removed: %s", quarantine_path, cleanup_exc)
        return None

    record_duplicate_action({
        "action": action,
        "reason": reason,
        "path": path,
        "kept_path": kept_path,
        "sha256": original_hash,
        "quarantine_path": quarantine_path,
    })
    logging.info("[QUARANTINE] '%s' moved to '%s' (%s).", path, quarantine_path, reason)
    return quarantine_path


def purge_quarantine(retention_days: int = QUARANTINE_RETENTION_DAYS, today: datetime | None = None) -> int:
    """Remove da quarentena apenas pastas YYYY-MM-DD mais antigas que a retenção."""
    if not os.path.isdir(QUARANTINE_DIR):
        return 0
    cutoff = (today or datetime.now()).date() - timedelta(days=retention_days)
    purged = 0
    for name in os.listdir(QUARANTINE_DIR):
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", name):
            continue
        try:
            day = datetime.strptime(name, "%Y-%m-%d").date()
        except ValueError:
            continue
        day_path = os.path.join(QUARANTINE_DIR, name)
        if day >= cutoff or os.path.islink(day_path) or not os.path.isdir(day_path):
            continue
        try:
            shutil.rmtree(day_path)
            purged += 1
        except OSError as exc:
            logging.warning("[QUARANTINE] Could not expire '%s': %s", day_path, exc)
    return purged


def delete_redundant_webdav_duplicate(
    redundant_path: str,
    canonical_path: str,
    canonical_hash: str | None = None,
    ) -> bool:
    """Remove um duplicado redundante no drive quando o canônico já existe.

    Só remove automaticamente quando os dois arquivos têm o mesmo hash. Isso permite
    consolidar colisões de nome no caso 3 sem sobrescrever conteúdo diferente.
    """
    if not redundant_path or not canonical_path or redundant_path == canonical_path:
        return False
    if not os.path.exists(redundant_path) or not os.path.exists(canonical_path):
        return False

    keep_hash = canonical_hash or compute_sha256(canonical_path)
    redundant_hash = compute_sha256(redundant_path)
    if not keep_hash or not redundant_hash:
        logging.warning(
            "[RENAME] Could not validate hashes to consolidate '%s' and '%s'.",
            redundant_path,
            canonical_path,
        )
        return False
    if keep_hash != redundant_hash:
        logging.warning(
            "[RENAME] Filename collision between '%s' and '%s' with different content. Manual review required.",
            redundant_path,
            canonical_path,
        )
        return False

    try:
        if not quarantine_file(
            redundant_path,
            action="redundant_drive_duplicate",
            reason="same_hash_as_canonical",
            kept_path=canonical_path,
            file_hash=redundant_hash,
        ):
            return False
        remove_cache_entry(HASH_CACHE, redundant_path)
        logging.info(
            "[RENAME] Redundant duplicate removed from drive: '%s'. Canonical preserved: '%s'.",
            redundant_path,
            canonical_path,
        )
        return True
    except OSError as exc:
        logging.warning(
            "[RENAME] Failed to remove redundant duplicate '%s': %s",
            redundant_path,
            exc,
        )
        return False



def relocate_drive_file(
    current_path: str,
    desired_path: str,
    file_hash: str | None,
    stats: dict,
) -> str:
    """Move ou renomeia arquivo no drive criando subpastas quando necessário."""
    if not current_path or not desired_path:
        return current_path
    current_abs = resolve_confined_path(TARGET_FOLDER, current_path)
    if not current_abs:
        logging.warning(
            "[PATH] Source outside TARGET_FOLDER rejected in relocate_drive_file: '%s'",
            current_path,
        )
        return current_path
    desired_abs = resolve_confined_path(TARGET_FOLDER, desired_path)
    if not desired_abs:
        logging.warning(
            "[PATH] Destination outside TARGET_FOLDER rejected in relocate_drive_file: '%s'",
            desired_path,
        )
        return current_path
    if current_abs == desired_abs:
        return current_path

    try:
        os.makedirs(os.path.dirname(desired_abs), exist_ok=True)
    except OSError as exc:
        logging.warning(
            "[RENAME] Could not create destination folder '%s': %s",
            os.path.dirname(desired_abs),
            exc,
        )
        return current_path

    if os.path.exists(desired_abs):
        if delete_redundant_webdav_duplicate(current_abs, desired_abs, canonical_hash=file_hash):
            stats['pruned_drive_duplicates'] += 1
            return desired_abs
        return current_path

    try:
        os.rename(current_abs, desired_abs)
        rename_cache_entry(HASH_CACHE, current_abs, desired_abs)
        stats['renamed_webdav'] += 1
        logging.info("[RENAME] Drive file relocated: '%s' -> '%s'.", current_abs, desired_abs)
        return desired_abs
    except OSError as exc:
        logging.warning("[RENAME] Failed to move '%s' to '%s': %s", current_abs, desired_abs, exc)
        return current_path


def _relocate_drive_file_if_needed(
    file_path: str,
    relative_drive_path: str,
    desired_relpath: str,
    file_hash: str | None,
    stats: dict,
    zotero_key: str,
    *,
    drive_scan: DriveScan | None = None,
) -> str:
    """Realoca um arquivo no drive dentro de TARGET_FOLDER quando o caminho relativo difere do desejado."""
    if relative_drive_path == desired_relpath:
        return file_path
    desired_drive_path = resolve_confined_path(TARGET_FOLDER, desired_relpath)
    if desired_drive_path:
        relocated_path = relocate_drive_file(file_path, desired_drive_path, file_hash, stats)
        if relocated_path != file_path:
            if drive_scan is not None:
                drive_scan.invalidate()
            return relocated_path
        return file_path
    logging.warning(
        "[PATH] Drive destination path outside allowed boundary rejected: key=%s relpath=%r",
        zotero_key,
        desired_relpath,
    )
    return file_path


def previous_timeout_attempts(cache: dict[str, dict] | None, abspath: str, stat: os.stat_result) -> int:
    """Quantas vezes este mesmo arquivo já estourou o tempo de leitura (0 se mudou ou nunca falhou).

    O histórico só vale para o mesmo tamanho e a mesma data: um arquivo alterado recomeça do zero.
    """
    entry = (cache or {}).get(abspath) or {}
    same_file = (
        entry.get("size") == stat.st_size
        and entry.get("mtime_ns") == getattr(stat, "st_mtime_ns", None)
    )
    return int(entry.get("timeout_count", 0) or 0) if same_file else 0


def hash_timeout_for_size(size_bytes: int, prior_attempts: int = 0) -> int:
    """Limite de leitura para o hash de um arquivo: cresce com o tamanho e com as falhas anteriores.

    Um limite fixo de 30 s derrubava PDFs de 30 a 330 MB lidos pelo rclone (cerca de 1 a 2 MB/s
    na primeira leitura, instantânea nas seguintes pelo cache do mount). Cada falha anterior do
    mesmo arquivo dobra o limite, até o teto, porque repetir a mesma espera só repete a falha: um
    PDF de 27 MB estourou 10 vezes seguidas em 37 s enquanto o mount, ocupado durante o sync, o
    lia em mais que isso. Depois de HASH_TIMEOUT_BREAKER estouros no mesmo sync o mount
    provavelmente está ruim, e o limite volta ao básico para não travar a rodada.
    """
    base = HASH_READ_TIMEOUT_SECONDS
    if base <= 0 or _HASH_RUN_STATE["timeouts"] >= HASH_TIMEOUT_BREAKER:
        return base
    needed = -(-int(size_bytes) // HASH_MIN_THROUGHPUT_BYTES_PER_SECOND)
    scaled = max(base, needed) * (2 ** min(max(prior_attempts, 0), 6))
    return min(scaled, max(base, HASH_TIMEOUT_MAX_SECONDS))


def compute_sha256(
    path: str,
    cache: dict[str, dict] | None = None,
    timeout_seconds: int | None = None,
    stat_result: os.stat_result | None = None,
) -> str | None:
    """Calcula o hash SHA-256 do arquivo fornecido com suporte a cache e timeout."""
    cache_ref = cache if cache is not None else ensure_hash_cache_loaded()
    abspath = _normalize_cache_path(path)
    if stat_result is not None:
        stat = stat_result
    else:
        try:
            stat = os.stat(abspath)
        except OSError as exc:
            logging.warning("[HASH] Could not access '%s': %s", path, exc)
            return None

    if cache_ref is not None:
        cached = get_cached_hash(abspath, cache_ref, stat)
        if cached == HASH_TIMEOUT_QUARANTINE_MARK:
            log_event("ZSW-HASH-002", "File skipped (recent timeout quarantine): '%s'.", path, subject=path)
            return None
        if cached:
            logging.debug("[HASH] Cache hit for '%s'.", path)
            return cached

    prior_attempts = previous_timeout_attempts(cache_ref, abspath, stat)
    effective_timeout = (
        hash_timeout_for_size(stat.st_size, prior_attempts) if timeout_seconds is None else timeout_seconds
    )
    size_mb = stat.st_size / (1024 * 1024)
    logging.info(
        "[HASH] Computing SHA-256 for '%s' (%.1f MiB, timeout=%ss).",
        path,
        size_mb,
        effective_timeout if effective_timeout else "sem",
    )

    alarm_enabled = False
    previous_handler = None

    def raise_hash_timeout(signum, frame):
        raise TimeoutError(f"timeout computing hash for {path}")

    try:
        if effective_timeout and effective_timeout > 0:
            try:
                previous_handler = signal.getsignal(signal.SIGALRM)
                signal.signal(signal.SIGALRM, raise_hash_timeout)
                signal.alarm(effective_timeout)
                alarm_enabled = True
            except ValueError:
                logging.debug("[HASH] SIGALRM timeout unavailable in this context.")

        started_at = time.monotonic()
        hasher = hashlib.sha256()
        with open(abspath, "rb") as handle:
            for chunk in iter(lambda: handle.read(65536), b""):
                hasher.update(chunk)
        file_hash = hasher.hexdigest()
        elapsed = time.monotonic() - started_at
        logging.info("[HASH] SHA-256 completed for '%s' in %.1fs.", path, elapsed)
    except TimeoutError:
        _HASH_RUN_STATE["timeouts"] += 1
        timeout_count = previous_timeout_attempts(cache_ref, abspath, stat) + 1
        # A primeira falha de um arquivo é pendência (pode ser um tropeço do mount, e a quarentena
        # já agenda a nova tentativa). Reincidir com o mesmo conteúdo é erro: o arquivo não lê.
        log_event(
            "ZSW-HASH-001",
            "Timeout after %ss computing SHA-256 for '%s' (%.1f MiB), attempt %d. Quarantined for %dh; subsequent retry will use a higher timeout.",
            effective_timeout,
            path,
            size_mb,
            timeout_count,
            HASH_QUARANTINE_TTL_HOURS,
            subject=path,
            severity="error" if timeout_count >= HASH_TIMEOUT_ERROR_AFTER else "pending",
            attempts=timeout_count,
        )
        if cache_ref is not None:
            set_cached_hash(
                abspath, HASH_TIMEOUT_QUARANTINE_MARK, cache_ref, stat,
                quarantined_at=time.time(), timeout_count=timeout_count,
            )
        return None
    except OSError as exc:
        log_event("ZSW-HASH-003", "Could not compute hash for '%s': %s", path, exc, subject=path)
        return None
    finally:
        if alarm_enabled:
            signal.alarm(0)
            signal.signal(signal.SIGALRM, previous_handler)

    if cache_ref is not None:
        set_cached_hash(abspath, file_hash, cache_ref, stat)
    return file_hash


def _resolve_direct_local_pdf(
    resolved_local_copy_dir: str,
    zotero_key: str | None,
    expected_filename: str | None,
) -> tuple[str | None, os.stat_result | None]:
    """Verifica diretamente LOCAL_COPY_DIR/<zotero_key>/<expected_filename> via os.lstat.

    Retorna (caminho, stat_result) apenas quando tanto o diretório da chave quanto o PDF
    esperado são entradas regulares (não symlinks) sob resolved_local_copy_dir. Em qualquer
    miss, symlink ou entrada inválida retorna (None, None) para o chamador cair no fallback.
    """
    if (
        not resolved_local_copy_dir
        or not is_safe_zotero_key(zotero_key)
        or not is_safe_storage_filename(expected_filename)
        or not expected_filename.lower().endswith(".pdf")
    ):
        return None, None
    key_dir = os.path.join(resolved_local_copy_dir, zotero_key)
    try:
        dir_stat = os.lstat(key_dir)
    except OSError:
        return None, None
    if not stat.S_ISDIR(dir_stat.st_mode):
        return None, None
    candidate = os.path.join(key_dir, expected_filename)
    try:
        file_stat = os.lstat(candidate)
    except OSError:
        return None, None
    if not stat.S_ISREG(file_stat.st_mode):
        return None, None
    return candidate, file_stat


def get_latest_pdf_path(directory: str) -> str | None:
    """Retorna o PDF mais recente dentro de um diretório."""
    if not directory:
        return None
    try:
        resolved_dir = str(Path(directory).expanduser().resolve())
        if not os.path.isdir(resolved_dir):
            return None
        candidates: list[tuple[str, os.DirEntry[str] | None]] = []
        with os.scandir(resolved_dir) as it:
            for entry in it:
                name = entry.name
                if not name.lower().endswith('.pdf'):
                    continue
                if entry.is_symlink():
                    confined = resolve_confined_path(resolved_dir, name)
                    if confined and os.path.isfile(confined):
                        candidates.append((confined, None))
                elif entry.is_file(follow_symlinks=False):
                    candidates.append((entry.path, entry))
    except (OSError, ValueError, RuntimeError) as exc:
        logging.warning("[HASH] Failed to list '%s': %s", directory, exc)
        return None

    if not candidates:
        return None
    if len(candidates) == 1:
        return candidates[0][0]

    def _candidate_mtime(item: tuple[str, os.DirEntry[str] | None]) -> float:
        path, entry = item
        if entry is not None:
            try:
                return entry.stat(follow_symlinks=False).st_mtime
            except OSError:
                pass
        try:
            return os.path.getmtime(path)
        except OSError:
            return 0.0

    candidates.sort(key=_candidate_mtime, reverse=True)
    return candidates[0][0]


def build_local_storage_index(existing_filenames: dict[str, dict]) -> tuple[dict[str, list[dict]], dict[str, str]]:
    """Indexa por hash a cópia local do Zotero em ~/Zotero/storage.

    O storage local funciona como espelho operacional dos anexos já conhecidos pelo
    Zotero. Quando a API conhece um item, mas o PDF local sumiu, o script tenta
    reconstruir essa cópia. Quando drive e Zotero têm o mesmo conteúdo com nomes
    diferentes, o storage local permite comparar mtime e decidir qual lado deve ceder.
    """
    hash_index: dict[str, list[dict]] = {}
    key_to_path: dict[str, str] = {}
    seen_keys: set[str] = set()

    for info in existing_filenames.values():
        key = info.get('key')
        if not key or key in seen_keys:
            continue
        seen_keys.add(key)

        local_dir = resolve_local_storage_key_dir(key)
        if not local_dir or not os.path.isdir(local_dir):
            continue
        local_file = get_latest_pdf_path(local_dir)
        if not local_file:
            continue
        file_hash = compute_sha256(local_file)
        if not file_hash:
            continue

        entry = {
            'key': key,
            'path': local_file,
            'filename': os.path.basename(local_file),
            'info': info,
        }
        hash_index.setdefault(file_hash, []).append(entry)
        key_to_path[key] = local_file

    return hash_index, key_to_path

def build_unindexed_local_storage_hashes(
    indexed_paths: dict[str, str],
    *,
    max_age_seconds: float | None = LOCAL_UNINDEXED_RECENT_WINDOW_SECONDS,
) -> set[str]:
    """Localiza anexos recém-importados que ainda não chegaram à API do Zotero."""
    hashes: set[str] = set()
    if not os.path.isdir(LOCAL_COPY_DIR):
        return hashes

    now_ts = time.time()
    indexed: set[str] | None = None
    for entry in os.scandir(LOCAL_COPY_DIR):
        if not entry.is_dir():
            continue
        if entry.name in indexed_paths:
            continue
        local_file = get_latest_pdf_path(entry.path)
        if not local_file:
            continue
        if max_age_seconds is not None:
            try:
                if now_ts - os.path.getmtime(local_file) > max_age_seconds:
                    continue
            except OSError:
                continue
        if indexed is None:
            indexed = {os.path.realpath(path) for path in indexed_paths.values()}
        if os.path.realpath(local_file) in indexed:
            continue
        file_hash = compute_sha256(local_file)
        if file_hash:
            hashes.add(file_hash)
    return hashes


def _prepare_fallback_parent_title_update(
    parent_item: dict | None,
    webdav_name: str,
) -> tuple[str, dict, str, str] | None:
    """Prepare a fallback parent title update from a Drive filename, or None if ineligible/unchanged."""
    if not parent_item or not webdav_name:
        return None
    parent_data = dict(parent_item.get("data", parent_item))
    if parent_item.get("deleted") or parent_data.get("deleted"):
        return None
    if not is_rerecognizable_fallback_parent(parent_item):
        return None
    new_stem = Path(canonical_duplicate_filename(os.path.basename(webdav_name))).stem.strip()
    if not new_stem or not is_meaningful_original_title(new_stem):
        return None
    cur_title = str(parent_data.get("title") or "").strip()
    if normalize_title_for_header_check(new_stem) == normalize_title_for_header_check(cur_title):
        return None
    parent_key = str(parent_item.get("key") or parent_data.get("key") or "").strip()
    if not parent_key:
        return None
    parent_data["title"] = new_stem
    return parent_key, parent_data, cur_title, new_stem


def _update_fallback_parent_title_from_drive_rename(
    zot: zotero.Zotero | None,
    parent_item: dict | None,
    webdav_name: str,
) -> bool:
    """Propagate a newer/non-copy Drive filename to a bare fallback document parent title."""
    if not zot:
        return False
    prepared = _prepare_fallback_parent_title_update(parent_item, webdav_name)
    if prepared is None:
        return False
    parent_key, parent_data, cur_title, new_stem = prepared
    try:
        zot.update_item(sanitize_zotero_update_payload(parent_data))
        parent_item["data"] = parent_data
        logging.info(
            "[CASE 3] Fallback item %s title updated from drive rename: '%s' -> '%s'.",
            parent_key,
            cur_title,
            new_stem,
        )
        return True
    except Exception as exc:
        logging.warning(
            "[CASE 3] Failed to update fallback item %s title: %s",
            parent_key,
            exc,
        )
        return False


def enforce_drive_canonical_name(
    file_path: str,
    desired_name: str,
    file_hash: str,
    stats: dict,
) -> str:
    """Renomeia ou remove uma cópia redundante no drive preservando o nome canônico."""
    if not file_path or not desired_name:
        return file_path
    dest_path = os.path.join(os.path.dirname(file_path), desired_name)
    return relocate_drive_file(file_path, dest_path, file_hash, stats)


def _canonicalize_caso3_drive_file(
    file_path: str,
    file_name: str,
    desired_name: str,
    file_hash: str,
    stats: dict,
    log_message: str | None = None,
    *,
    drive_scan: DriveScan | None = None,
) -> tuple[str, str]:
    """Aplica o nome canônico no drive no CASO 3 e retorna o par (file_path, file_name)."""
    new_path = enforce_drive_canonical_name(file_path, desired_name, file_hash, stats)
    if new_path != file_path:
        file_path = new_path
        file_name = os.path.basename(new_path)
        if drive_scan is not None:
            drive_scan.invalidate()
        if log_message:
            logging.info(log_message, desired_name)
    return file_path, file_name



def register_local_hash(
    hash_index: dict[str, list[dict]],
    key_to_path: dict[str, str],
    key: str,
    file_path: str,
    info: dict,
) -> None:
    """Atualiza o índice de hashes com uma nova cópia local."""
    if not key or not file_path or not os.path.exists(file_path):
        return
    file_hash = compute_sha256(file_path)
    if not file_hash:
        return
    entry = {
        'key': key,
        'path': file_path,
        'filename': os.path.basename(file_path),
        'info': info,
    }
    bucket = hash_index.setdefault(file_hash, [])
    if not any(existing['key'] == key for existing in bucket):
        bucket.append(entry)
    key_to_path[key] = file_path


def _has_item_data(item: dict | None) -> bool:
    """Retorna True quando item já possui um dicionário 'data' não vazio."""
    return isinstance(item, dict) and isinstance(item.get('data'), dict) and bool(item['data'])


def _prepare_attachment_filename_update(
    zotero_item: dict,
    key: str,
    new_filename: str,
    linked_path: str | None = None,
) -> dict | bool | None:
    """Prepara item_data com os novos campos de nome/título/caminho, None se já igual, ou False se inválido."""
    item_data = dict(zotero_item.get('data') or zotero_item)
    current_name = os.path.basename(get_filename_from_item({'data': item_data}))
    current_title = item_data.get('title')
    if item_data.get('linkMode') == 'linked_file':
        if linked_path is not None:
            resolved_linked_path = resolve_confined_path(TARGET_FOLDER, linked_path)
        else:
            raw_existing_path = str(item_data.get('path') or '').strip()
            current_path = get_attachment_file_path({'data': item_data, 'key': key})
            if raw_existing_path and not current_path:
                logging.warning(
                    "[RENAME] Rejected linked_file %s update with external path '%s'.",
                    key,
                    raw_existing_path,
                )
                return False
            if current_path:
                resolved_linked_path = resolve_confined_path(
                    TARGET_FOLDER, os.path.dirname(current_path), new_filename
                )
            else:
                resolved_linked_path = resolve_confined_path(TARGET_FOLDER, new_filename)
        if not resolved_linked_path:
            logging.warning(
                "[RENAME] Rejected linked_file path outside TARGET_FOLDER for attachment %s.",
                key,
            )
            return False
        if (
            current_name == new_filename
            and current_title == new_filename
            and os.path.abspath(item_data.get('path') or "") == resolved_linked_path
        ):
            return None
        item_data.pop('filename', None)
        item_data['title'] = new_filename
        item_data['path'] = resolved_linked_path
    else:
        if current_name == new_filename and current_title == new_filename:
            return None
        item_data['filename'] = new_filename
        item_data['title'] = new_filename
        if item_data.get('path', '').startswith('storage:'):
            item_data['path'] = f"storage:{new_filename}"
    return item_data


def _is_zotero_precondition_failed(exc: BaseException) -> bool:
    """Identifica conflito de concorrência otimista (HTTP 412 / PreConditionFailedError)."""
    _zotero_errors = globals().get("zotero_errors")
    if _zotero_errors is None:
        try:
            from pyzotero import zotero_errors as _zotero_errors
        except ModuleNotFoundError:
            _zotero_errors = None
    if _zotero_errors is not None and isinstance(exc, _zotero_errors.PreConditionFailedError):
        return True
    if getattr(exc, 'status_code', None) == 412:
        return True
    response = getattr(exc, 'response', None)
    if getattr(response, 'status_code', None) == 412:
        return True
    if exc.__class__.__name__ == 'PreConditionFailedError':
        return True
    msg = str(exc).lower()
    return bool(re.search(r'\b412\b', msg)) and any(
        token in msg for token in ('precondition', 'http 412', 'code: 412', 'version')
    )


def _extract_last_modified_version(zot: object) -> int | None:
    """Extrai o cabeçalho inteiro Last-Modified-Version de zot.request, quando disponível."""
    request = getattr(zot, 'request', None)
    headers = getattr(request, 'headers', None)
    if not headers or not hasattr(headers, 'get'):
        return None
    raw_version = headers.get('Last-Modified-Version')
    if raw_version is None:
        raw_version = headers.get('last-modified-version')
    if raw_version is None and hasattr(headers, 'items'):
        for header_name, header_value in headers.items():
            if isinstance(header_name, str) and header_name.lower() == 'last-modified-version':
                raw_version = header_value
                break
    if isinstance(raw_version, bool) or not isinstance(raw_version, (int, str)):
        return None
    try:
        return int(raw_version)
    except (TypeError, ValueError):
        return None


def _shallow_copy_attachment_item(item: dict | None) -> dict | None:
    """Devolve uma cópia rasa do anexo e de seu dicionário `data` para isolar mutações do snapshot."""
    if item is None:
        return None
    copied = dict(item)
    data = item.get('data')
    if isinstance(data, dict):
        copied['data'] = dict(data)
    return copied


def _copy_item_with_updated_data(
    base_item: dict,
    updated_data: dict,
    new_version: int | None = None,
) -> dict:
    """Cria cópia rasa do item Zotero com `data` e `version` atualizados sem mutar o original."""
    copied = dict(base_item)
    data_copy = dict(updated_data)
    if isinstance(data_copy.get("collections"), list):
        data_copy["collections"] = list(data_copy["collections"])
    if new_version is not None:
        data_copy["version"] = new_version
        if "version" in copied:
            copied["version"] = new_version
    copied["data"] = data_copy
    return copied


def _apply_standalone_attachment_updates(
    attachments: list[dict],
    attachment_map: dict[str, dict],
    updated_items: dict[str, dict],
) -> list[dict]:
    """Revincula anexos avulsos atualizados via copy-on-write sem mutar a lista memoizada."""
    if not updated_items:
        return attachments
    attachment_map.update(updated_items)
    return [
        updated_items.get(att.get('key') or (att.get('data') or {}).get('key'), att)
        for att in attachments
    ]


def _sync_in_memory_attachment_item(
    item: dict | None,
    applied_data: dict,
    new_version: int | None = None,
) -> None:
    """Sincroniza campos atualizados no dicionário em memória do chamador."""
    if item is None:
        return
    if _LIBRARY_CACHE is not None and _LIBRARY_CACHE.items.get(item.get('key')) is item:
        return
    target_data = item.setdefault('data', {})
    if 'filename' in applied_data:
        target_data['filename'] = applied_data['filename']
    else:
        target_data.pop('filename', None)
    target_data['title'] = applied_data.get('title')
    if 'path' in applied_data:
        target_data['path'] = applied_data['path']
    if new_version is not None:
        item['version'] = new_version
        target_data['version'] = new_version
    elif 'version' in applied_data:
        target_data['version'] = applied_data['version']
        if 'version' in item:
            item['version'] = applied_data['version']


def update_zotero_attachment_filename(
    zot: zotero.Zotero,
    key: str,
    new_filename: str,
    item: dict | None = None,
    linked_path: str | None = None,
) -> bool:
    """Atualiza title/filename do anexo no Zotero."""
    if not key or not is_safe_storage_filename(new_filename):
        return False
    try:
        used_passed_item = _has_item_data(item)
        zotero_item = item if used_passed_item else zot.item(key)
        item_data = _prepare_attachment_filename_update(
            zotero_item,
            key,
            new_filename,
            linked_path=linked_path,
        )
        if not isinstance(item_data, dict):
            return False

        try:
            result = zot.update_item(sanitize_zotero_update_payload(item_data))
        except Exception as exc:
            if not (used_passed_item and _is_zotero_precondition_failed(exc)):
                raise
            logging.info(
                "[RENAME] Version conflict (HTTP 412) updating attachment %s; reloading item and retrying.",
                key,
            )
            fresh_item = zot.item(key)
            if not _has_item_data(fresh_item):
                logging.warning("[RENAME] Reload of attachment %s after HTTP 412 returned invalid data.", key)
                return False
            retry_data = _prepare_attachment_filename_update(
                fresh_item,
                key,
                new_filename,
                linked_path=linked_path,
            )
            if retry_data is False:
                return False
            if retry_data is None:
                fresh_data = fresh_item.get('data') or {}
                fresh_version = fresh_item.get('version', fresh_data.get('version'))
                _sync_in_memory_attachment_item(item, fresh_data, new_version=fresh_version)
                logging.info("[RENAME] Attachment %s was already updated to '%s' in Zotero.", key, new_filename)
                return True
            item_data = retry_data
            result = zot.update_item(sanitize_zotero_update_payload(item_data))

        if result is False:
            logging.warning("[RENAME] Zotero did not confirm update of attachment %s.", key)
            return False

        new_version = _extract_last_modified_version(zot)
        _sync_in_memory_attachment_item(item, item_data, new_version=new_version)
        logging.info("[RENAME] Attachment %s updated to '%s'.", key, new_filename)
        return True
    except Exception as exc:
        logging.warning("[RENAME] Failed to update metadata for attachment %s: %s", key, exc)
        return False


def _rename_confined_attachment_file(
    zot: zotero.Zotero,
    key: str,
    current_path: str,
    new_filename: str,
    item: dict | None = None,
    *,
    root_dir: str,
    pass_linked_path: bool,
    root_label: str,
    attachment_label: str,
) -> str:
    """Executa o fluxo confinado de renomeio, atualização no Zotero e rollback."""
    confined_current = resolve_confined_path(root_dir, current_path)
    if not confined_current:
        logging.warning(
            "[RENAME] Rejected rename of %s %s outside %s: '%s'.",
            attachment_label,
            key,
            root_label,
            current_path,
        )
        return current_path
    if not os.path.exists(confined_current):
        return current_path

    current_name = os.path.basename(confined_current)
    if not _has_item_data(item):
        try:
            item = zot.item(key)
        except Exception as exc:
            logging.warning("[RENAME] Failed to fetch %s %s: %s", attachment_label, key, exc)
            return current_path

    if current_name == new_filename:
        if pass_linked_path:
            update_zotero_attachment_filename(zot, key, new_filename, item, linked_path=confined_current)
        else:
            update_zotero_attachment_filename(zot, key, new_filename, item)
        return confined_current

    dest_path = resolve_confined_path(root_dir, os.path.dirname(confined_current), new_filename)
    if not dest_path:
        logging.warning(
            "[RENAME] Rejected destination for %s %s outside %s: '%s'.",
            attachment_label,
            key,
            root_label,
            new_filename,
        )
        return current_path
    if os.path.exists(dest_path):
        logging.warning(
            "[RENAME] '%s' already exists when renaming %s %s. Kept name '%s'.",
            dest_path,
            attachment_label,
            key,
            current_name,
        )
        return current_path

    try:
        os.rename(confined_current, dest_path)
    except OSError as exc:
        logging.warning(
            "[RENAME] Could not rename %s '%s' to '%s': %s",
            attachment_label,
            current_name,
            new_filename,
            exc,
        )
        return current_path

    rename_cache_entry(HASH_CACHE, confined_current, dest_path)
    updated = (
        update_zotero_attachment_filename(zot, key, new_filename, item, linked_path=dest_path)
        if pass_linked_path
        else update_zotero_attachment_filename(zot, key, new_filename, item)
    )
    if not updated:
        os.rename(dest_path, confined_current)
        rename_cache_entry(HASH_CACHE, dest_path, confined_current)
        logging.warning(
            "[RENAME] Reverted rename of %s %s because Zotero did not confirm '%s'.",
            attachment_label,
            key,
            new_filename,
        )
        return current_path
    return dest_path


def rename_local_attachment(
    zot: zotero.Zotero,
    key: str,
    current_path: str,
    new_filename: str,
    item: dict | None = None,
) -> str:
    """Renomeia o anexo local do Zotero e atualiza metadados via API."""
    if not is_safe_zotero_key(key) or not current_path or not is_safe_storage_filename(new_filename):
        return current_path

    key_dir = resolve_local_storage_key_dir(key)
    if not key_dir:
        return current_path

    return _rename_confined_attachment_file(
        zot,
        key,
        current_path,
        new_filename,
        item=item,
        root_dir=key_dir,
        pass_linked_path=False,
        root_label=f"LOCAL_COPY_DIR/{key}",
        attachment_label="anexo local",
    )


def _rename_caso3_local_attachment(
    zot: zotero.Zotero,
    canonical_key: str,
    canonical_path: str,
    target_name: str,
    entry: dict,
    key_to_path: dict[str, str],
    stats: dict,
    *,
    item: dict | None = None,
    entry_info: dict | None = None,
    update_entry_info: bool = False,
    log_message: str | None = None,
) -> str:
    """Renomeia o anexo local no CASO 3 e atualiza metadados locais e estatísticas."""
    updated_path = rename_local_attachment(
        zot,
        canonical_key,
        canonical_path,
        target_name,
        item=item,
    )
    if updated_path != canonical_path:
        entry['path'] = updated_path
        entry['filename'] = target_name
        key_to_path[canonical_key] = updated_path
        if update_entry_info and entry_info is not None:
            entry_info['original'] = target_name
            entry_info['dateModified'] = datetime.now(UTC).isoformat().replace('+00:00', 'Z')
        stats['renamed_local'] += 1
        if log_message:
            logging.info(log_message, target_name)
    return updated_path


def _apply_caso3_zotero_preferred_name(
    zot: zotero.Zotero,
    canonical_key: str,
    canonical_path: str,
    local_copy_name: str,
    zotero_name: str,
    entry: dict,
    key_to_path: dict[str, str],
    file_path: str,
    file_name: str,
    file_hash: str,
    stats: dict,
    drive_log_message: str,
    *,
    item: dict | None = None,
    drive_scan: DriveScan | None = None,
    snapshot_dirty: bool = False,
) -> tuple[str, str, bool]:
    """Aplica o nome preferencial do Zotero no anexo local (se necessário) e no drive no CASO 3."""
    if local_copy_name != zotero_name:
        updated_path = _rename_caso3_local_attachment(
            zot,
            canonical_key,
            canonical_path,
            zotero_name,
            entry,
            key_to_path,
            stats,
            item=item,
        )
        if updated_path != canonical_path:
            snapshot_dirty = True

    file_path, file_name = _canonicalize_caso3_drive_file(
        file_path,
        file_name,
        zotero_name,
        file_hash,
        stats,
        drive_log_message,
        drive_scan=drive_scan,
    )
    return file_path, file_name, snapshot_dirty


def rename_linked_attachment_file(
    zot: zotero.Zotero,
    key: str,
    current_path: str,
    new_filename: str,
    item: dict | None = None,
) -> str:
    """Renomeia o arquivo real de um linked_file e atualiza o Zotero."""
    if not key or not current_path or not is_safe_storage_filename(new_filename):
        return current_path

    return _rename_confined_attachment_file(
        zot,
        key,
        current_path,
        new_filename,
        item=item,
        root_dir=TARGET_FOLDER,
        pass_linked_path=True,
        root_label="TARGET_FOLDER",
        attachment_label="linked_file",
    )


def resolve_zotero_profile_dir() -> Path | None:
    """Resolve o profile ativo do Zotero Desktop."""
    profiles_ini = ZOTERO_PROFILE_ROOT / "profiles.ini"
    if not profiles_ini.is_file():
        return None

    parser = configparser.RawConfigParser()
    try:
        parser.read(profiles_ini, encoding="utf-8")
    except OSError:
        return None

    fallback = None
    for section in parser.sections():
        if not section.startswith("Profile"):
            continue
        raw_path = parser.get(section, "Path", fallback="").strip()
        if not raw_path:
            continue
        profile_path = Path(raw_path)
        if parser.get(section, "IsRelative", fallback="1") != "0":
            profile_path = ZOTERO_PROFILE_ROOT / profile_path
        if fallback is None:
            fallback = profile_path
        if parser.get(section, "Default", fallback="0") == "1":
            return profile_path
    return fallback



def build_desktop_recognizer_xpi() -> bytes:
    """Package the local Zotero Desktop recognizer plugin deterministically."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for relative in (
            "manifest.json",
            "bootstrap.js",
            "locales/en.json",
            "locales/pt-BR.json",
        ):
            source = ZOTERO_DESKTOP_RECOGNIZER_PLUGIN_DIR / relative
            zinfo = zipfile.ZipInfo(relative, (2026, 1, 1, 0, 0, 0))
            archive.writestr(zinfo, source.read_text(encoding="utf-8"))
    return buffer.getvalue()


def _atomic_write_bytes(target_path: Path, data: bytes, mode: int = 0o644) -> None:
    """Grava bytes de forma atômica no mesmo diretório do arquivo de destino."""
    target_path.parent.mkdir(parents=True, exist_ok=True)
    temp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            delete=False,
            dir=target_path.parent,
            prefix=f".{target_path.name}.",
            suffix=".tmp",
        ) as handle:
            handle.write(data)
            temp_path = Path(handle.name)
        os.chmod(temp_path, mode)
        os.replace(temp_path, target_path)
    except Exception:
        if temp_path is not None and temp_path.exists():
            try:
                temp_path.unlink()
            except OSError:
                pass
        raise


def write_desktop_recognizer_xpi(output_path: Path | None = None) -> tuple[Path, Path, str]:
    """Gera de forma determinística e atômica o XPI do plugin e seu arquivo .sha256."""
    xpi_path = Path(output_path) if output_path is not None else SCRIPT_DIR / "zotero-sync-recognizer.xpi"
    sha256_path = xpi_path.with_name(f"{xpi_path.name}.sha256")

    payload = build_desktop_recognizer_xpi()
    digest = hashlib.sha256(payload).hexdigest()
    checksum_line = f"{digest}  {xpi_path.name}\n"

    _atomic_write_bytes(xpi_path, payload)
    _atomic_write_bytes(sha256_path, checksum_line.encode("utf-8"))
    return xpi_path, sha256_path, digest


def run_build_xpi_mode() -> int:
    """Reconstrói zotero-sync-recognizer.xpi e zotero-sync-recognizer.xpi.sha256."""
    xpi_path, sha256_path, digest = write_desktop_recognizer_xpi()
    print(f"{digest}  {xpi_path.name}")
    logging.info("[DESKTOP] XPI built at '%s' and checksum at '%s'.", xpi_path, sha256_path)
    return 0


def install_desktop_recognizer_plugin(stats: dict) -> tuple[bool, bool]:
    """Garante que o plugin local de reconhecimento esteja instalado no profile do Zotero."""
    profile_dir = resolve_zotero_profile_dir()
    if not profile_dir:
        logging.warning("[DESKTOP] Zotero profile not found. Automatic recognition unavailable.")
        return False, False

    if not ZOTERO_DESKTOP_RECOGNIZER_PLUGIN_DIR.is_dir():
        logging.warning(
            "[DESKTOP] Recognizer plugin source not found at '%s'.",
            ZOTERO_DESKTOP_RECOGNIZER_PLUGIN_DIR,
        )
        return False, False

    extensions_dir = profile_dir / "extensions"
    extensions_dir.mkdir(parents=True, exist_ok=True)
    plugin_path = extensions_dir / f"{ZOTERO_DESKTOP_RECOGNIZER_PLUGIN_ID}.xpi"
    payload = build_desktop_recognizer_xpi()
    changed = True
    if plugin_path.is_file():
        try:
            changed = plugin_path.read_bytes() != payload
        except OSError:
            changed = True

    if changed:
        with tempfile.NamedTemporaryFile(delete=False, dir=extensions_dir, suffix=".xpi") as handle:
            handle.write(payload)
            temp_path = Path(handle.name)
        os.replace(temp_path, plugin_path)
        stats['desktop_plugin_updates'] = stats.get('desktop_plugin_updates', 0) + 1
        logging.info("[DESKTOP] Local recognizer plugin installed/updated at '%s'.", plugin_path)

    proxy_path = extensions_dir / ZOTERO_DESKTOP_RECOGNIZER_PLUGIN_ID
    if proxy_path.exists():
        try:
            proxy_path.unlink()
            changed = True
        except OSError as exc:
            logging.warning("[DESKTOP] Could not remove legacy proxy '%s': %s", proxy_path, exc)

    prefs_path = profile_dir / "prefs.js"
    if prefs_path.is_file():
        try:
            lines = prefs_path.read_text(encoding="utf-8").splitlines()
            filtered = [
                line for line in lines
                if 'extensions.lastAppBuildId' not in line
                and 'extensions.lastAppVersion' not in line
            ]
            if filtered != lines:
                prefs_path.write_text("\n".join(filtered) + "\n", encoding="utf-8")
                changed = True
        except OSError as exc:
            logging.warning("[DESKTOP] Could not update Zotero prefs.js: %s", exc)

    return True, changed


def ensure_plugin_auth_token(token_path: Path | None = None) -> str:
    """Carrega ou provisiona o segredo compartilhado do plugin com permissão 0600."""
    path = Path(token_path) if token_path is not None else PLUGIN_AUTH_TOKEN_FILE
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(path.parent, 0o700)

    if path.is_file():
        existing = path.read_text(encoding="utf-8").strip()
        if existing:
            os.chmod(path, 0o600)
            return existing

    token = secrets.token_hex(32)
    tmp_path = path.parent / f".{path.name}.{os.getpid()}.{secrets.token_hex(8)}.tmp"
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(f"{token}\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, path)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise
    return token


def is_recognizer_plugin_url(url: str) -> bool:
    """Retorna True se a URL aponta para um endpoint do plugin zoteroSyncRecognize."""
    path = urlsplit(url).path or ""
    return path == "/zoteroSyncRecognize" or path.startswith("/zoteroSyncRecognize/")


def request_local_json(
    url: str,
    payload: dict | None = None,
    timeout_seconds: int = 5,
) -> tuple[int | None, dict | str]:
    """Executa requisição JSON contra o Zotero Desktop local."""
    body = None
    headers = {}
    method = "GET"
    if payload is not None:
        body = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
        method = "POST"
    if is_recognizer_plugin_url(url):
        headers[PLUGIN_AUTH_HEADER] = ensure_plugin_auth_token()
    request = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=timeout_seconds) as response:
            raw = response.read().decode("utf-8", errors="replace")
            try:
                parsed = json.loads(raw) if raw else {}
            except json.JSONDecodeError:
                parsed = raw
            return response.status, parsed
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(raw) if raw else {}
        except json.JSONDecodeError:
            parsed = raw
        return exc.code, parsed
    except OSError as exc:
        return None, {"error": str(exc)}


def ensure_zotero_desktop_connector_running() -> bool:
    """Garante que o Zotero Desktop esteja com o conector HTTP disponível."""
    global _HEADLESS_ZOTERO_PROC
    status, _ = request_local_json(
        f"{ZOTERO_DESKTOP_CONNECTOR_URL}/connector/ping",
        timeout_seconds=3,
    )
    if status == 200:
        return True
    if not ZOTERO_DESKTOP_BINARY:
        return False
    try:
        logging.info("[DESKTOP] Zotero is closed. Temporarily starting in headless mode (--headless)...")
        _HEADLESS_ZOTERO_PROC = subprocess.Popen(
            [ZOTERO_DESKTOP_BINARY, "--headless"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except OSError as exc:
        logging.warning("[DESKTOP] Failed to start Zotero Desktop in background: %s", exc)
        return False
    
    deadline = time.monotonic() + ZOTERO_DESKTOP_START_TIMEOUT_SECONDS
    while time.monotonic() < deadline:
        time.sleep(1)
        status, _ = request_local_json(
            f"{ZOTERO_DESKTOP_CONNECTOR_URL}/connector/ping",
            timeout_seconds=3,
        )
        if status == 200:
            return True
    
    return False


def ensure_desktop_recognizer_available(stats: dict) -> bool:
    """Instala o plugin e garante que o endpoint local de reconhecimento esteja ativo."""
    if not ZOTERO_DESKTOP_RECOGNITION_ENABLED:
        logging.info("[DESKTOP] Zotero Desktop recognition disabled by configuration.")
        return False

    installed, changed = install_desktop_recognizer_plugin(stats)
    if not installed:
        return False
    ensure_plugin_auth_token()
    if not ensure_zotero_desktop_connector_running():
        return False

    deadline = time.monotonic() + (15 if changed else 10)
    while time.monotonic() < deadline:
        status, _ = request_local_json(ZOTERO_DESKTOP_RECOGNIZER_PING_URL, timeout_seconds=3)
        if status == 200:
            return True
        time.sleep(1)

    logging.warning(
        "[DESKTOP] Local recognition endpoint is not active. If the plugin was updated while Zotero was open, restart Zotero Desktop.",
    )
    return False


def stage_file_for_desktop_import(
    file_path: str,
    staging_dir: Path | None = None,
) -> Path:
    """Copia o PDF do mount para disco local antes de entregá-lo ao Zotero headless."""
    source = Path(file_path)
    if not source.is_file():
        raise FileNotFoundError(source)

    destination_dir = staging_dir or Path(LOG_DIR) / "desktop-import-staging"
    destination_dir.mkdir(parents=True, exist_ok=True)
    stage_dir = Path(tempfile.mkdtemp(prefix="zotero-import-", dir=destination_dir))
    destination = stage_dir / source.name
    try:
        shutil.copyfile(source, destination)
    except Exception:
        shutil.rmtree(stage_dir, ignore_errors=True)
        raise
    return destination


def import_attachment_via_desktop(
    file_path: str,
    collection_key: str | None,
    parent_key: str | None = None,
    auto_recognize: bool = True,
) -> dict | None:
    """Importa anexo pelo Zotero Desktop para respeitar o backend WebDAV configurado."""
    staged_path = stage_file_for_desktop_import(file_path)
    try:
        status, payload = request_local_json(
            ZOTERO_DESKTOP_RECOGNIZER_IMPORT_URL,
            payload={
                "filePath": str(staged_path),
                "parentKey": parent_key or "",
                "collectionKey": collection_key or "",
                "autoRecognize": auto_recognize,
            },
            timeout_seconds=180,
        )
    finally:
        shutil.rmtree(staged_path.parent, ignore_errors=True)

    if status != 200 or not isinstance(payload, dict):
        logging.warning("[DESKTOP] Failed to import '%s' via Zotero Desktop: %s", file_path, payload)
        return None
    return payload


def _rollback_staged_attachment_rename(
    key: str,
    desired_name: str,
    staged_rename: tuple[str, str, str] | None,
) -> None:
    """Reverte um rename de arquivo local ou linked_file e sua entrada no HASH_CACHE."""
    if staged_rename is None:
        return
    confined_current, dest_path, kind = staged_rename
    try:
        os.rename(dest_path, confined_current)
    except OSError as exc:
        logging.warning(
            "[RENAME] Failed to revert rename of %s ('%s' -> '%s'): %s",
            key,
            dest_path,
            confined_current,
            exc,
        )
    rename_cache_entry(HASH_CACHE, dest_path, confined_current)
    if kind == "linked_file":
        logging.warning(
            "[RENAME] Reverted linked_file %s rename because Zotero did not confirm '%s'.",
            key,
            desired_name,
        )
    else:
        logging.warning(
            "[RENAME] Reverted local rename of attachment %s because Zotero did not confirm '%s'.",
            key,
            desired_name,
        )


def _flush_attachment_filename_renames_batch(
    zot: zotero.Zotero,
    candidates: list[dict],
) -> list[tuple[dict, dict, tuple[str, str, str] | None]]:
    """Encena renames em disco em blocos de até 50 anexos, envia em lote e reverte falhas por chave."""
    confirmed_results: list[tuple[dict, dict, tuple[str, str, str] | None]] = []

    def _rebuild_attachment_on_conflict(batch_entry: dict, fresh_item: dict) -> dict | None | bool:
        return _prepare_attachment_filename_update(
            fresh_item,
            batch_entry["key"],
            batch_entry["desired_name"],
            linked_path=batch_entry["linked_path_for_api"],
        )

    for chunk in _chunked(candidates, WEB_CACHE_BATCH_SIZE):
        staged_entries: list[dict] = []
        for candidate in chunk:
            item = candidate.get("item")
            if not isinstance(item, dict):
                item = {}
            data = item.get("data", {}) if isinstance(item.get("data"), dict) else {}
            key = candidate["key"]
            desired_name = candidate["desired_name"]
            if not key or not is_safe_storage_filename(desired_name):
                continue

            staged_rename: tuple[str, str, str] | None = None
            linked_path_for_api: str | None = None
            zotero_item = item

            if data.get("linkMode") == "linked_file":
                raw_path = str(data.get("path") or "").strip()
                linked_path = get_attachment_file_path(item)
                if raw_path and not linked_path:
                    continue
                if linked_path and os.path.exists(linked_path):
                    confined_current = resolve_confined_path(TARGET_FOLDER, linked_path)
                    if not confined_current:
                        logging.warning(
                            "[RENAME] Rejected linked_file %s rename outside TARGET_FOLDER: '%s'.",
                            key,
                            linked_path,
                        )
                        continue
                    if not _has_item_data(zotero_item):
                        try:
                            zotero_item = zot.item(key)
                        except Exception as exc:
                            logging.warning("[RENAME] Failed to fetch linked_file %s: %s", key, exc)
                            continue
                    current_disk_name = os.path.basename(confined_current)
                    if current_disk_name == desired_name:
                        linked_path_for_api = confined_current
                    else:
                        dest_path = resolve_confined_path(
                            TARGET_FOLDER,
                            os.path.dirname(confined_current),
                            desired_name,
                        )
                        if not dest_path:
                            logging.warning(
                                "[RENAME] Rejected linked_file %s destination outside TARGET_FOLDER: '%s'.",
                                key,
                                desired_name,
                            )
                            continue
                        if os.path.exists(dest_path):
                            logging.warning(
                                "[RENAME] '%s' already exists when renaming linked_file %s. Kept name '%s'.",
                                dest_path,
                                key,
                                current_disk_name,
                            )
                            continue
                        try:
                            os.rename(confined_current, dest_path)
                        except OSError as exc:
                            logging.warning(
                                "[RENAME] Could not rename linked_file '%s' to '%s': %s",
                                current_disk_name,
                                desired_name,
                                exc,
                            )
                            continue
                        rename_cache_entry(HASH_CACHE, confined_current, dest_path)
                        staged_rename = (confined_current, dest_path, "linked_file")
                        linked_path_for_api = dest_path
                elif not _has_item_data(zotero_item):
                    try:
                        zotero_item = zot.item(key)
                    except Exception as exc:
                        logging.warning("[RENAME] Failed to fetch attachment %s: %s", key, exc)
                        continue
            else:
                key_dir = resolve_local_storage_key_dir(key)
                local_path = candidate.get("local_path") or (get_latest_pdf_path(key_dir) if key_dir else None)
                if local_path and os.path.exists(local_path):
                    if not is_safe_zotero_key(key):
                        continue
                    confined_current = resolve_confined_path(key_dir, local_path) if key_dir else None
                    if not confined_current or not os.path.exists(confined_current):
                        if key_dir and not confined_current:
                            logging.warning(
                                "[RENAME] Rejected local rename outside LOCAL_COPY_DIR/%s: '%s'.",
                                key,
                                local_path,
                            )
                        continue
                    if not _has_item_data(zotero_item):
                        try:
                            zotero_item = zot.item(key)
                        except Exception as exc:
                            logging.warning("[RENAME] Failed to fetch attachment %s: %s", key, exc)
                            continue
                    local_name = os.path.basename(confined_current)
                    if local_name != desired_name:
                        dest_path = resolve_confined_path(
                            key_dir,
                            os.path.dirname(confined_current),
                            desired_name,
                        )
                        if not dest_path:
                            logging.warning(
                                "[RENAME] Rejected destination outside LOCAL_COPY_DIR/%s: '%s'.",
                                key,
                                desired_name,
                            )
                            continue
                        if os.path.exists(dest_path):
                            logging.warning(
                                "[RENAME] '%s' already exists when renaming attachment %s. Kept name '%s'.",
                                dest_path,
                                key,
                                local_name,
                            )
                            continue
                        try:
                            os.rename(confined_current, dest_path)
                        except OSError as exc:
                            logging.warning(
                                "[RENAME] Could not rename local file '%s' to '%s': %s",
                                local_name,
                                desired_name,
                                exc,
                            )
                            continue
                        rename_cache_entry(HASH_CACHE, confined_current, dest_path)
                        staged_rename = (confined_current, dest_path, "local")
                elif not _has_item_data(zotero_item):
                    try:
                        zotero_item = zot.item(key)
                    except Exception as exc:
                        logging.warning("[RENAME] Failed to fetch attachment %s: %s", key, exc)
                        continue

            item_data = _prepare_attachment_filename_update(
                zotero_item,
                key,
                desired_name,
                linked_path=linked_path_for_api,
            )
            if not isinstance(item_data, dict):
                _rollback_staged_attachment_rename(key, desired_name, staged_rename)
                continue

            staged_entries.append(
                {
                    "key": key,
                    "payload": item_data,
                    "desired_name": desired_name,
                    "linked_path_for_api": linked_path_for_api,
                    "staged_rename": staged_rename,
                    "candidate": candidate,
                }
            )

        if not staged_entries:
            continue

        batch_result = update_zotero_items_batch(
            zot,
            staged_entries,
            rebuild_on_conflict=_rebuild_attachment_on_conflict,
        )

        for entry in staged_entries:
            key = entry["key"]
            desired_name = entry["desired_name"]
            staged_rename = entry["staged_rename"]
            candidate = entry["candidate"]
            confirmed_info = batch_result["confirmed"].get(key)
            if confirmed_info is None:
                _rollback_staged_attachment_rename(key, desired_name, staged_rename)
                exc = batch_result["failed"].get(key)
                logging.warning("[RENAME] Failed to update metadata for attachment %s: %s", key, exc)
                continue

            _sync_in_memory_attachment_item(
                candidate["item"],
                confirmed_info["data"],
                new_version=confirmed_info["version"],
            )
            logging.info("[RENAME] Attachment %s updated to '%s'.", key, desired_name)
            confirmed_results.append((candidate, confirmed_info, staged_rename))

    return confirmed_results


def normalize_standalone_attachment_names(
    zot: zotero.Zotero,
    attachments: list[dict],
    stats: dict,
) -> bool:
    """Remove marcadores de cópia de anexos PDF standalone."""
    stats.setdefault('normalized_standalone_attachments', 0)
    candidates: list[dict] = []

    for item in attachments:
        data = item.get('data', {})
        key = item.get('key') or data.get('key')
        if not key or data.get('parentItem') or not attachment_is_pdf(item):
            continue

        desired_name = canonical_standalone_attachment_filename(item)
        if not desired_name:
            continue

        current_name = os.path.basename(get_filename_from_item(item) or data.get('title') or '')
        candidates.append(
            {
                "key": key,
                "item": item,
                "current_name": current_name,
                "desired_name": desired_name,
            }
        )

    if not candidates:
        return False

    confirmed = _flush_attachment_filename_renames_batch(zot, candidates)
    changed = False
    for candidate, _confirmed_info, _staged_rename in confirmed:
        stats['normalized_standalone_attachments'] += 1
        changed = True
        logging.info(
            "[STANDALONE-NAME] Standalone attachment %s normalized: '%s' -> '%s'.",
            candidate["key"],
            candidate["current_name"],
            candidate["desired_name"],
        )
    return changed


def _resolve_post_recognition_title_pre_attachment(
    parent_item: dict,
    bad_reason: str,
    original_title: str,
) -> tuple[str, str, str]:
    """Derive previous_title, source_url, and stage 1-2 replacement title without fetching the attachment."""
    parent_data = parent_item.get('data', parent_item)
    previous_title = str(parent_data.get('title') or '').strip()
    source_url = str(parent_data.get('url') or previous_title or '').strip() if bad_reason == "domain_or_url" else ""
    replacement_title = ""
    if bad_reason == "pdf_title_prefix":
        stripped = strip_pdf_title_prefix(previous_title)
        if stripped and is_meaningful_original_title(stripped):
            replacement_title = stripped
    elif should_preserve_original_title_over_parent(parent_item, original_title):
        replacement_title = original_title
    return previous_title, source_url, replacement_title


def _resolve_post_recognition_title_from_attachment_or_url(
    parent_item: dict,
    *,
    bad_reason: str,
    previous_title: str,
    original_title: str,
    source_url: str,
    attachment_key: str,
    attachment_item: dict | None,
) -> str:
    """Resolve stage 3 (local PDF extraction) and stage 4 (PDF URL slug) title fallbacks."""
    replacement_title = ""
    if attachment_key and attachment_item is not None:
        att_data = attachment_item.get('data', {})
        if att_data.get('linkMode') == 'linked_file':
            local_path = get_attachment_file_path(attachment_item)
        else:
            key_dir = resolve_local_storage_key_dir(attachment_key)
            local_path = get_latest_pdf_path(key_dir) if key_dir else None
        if local_path and os.path.exists(local_path):
            rejected_titles = (
                parent_creator_names(parent_item)
                + ([previous_title] if previous_title else [])
                + ([original_title] if original_title else [])
            )
            extract_kwargs: dict[str, Any] = {
                "rejected_titles": rejected_titles,
                "allow_pdf_metadata": (bad_reason != "section_heading"),
            }
            if extract_title_candidate_from_pdf is _EXTRACT_PDF_TITLE_IMPL:
                extract_kwargs["source_url"] = source_url
            candidate, _source = extract_title_candidate_from_pdf(
                local_path,
                **extract_kwargs,
            )
            if candidate and should_preserve_original_title_over_parent(parent_item, candidate):
                replacement_title = candidate

    if not replacement_title and source_url:
        slug_candidate = extract_title_candidate_from_pdf_url(source_url)
        if slug_candidate and should_preserve_original_title_over_parent(parent_item, slug_candidate):
            replacement_title = slug_candidate

    return replacement_title


def reconcile_post_recognition_institutional_title(
    zot: zotero.Zotero | None,
    attachment_key: str,
    parent_key: str,
    original_filename: str,
    recognized_parent_title: str = "",
    *,
    parent_item: dict | None = None,
    attachment_item: dict | None = None,
) -> tuple[bool, str]:
    """Restore original or PDF title when Zotero metadata recognition left an institutional, empty, or creator-name title."""
    if not zot or not parent_key or not original_filename:
        return False, original_filename

    original_title = Path(canonical_duplicate_filename(os.path.basename(original_filename))).stem.strip()

    if parent_item is None:
        try:
            parent_item = zot.item(parent_key)
        except Exception as exc:
            logging.warning("[DESKTOP] Failed to query parent item %s to validate title: %s", parent_key, exc)
            return False, original_filename

    bad_reason = classify_bad_parent_title_reason(parent_item)
    if not bad_reason:
        return False, original_filename

    parent_data = dict(parent_item.get('data', parent_item))
    previous_title, source_url, replacement_title = _resolve_post_recognition_title_pre_attachment(
        parent_item,
        bad_reason,
        original_title,
    )
    if not replacement_title and bad_reason != "pdf_title_prefix":
        if attachment_key and attachment_item is None:
            try:
                attachment_item = zot.item(attachment_key)
            except Exception as exc:
                logging.warning("[DESKTOP] Failed to query attachment %s after recognition without valid title: %s", attachment_key, exc)
                attachment_item = None
        replacement_title = _resolve_post_recognition_title_from_attachment_or_url(
            parent_item,
            bad_reason=bad_reason,
            previous_title=previous_title,
            original_title=original_title,
            source_url=source_url,
            attachment_key=attachment_key,
            attachment_item=attachment_item,
        )

    if not replacement_title:
        reason = classify_bad_parent_title_reason(parent_item)
        if _apply_single_item_tag(zot, parent_item, REVIEW_TITLE_TAG):
            state = load_title_review_state()
            state["tagged"][parent_key] = normalize_title_for_header_check(previous_title)
            state["dismissed"].pop(parent_key, None)
            save_title_review_state(state)
        logging.warning(
            "[TITULO-REVISAO] Recognition left an invalid title on %s (%s): '%s'. Set the actual title from context (tag '%s').",
            parent_key,
            reason,
            previous_title,
            REVIEW_TITLE_TAG,
        )
        return False, original_filename

    parent_data['title'] = replacement_title
    if has_only_garbage_scraped_creators(parent_item):
        parent_data['creators'] = []
    try:
        zot.update_item(sanitize_zotero_update_payload(parent_data))
        parent_item['data'] = parent_data
    except Exception as exc:
        logging.warning("[DESKTOP] Failed to restore original title of %s: %s", parent_key, exc)
        return False, original_filename

    restored_name = canonical_parent_pdf_filename(parent_item) or os.path.basename(original_filename)
    if attachment_key:
        if attachment_item is None:
            try:
                attachment_item = zot.item(attachment_key)
            except Exception as exc:
                logging.warning("[DESKTOP] Failed to query attachment %s after title restoration: %s", attachment_key, exc)
                attachment_item = None
        if attachment_item is not None:
            current_att_name = os.path.basename(get_filename_from_item(attachment_item) or '')
            if current_att_name != restored_name:
                att_data = attachment_item.get('data', {})
                if att_data.get('linkMode') == 'linked_file':
                    linked_path = get_attachment_file_path(attachment_item)
                    if linked_path and os.path.exists(linked_path):
                        rename_linked_attachment_file(zot, attachment_key, linked_path, restored_name, item=attachment_item)
                    else:
                        update_zotero_attachment_filename(zot, attachment_key, restored_name, attachment_item)
                else:
                    key_dir = resolve_local_storage_key_dir(attachment_key)
                    local_path = get_latest_pdf_path(key_dir) if key_dir else None
                    if local_path and os.path.exists(local_path):
                        rename_local_attachment(zot, attachment_key, local_path, restored_name, item=attachment_item)
                    else:
                        update_zotero_attachment_filename(zot, attachment_key, restored_name, attachment_item)

    logging.info(
        "[DESKTOP] Original title restored on %s after invalid recognition ('%s' -> '%s').",
        parent_key,
        previous_title,
        replacement_title,
    )
    return True, restored_name


def _fetch_zotero_items_by_keys(
    zot: zotero.Zotero,
    keys: Iterable[str],
    *,
    batch_size: int = WEB_CACHE_BATCH_SIZE,
    log_prefix: str = "[DESKTOP]",
    item_label: str = "item",
) -> dict[str, dict]:
    """Busca itens Zotero por chave em lotes via `zot.items(itemKey=...)` com fallback para `zot.item(key)`."""
    unique_keys: list[str] = []
    seen: set[str] = set()
    for raw_key in keys:
        key = str(raw_key or "").strip()
        if key and key not in seen:
            seen.add(key)
            unique_keys.append(key)

    if not unique_keys:
        return {}

    indexed: dict[str, dict] = {}
    effective_batch = min(WEB_CACHE_BATCH_SIZE, max(1, int(batch_size)))
    supports_batch_fetch = callable(getattr(zot, "items", None))

    def _fetch_keys_individually(fallback_keys: list[str]) -> None:
        for key in fallback_keys:
            try:
                item = zot.item(key)
            except Exception as exc:
                logging.warning("%s Failed to query %s %s: %s", log_prefix, item_label, key, exc)
                continue
            if isinstance(item, dict):
                indexed.update(build_item_by_key([item]))
                if key not in indexed:
                    indexed[key] = item

    if not supports_batch_fetch:
        _fetch_keys_individually(unique_keys)
        return indexed

    for chunk in _chunked(unique_keys, effective_batch):
        try:
            fetched = zot.items(itemKey=",".join(chunk))
        except Exception as exc:
            logging.warning(
                "%s Failed to query batch of %d %s(s): %s. Falling back to individual lookup.",
                log_prefix,
                len(chunk),
                item_label,
                exc,
            )
            _fetch_keys_individually(chunk)
            continue
        if isinstance(fetched, list):
            indexed.update(build_item_by_key(fetched))

    return indexed


def _reconcile_post_recognition_titles_batch(
    zot: zotero.Zotero,
    recognized_entries: list[dict],
    *,
    pdf_title_cache: dict[str, dict] | None = None,
) -> int:
    """Reconcilia em lote títulos pós-reconhecimento, tags de revisão e renomeios de anexos."""
    if not recognized_entries:
        return 0

    parent_items_by_key = _fetch_zotero_items_by_keys(
        zot,
        (entry["parent_key"] for entry in recognized_entries),
        log_prefix="[DESKTOP]",
        item_label="item pai",
    )

    bad_entries: list[dict] = []
    seen_parent_keys: set[str] = set()
    for entry in recognized_entries:
        parent_key = entry["parent_key"]
        if parent_key in seen_parent_keys:
            continue
        parent_item = parent_items_by_key.get(parent_key)
        if parent_item is None:
            continue
        bad_reason = classify_bad_parent_title_reason(parent_item)
        if not bad_reason:
            continue
        seen_parent_keys.add(parent_key)
        original_filename = entry["original_filename"]
        original_title = Path(canonical_duplicate_filename(os.path.basename(original_filename))).stem.strip()
        previous_title, source_url, replacement_title = _resolve_post_recognition_title_pre_attachment(
            parent_item,
            bad_reason,
            original_title,
        )
        bad_entries.append(
            {
                "attachment_key": entry["attachment_key"],
                "parent_key": parent_key,
                "original_filename": original_filename,
                "original_title": original_title,
                "parent_item": parent_item,
                "bad_reason": bad_reason,
                "previous_title": previous_title,
                "source_url": source_url,
                "replacement_title": replacement_title,
            }
        )

    if not bad_entries:
        return 0

    attachment_items_by_key = _fetch_zotero_items_by_keys(
        zot,
        (entry["attachment_key"] for entry in bad_entries if entry["attachment_key"]),
        log_prefix="[DESKTOP]",
        item_label="anexo",
    )

    pending_parent_updates: list[dict] = []
    review_warnings: list[dict] = []

    use_default_extractor = extract_title_candidate_from_pdf is _EXTRACT_PDF_TITLE_IMPL
    # Phase 1: resolve attachment paths, serve cache hits on the main thread, and queue uncached jobs.
    uncached_jobs: list[tuple[str, list[str], bool, str, bool]] = []
    for entry in bad_entries:
        parent_item = entry["parent_item"]
        attachment_key = entry["attachment_key"]
        attachment_item = attachment_items_by_key.get(attachment_key) if attachment_key else None
        entry["attachment_item"] = attachment_item
        entry["pdf_job_idx"] = None
        if not entry["replacement_title"] and attachment_key and attachment_item is not None:
            att_data = attachment_item.get('data', {})
            if att_data.get('linkMode') == 'linked_file':
                local_path = get_attachment_file_path(attachment_item)
            else:
                key_dir = resolve_local_storage_key_dir(attachment_key)
                local_path = get_latest_pdf_path(key_dir) if key_dir else None
            if local_path and os.path.exists(local_path):
                rejected_titles = (
                    parent_creator_names(parent_item)
                    + ([entry["previous_title"]] if entry["previous_title"] else [])
                    + ([entry["original_title"]] if entry["original_title"] else [])
                )
                allow_pdf_metadata = entry["bad_reason"] != "section_heading"
                source_url = entry["source_url"]
                if use_default_extractor and pdf_title_cache is not None:
                    rejected_key = _normalize_rejected_title_keys(rejected_titles)
                    hit, (candidate, _source) = _get_cached_pdf_title(
                        local_path,
                        pdf_title_cache,
                        rejected_key=rejected_key,
                        allow_pdf_metadata=allow_pdf_metadata,
                        source_url=source_url,
                    )
                    if hit:
                        if candidate and should_preserve_original_title_over_parent(parent_item, candidate):
                            entry["replacement_title"] = candidate
                        continue
                job_idx = len(uncached_jobs)
                uncached_jobs.append(
                    (
                        local_path,
                        rejected_titles,
                        allow_pdf_metadata,
                        source_url,
                        use_default_extractor,
                    )
                )
                entry["pdf_job_idx"] = job_idx

    # Phase 2: extract uncached PDFs concurrently with isolated per-call caches.
    job_results: list[tuple[str | None, str, dict[str, dict] | None]] = []
    if uncached_jobs:
        pdftotext_bin: str | None = None
        pdfinfo_bin: str | None = None
        if use_default_extractor:
            pdftotext_bin = shutil.which("pdftotext")
            if any(job[2] for job in uncached_jobs):
                pdfinfo_bin = shutil.which("pdfinfo")

        def _extract_post_recognition_title_job(
            job: tuple[str, list[str], bool, str, bool],
        ) -> tuple[str | None, str, dict[str, dict] | None]:
            local_path, rejected_titles, allow_pdf_metadata, source_url, is_default = job
            if is_default:
                local_cache: dict[str, dict] | None = {} if pdf_title_cache is not None else None
                candidate, source = extract_title_candidate_from_pdf(
                    local_path,
                    rejected_titles=rejected_titles,
                    allow_pdf_metadata=allow_pdf_metadata,
                    source_url=source_url,
                    pdftotext_bin=pdftotext_bin,
                    pdfinfo_bin=pdfinfo_bin,
                    pdf_title_cache=local_cache,
                )
                return candidate, source, local_cache
            candidate, source = extract_title_candidate_from_pdf(
                local_path,
                rejected_titles=rejected_titles,
                allow_pdf_metadata=allow_pdf_metadata,
            )
            return candidate, source, None

        with ThreadPoolExecutor(max_workers=OCR_SCAN_WORKERS) as executor:
            job_results = list(executor.map(_extract_post_recognition_title_job, uncached_jobs))

    # Phase 3: merge caches on the main thread and assemble updates in deterministic order.
    for entry in bad_entries:
        parent_key = entry["parent_key"]
        parent_item = entry["parent_item"]
        replacement_title = entry["replacement_title"]
        job_idx = entry.get("pdf_job_idx")
        if job_idx is not None:
            candidate, _source, local_cache = job_results[job_idx]
            if pdf_title_cache is not None and local_cache:
                pdf_title_cache.update(local_cache)
            if not replacement_title and candidate and should_preserve_original_title_over_parent(parent_item, candidate):
                replacement_title = candidate

        if not replacement_title and entry.get("source_url"):
            slug_candidate = extract_title_candidate_from_pdf_url(entry["source_url"])
            if slug_candidate and should_preserve_original_title_over_parent(parent_item, slug_candidate):
                replacement_title = slug_candidate

        if replacement_title:
            parent_data = dict(parent_item.get('data', parent_item))
            parent_data['title'] = replacement_title
            clear_creators = has_only_garbage_scraped_creators(parent_item)
            if clear_creators:
                parent_data['creators'] = []
            pending_parent_updates.append(
                {
                    "key": parent_key,
                    "payload": parent_data,
                    "action": "repair",
                    "entry": entry,
                    "replacement_title": replacement_title,
                    "clear_creators": clear_creators,
                }
            )
        else:
            review_warnings.append(entry)
            if not _item_has_tag(parent_item, REVIEW_TITLE_TAG):
                parent_data = dict(parent_item.get('data', parent_item))
                tags = list(parent_data.get('tags') or [])
                tags.append({"tag": REVIEW_TITLE_TAG})
                parent_data['tags'] = tags
                pending_parent_updates.append(
                    {
                        "key": parent_key,
                        "payload": parent_data,
                        "action": "tag",
                        "entry": entry,
                    }
                )

    def _rebuild_parent_on_conflict(batch_entry: dict, fresh_item: dict) -> dict | None | bool:
        fresh_data = dict(fresh_item.get("data") or fresh_item)
        if fresh_data.get("deleted"):
            return False
        if batch_entry["action"] == "repair":
            want_clear = bool(
                batch_entry["clear_creators"]
                and has_only_garbage_scraped_creators(fresh_item)
            )
            if fresh_data.get("title") == batch_entry["replacement_title"] and not want_clear:
                return None
            fresh_data["title"] = batch_entry["replacement_title"]
            if want_clear:
                fresh_data["creators"] = []
            return fresh_data
        fresh_tags = list(fresh_data.get("tags") or [])
        if any(isinstance(t, dict) and t.get("tag") == REVIEW_TITLE_TAG for t in fresh_tags):
            return None
        fresh_tags.append({"tag": REVIEW_TITLE_TAG})
        fresh_data["tags"] = fresh_tags
        return fresh_data

    batch_result = (
        update_zotero_items_batch(
            zot,
            pending_parent_updates,
            rebuild_on_conflict=_rebuild_parent_on_conflict,
        )
        if pending_parent_updates
        else {"confirmed": {}, "failed": {}}
    )

    confirmed_repairs: list[tuple[dict, str]] = []
    rename_candidates: list[dict] = []
    confirmed_tagged: list[dict] = []

    for item_entry in pending_parent_updates:
        parent_key = item_entry["key"]
        entry = item_entry["entry"]
        parent_item = entry["parent_item"]
        confirmed_info = batch_result["confirmed"].get(parent_key)

        if item_entry["action"] == "repair":
            if confirmed_info is None:
                exc = batch_result["failed"].get(parent_key)
                logging.warning("[DESKTOP] Failed to restore original title of %s: %s", parent_key, exc)
                continue
            updated_data = dict(confirmed_info["data"])
            if confirmed_info["version"] is not None:
                updated_data["version"] = confirmed_info["version"]
                if "version" in parent_item:
                    parent_item["version"] = confirmed_info["version"]
            parent_item["data"] = updated_data
            restored_name = canonical_parent_pdf_filename(parent_item) or os.path.basename(entry["original_filename"])
            attachment_key = entry["attachment_key"]
            attachment_item = entry["attachment_item"]
            if attachment_key and attachment_item is not None:
                current_att_name = os.path.basename(get_filename_from_item(attachment_item) or '')
                if current_att_name != restored_name:
                    rename_candidates.append(
                        {
                            "key": attachment_key,
                            "item": attachment_item,
                            "desired_name": restored_name,
                        }
                    )
            confirmed_repairs.append((entry, item_entry["replacement_title"]))
        else:
            if confirmed_info is None:
                exc = batch_result["failed"].get(parent_key)
                logging.warning(
                    "[TITULO-REVISAO] Failed to apply tag '%s' on %s: %s",
                    REVIEW_TITLE_TAG,
                    parent_key,
                    exc,
                )
                continue
            updated_data = dict(confirmed_info["data"])
            if confirmed_info["version"] is not None:
                updated_data["version"] = confirmed_info["version"]
                if "version" in parent_item:
                    parent_item["version"] = confirmed_info["version"]
            parent_item["data"] = updated_data
            confirmed_tagged.append(entry)

    if rename_candidates:
        _flush_attachment_filename_renames_batch(zot, rename_candidates)

    for entry, replacement_title in confirmed_repairs:
        logging.info(
            "[DESKTOP] Original title restored on %s after invalid recognition ('%s' -> '%s').",
            entry["parent_key"],
            entry["previous_title"],
            replacement_title,
        )

    if confirmed_tagged:
        state = load_title_review_state()
        for entry in confirmed_tagged:
            parent_key = entry["parent_key"]
            state["tagged"][parent_key] = normalize_title_for_header_check(entry["previous_title"])
            state["dismissed"].pop(parent_key, None)
        save_title_review_state(state)

    for entry in review_warnings:
        logging.warning(
            "[TITULO-REVISAO] Recognition left an invalid title on %s (%s): '%s'. Set the actual title from context (tag '%s').",
            entry["parent_key"],
            entry["bad_reason"],
            entry["previous_title"],
            REVIEW_TITLE_TAG,
        )

    return len(confirmed_repairs)


def _enrich_fallback_parents_from_catalog_card_batch(
    zot: zotero.Zotero,
    fallback_entries: list[dict],
) -> int:
    """Enriquece pais fallback recém-criados usando ficha catalográfica ou ISSN de edição de revista."""
    if not fallback_entries:
        return 0
    parent_items_by_key = _fetch_zotero_items_by_keys(
        zot,
        (entry["parent_key"] for entry in fallback_entries),
        log_prefix="[FICHA-CAT]",
        item_label="item pai fallback",
    )
    attachment_items_by_key = _fetch_zotero_items_by_keys(
        zot,
        (entry["attachment_key"] for entry in fallback_entries if entry.get("attachment_key")),
        log_prefix="[FICHA-CAT]",
        item_label="anexo fallback",
    )
    attachments = list(attachment_items_by_key.values())
    if not attachments:
        return 0
    stats: dict = {}
    catalog_cache = load_catalog_card_cache()
    applied = enrich_fallback_parents_from_catalog_card(
        zot,
        attachments,
        parent_items_by_key,
        stats,
        apply=True,
        catalog_cache=catalog_cache,
    )
    if not applied:
        return 0
    rename_candidates: list[dict] = []
    for entry in applied:
        att_key = entry.get("attachment_key") or ""
        parent_key = entry["parent_key"]
        att_item = attachment_items_by_key.get(att_key)
        parent_item = parent_items_by_key.get(parent_key)
        if not att_item or not parent_item:
            continue
        desired_name = canonical_parent_pdf_filename(parent_item)
        current_name = os.path.basename(get_filename_from_item(att_item) or "")
        if desired_name and current_name != desired_name:
            rename_candidates.append(
                {
                    "key": att_key,
                    "parent_key": parent_key,
                    "item": att_item,
                    "current_name": current_name,
                    "desired_name": desired_name,
                }
            )
    if rename_candidates:
        _flush_attachment_filename_renames_batch(zot, rename_candidates)
    return len(applied)


def recognize_standalone_pdf_attachments(
    attachments: list[dict],
    stats: dict,
    zot: zotero.Zotero | None = None,
    *,
    pdf_title_cache: dict[str, dict] | None = None,
) -> bool:
    """Aciona o Zotero Desktop para reconhecer PDFs standalone."""
    stats.setdefault('desktop_recognition_requested', 0)
    stats.setdefault('desktop_recognition_processed', 0)
    stats.setdefault('desktop_recognition_skipped', 0)
    stats.setdefault('desktop_parent_fallbacks', 0)

    candidates: list[str] = []
    original_name_by_key: dict[str, str] = {}
    for item in attachments:
        data = item.get('data', {})
        key = item.get('key') or data.get('key')
        if not key or data.get('parentItem') or not attachment_is_pdf(item):
            continue
        candidates.append(key)
        original_name = os.path.basename(get_filename_from_item(item) or data.get('title') or '')
        if original_name:
            original_name_by_key[key] = original_name

    if not candidates:
        return False

    stats['desktop_recognition_requested'] += len(candidates)
    if not ensure_desktop_recognizer_available(stats):
        stats['desktop_recognition_skipped'] += len(candidates)
        return False

    status, payload = request_local_json(
        ZOTERO_DESKTOP_RECOGNIZER_RECOGNIZE_URL,
        payload={"itemKeys": candidates},
        timeout_seconds=ZOTERO_DESKTOP_RECOGNIZE_TIMEOUT_SECONDS,
    )
    if status != 200 or not isinstance(payload, dict):
        stats['desktop_recognition_skipped'] += len(candidates)
        logging.warning("[DESKTOP] Failed to trigger local recognition: %s", payload)
        return False

    restored_count = 0
    if zot is not None:
        recognized_entries: list[dict] = []
        fallback_entries: list[dict] = []
        for created in payload.get("createdParents") or []:
            if not isinstance(created, dict):
                continue
            source = created.get("source")
            att_key = str(created.get("attachmentKey") or "").strip()
            par_key = str(created.get("parentKey") or "").strip()
            par_title = str(created.get("parentTitle") or "").strip()
            orig_name = original_name_by_key.get(att_key, "")
            if source == "recognized" and att_key and par_key and orig_name:
                recognized_entries.append(
                    {
                        "attachment_key": att_key,
                        "parent_key": par_key,
                        "original_filename": orig_name,
                        "recognized_parent_title": par_title,
                    }
                )
            elif source == "fallback" and att_key and par_key:
                fallback_entries.append(
                    {
                        "attachment_key": att_key,
                        "parent_key": par_key,
                    }
                )
        if recognized_entries:
            cache_before = dict(pdf_title_cache) if pdf_title_cache is not None else None
            restored_count = _reconcile_post_recognition_titles_batch(
                zot,
                recognized_entries,
                pdf_title_cache=pdf_title_cache,
            )
            if pdf_title_cache is not None and pdf_title_cache != cache_before:
                save_pdf_title_cache(pdf_title_cache)
        if fallback_entries:
            restored_count += _enrich_fallback_parents_from_catalog_card_batch(zot, fallback_entries)

    processed = int(payload.get("processed", 0) or 0)
    skipped = int(payload.get("skipped", 0) or 0)
    fallback_parents = int(payload.get("fallbackParents", 0) or 0)
    stats['desktop_recognition_processed'] += processed
    stats['desktop_recognition_skipped'] += skipped
    stats['desktop_parent_fallbacks'] += fallback_parents
    logging.info(
        "[DESKTOP] Standalone PDF recognition completed. requested=%d processed=%d skipped=%d fallback_parents=%d restored=%d.",
        len(candidates),
        processed,
        skipped,
        fallback_parents,
        restored_count,
    )
    return processed > 0 or fallback_parents > 0 or restored_count > 0


def is_rerecognizable_fallback_parent(
    parent_item: dict | None,
    parent_attachments: list[dict] | None = None,
) -> bool:
    """Return True when parent_item is a bare fallback document eligible for post-OCR re-recognition."""
    if not parent_item:
        return False
    data = parent_item.get('data', parent_item)
    if str(data.get('itemType') or '').strip() != 'document':
        return False
    if has_strong_bibliographic_metadata(parent_item):
        return False
    if data.get('creators'):
        return False
    if str(data.get('date') or '').strip():
        return False
    if parent_attachments is not None and len(parent_attachments) != 1:
        return False
    return True


def re_evaluate_updated_content_metadata(
    zot: zotero.Zotero,
    updated_attachment_keys: Sequence[str],
    all_attachments: list[dict],
    parent_items_by_key: dict[str, dict],
    stats: dict,
    *,
    dismissed_parent_keys: Iterable[str] = (),
    drive_info_by_att_key: dict[str, tuple[str, str]] | None = None,
    drive_scan: Any = None,
    pdf_title_cache: dict[str, dict] | None = None,
    catalog_card_cache: dict[str, dict] | None = None,
) -> bool:
    """Re-evaluate metadata for PDF attachments whose file content changed (e.g. after OCR)."""
    unique_keys: list[str] = []
    seen_keys: set[str] = set()
    for raw_key in updated_attachment_keys:
        key = str(raw_key or "").strip()
        if key and key not in seen_keys:
            seen_keys.add(key)
            unique_keys.append(key)
    if not unique_keys:
        return False

    att_by_key = build_item_by_key(all_attachments)
    atts_by_parent: dict[str, list[dict]] = {}
    for att in all_attachments:
        pkey = att.get('data', {}).get('parentItem')
        if pkey:
            atts_by_parent.setdefault(pkey, []).append(att)

    working_parents = dict(parent_items_by_key)
    changed = False
    active_pdf_cache = pdf_title_cache

    # Phase 1: Desktop plugin re-recognition for bare fallback document parents (non-fatal if closed).
    rerec_keys: list[str] = []
    original_name_by_key: dict[str, str] = {}
    for att_key in unique_keys:
        att = att_by_key.get(att_key)
        if not att or not attachment_is_pdf(att):
            continue
        att_data = att.get('data', {})
        parent_key = str(att_data.get('parentItem') or '').strip()
        if not parent_key:
            continue
        parent_item = working_parents.get(parent_key)
        if is_rerecognizable_fallback_parent(parent_item, atts_by_parent.get(parent_key, [])):
            rerec_keys.append(att_key)
            orig_name = os.path.basename(get_filename_from_item(att) or att_data.get('title') or '')
            if orig_name:
                original_name_by_key[att_key] = orig_name

    if rerec_keys and ensure_desktop_recognizer_available(stats):
        status, payload = request_local_json(
            ZOTERO_DESKTOP_RECOGNIZER_RECOGNIZE_URL,
            payload={"itemKeys": rerec_keys, "reRecognize": True},
            timeout_seconds=ZOTERO_DESKTOP_RECOGNIZE_TIMEOUT_SECONDS,
        )
        if status == 200 and isinstance(payload, dict):
            rerecognized_entries: list[dict] = []
            affected_att_keys: list[str] = []
            affected_parent_keys: list[str] = []
            for created in payload.get("createdParents") or []:
                if not isinstance(created, dict) or created.get("source") != "rerecognized":
                    continue
                att_key = str(created.get("attachmentKey") or "").strip()
                par_key = str(created.get("parentKey") or "").strip()
                par_title = str(created.get("parentTitle") or "").strip()
                if not att_key or not par_key:
                    continue
                affected_att_keys.append(att_key)
                affected_parent_keys.append(par_key)
                orig_name = original_name_by_key.get(att_key, "")
                if orig_name:
                    rerecognized_entries.append(
                        {
                            "attachment_key": att_key,
                            "parent_key": par_key,
                            "original_filename": orig_name,
                            "recognized_parent_title": par_title,
                        }
                    )
            if rerecognized_entries:
                if active_pdf_cache is None:
                    active_pdf_cache = load_pdf_title_cache()
                cache_before = dict(active_pdf_cache)
                _reconcile_post_recognition_titles_batch(
                    zot,
                    rerecognized_entries,
                    pdf_title_cache=active_pdf_cache,
                )
                if active_pdf_cache != cache_before:
                    save_pdf_title_cache(active_pdf_cache)
            if affected_att_keys:
                refreshed_atts = _fetch_zotero_items_by_keys(
                    zot,
                    affected_att_keys,
                    log_prefix="[OCR-META]",
                    item_label="anexo",
                )
                att_by_key.update(refreshed_atts)
            if affected_parent_keys:
                refreshed_parents = _fetch_zotero_items_by_keys(
                    zot,
                    affected_parent_keys,
                    log_prefix="[OCR-META]",
                    item_label="item pai",
                )
                working_parents.update(refreshed_parents)
                parent_items_by_key.update(refreshed_parents)
            if affected_att_keys or affected_parent_keys:
                changed = True
                logging.info(
                    "[OCR-META] Desktop re-recognition completed for %d updated PDF(s).",
                    len(affected_att_keys or affected_parent_keys),
                )
        else:
            logging.warning("[OCR-META] Failed to trigger desktop re-recognition: %s", payload)

    # Phase 2: Python-side title repair + catalog card / ISSN enrichment (works even when Desktop is closed).
    target_attachments: list[dict] = []
    target_parents: dict[str, dict] = {}
    for att_key in unique_keys:
        att = att_by_key.get(att_key)
        if not att or not attachment_is_pdf(att):
            continue
        target_attachments.append(att)
        parent_key = str(att.get('data', {}).get('parentItem') or '').strip()
        if parent_key and parent_key in working_parents:
            target_parents[parent_key] = working_parents[parent_key]

    if not target_attachments or not target_parents:
        return changed

    if active_pdf_cache is None:
        active_pdf_cache = load_pdf_title_cache()
    active_catalog_cache = catalog_card_cache if catalog_card_cache is not None else load_catalog_card_cache()

    repaired = repair_institutional_parent_titles(
        zot,
        target_attachments,
        target_parents,
        stats,
        apply=True,
        include_pdf_fallback=True,
        dismissed_parent_keys=dismissed_parent_keys,
        pdf_title_cache=active_pdf_cache,
    )
    enriched = enrich_fallback_parents_from_catalog_card(
        zot,
        target_attachments,
        target_parents,
        stats,
        apply=True,
        dismissed_parent_keys=dismissed_parent_keys,
        catalog_cache=active_catalog_cache,
    )
    if repaired or enriched:
        changed = True
        parent_items_by_key.update(target_parents)

    repaired_keys = (
        {entry["parent_key"] for entry in repaired}
        | {entry["parent_key"] for entry in enriched}
    )
    sync_title_review_tags(
        zot,
        target_attachments,
        target_parents,
        stats,
        repaired_parent_keys=repaired_keys,
        apply=True,
    )

    if changed:
        enforce_attachment_metadata_filenames(
            zot,
            target_attachments,
            target_parents,
            stats,
            dismissed_parent_keys=dismissed_parent_keys,
        )
        if drive_info_by_att_key:
            for att in target_attachments:
                att_key = str(att.get('key') or att.get('data', {}).get('key') or '').strip()
                drive_entry = drive_info_by_att_key.get(att_key)
                if not drive_entry:
                    continue
                drive_path, drive_hash = drive_entry
                new_filename = os.path.basename(get_filename_from_item(att) or '')
                if new_filename and drive_path and os.path.basename(drive_path) != new_filename:
                    new_drive_path = enforce_drive_canonical_name(drive_path, new_filename, drive_hash, stats)
                    if new_drive_path != drive_path and drive_scan is not None:
                        drive_scan.invalidate()

    return changed


def build_item_by_key(items: list[dict]) -> dict[str, dict]:
    """Indexa itens Zotero por key."""
    indexed: dict[str, dict] = {}
    for item in items:
        data = item.get('data', {})
        key = item.get('key') or data.get('key')
        if key:
            indexed[key] = item
    return indexed


def attachment_metadata_filename(
    attachment_key: str,
    attachment_items_by_key: dict[str, dict],
    parent_items_by_key: dict[str, dict],
) -> str | None:
    """Retorna o nome canônico por metadados para um anexo, quando existir."""
    attachment = attachment_items_by_key.get(attachment_key)
    parent_key = (attachment or {}).get('data', {}).get('parentItem')
    return canonical_parent_pdf_filename(parent_items_by_key.get(parent_key))


def choose_hash_match_entry(
    hash_matches: list[dict],
    drive_name: str,
    attachment_items_by_key: dict[str, dict],
    parent_items_by_key: dict[str, dict],
) -> dict:
    """Prefere match cujo anexo tenha nome canônico derivado de metadados."""
    if not hash_matches:
        return {}

    drive_norm = normalize_filename(drive_name)
    scored: list[tuple[int, int, float, str, dict]] = []
    for entry in hash_matches:
        key = entry.get('key') or ''
        desired = attachment_metadata_filename(key, attachment_items_by_key, parent_items_by_key)
        desired_norm = normalize_filename(desired or '')
        if desired_norm and desired_norm == drive_norm:
            metadata_score = 2
        elif desired_norm:
            metadata_score = 1
        else:
            metadata_score = 0
        copy_score = 0 if is_copy_variant_filename(entry.get('filename') or '') else 1
        modified = 0.0
        parsed = parse_zotero_date((entry.get('info') or {}).get('dateModified') or '')
        if parsed:
            modified = parsed.timestamp()
        scored.append((metadata_score, copy_score, modified, key, entry))

    return max(scored, key=lambda row: row[:4])[-1]


def enforce_attachment_metadata_filenames(
    zot: zotero.Zotero,
    attachments: list[dict],
    parent_items_by_key: dict[str, dict],
    stats: dict,
    *,
    dismissed_parent_keys: Iterable[str] = (),
) -> bool:
    """Força anexos PDF com pai a usarem 'título - sobrenome ano.pdf'."""
    dismissed_set = set(dismissed_parent_keys or ())
    stats.setdefault('canonical_attachment_names', 0)
    candidates: list[dict] = []

    for item in attachments:
        data = item.get('data', {})
        key = item.get('key') or data.get('key')
        parent_key = data.get('parentItem')
        if not key or not parent_key or not attachment_is_pdf(item):
            continue

        parent_item = parent_items_by_key.get(parent_key)
        current_name = os.path.basename(get_filename_from_item(item))
        desired_name = canonical_parent_pdf_filename(parent_item)
        if not desired_name and parent_item and current_name:
            current_stem = re.sub(
                r'(?:\s*-\s*)+$',
                '',
                Path(canonical_duplicate_filename(current_name)).stem.strip(),
            ).strip()
            parent_title = str(parent_item.get('data', parent_item).get('title') or '').strip()
            if (
                parent_title
                and is_meaningful_original_title(parent_title)
                and not is_unverified_bad_parent_title(parent_item)
                and (
                    not is_meaningful_original_title(current_stem)
                    or (
                        is_numbered_section_heading_title(current_stem)
                        and not is_numbered_section_heading_title(parent_title)
                    )
                )
            ):
                safe_stem = sanitize_filename_component(
                    parent_title,
                    CANONICAL_FILENAME_MAX_BYTES - len('.pdf'),
                )
                if safe_stem:
                    desired_name = f"{safe_stem}.pdf"
        if not desired_name:
            continue

        if current_name == desired_name:
            continue
        if parent_key not in dismissed_set and should_skip_institutional_rename(parent_item, current_name):
            logging.info(
                "[CANONICAL-NAME] Keeping current name of '%s' instead of institutional header from parent %s.",
                current_name,
                parent_key,
            )
            continue

        candidates.append(
            {
                "key": key,
                "parent_key": parent_key,
                "item": item,
                "current_name": current_name,
                "desired_name": desired_name,
            }
        )

    if not candidates:
        return False

    confirmed = _flush_attachment_filename_renames_batch(zot, candidates)
    changed = False
    for candidate, _confirmed_info, staged_rename in confirmed:
        if staged_rename is not None and staged_rename[2] == "local":
            stats['renamed_local'] = stats.get('renamed_local', 0) + 1
        stats['canonical_attachment_names'] += 1
        changed = True
        logging.info(
            "[CANONICAL-NAME] Attachment %s normalized from parent %s metadata: '%s' -> '%s'.",
            candidate["key"],
            candidate["parent_key"],
            candidate["current_name"],
            candidate["desired_name"],
        )

    return changed


def copy_to_local_storage(src_path: str, attachment_key: str, known_hash: str | None = None) -> str | None:
    """Garante uma cópia local para o anexo recém-processado."""
    if not LOCAL_COPY_DIR:
        return None

    dest_dir = resolve_local_storage_key_dir(attachment_key)
    if not dest_dir:
        logging.warning("[PATH] Invalid Zotero key rejected in copy_to_local_storage: key=%r", attachment_key)
        return None

    filename = os.path.basename(src_path or "")
    if not is_safe_storage_filename(filename):
        logging.warning(
            "[PATH] Invalid filename rejected in copy_to_local_storage: key=%s src=%r",
            attachment_key,
            src_path,
        )
        return None

    dest_file = resolve_confined_path(dest_dir, filename)
    if not dest_file:
        logging.warning(
            "[PATH] Destination outside allowed boundary in copy_to_local_storage: key=%s src=%r",
            attachment_key,
            src_path,
        )
        return None

    try:
        os.makedirs(LOCAL_COPY_DIR, exist_ok=True)
    except Exception as exc:
        logging.error("[LOCAL-COPY] Failed to prepare local directory '%s': %s", LOCAL_COPY_DIR, exc)
        return None

    if os.path.exists(dest_file):
        logging.info("[LOCAL-COPY] '%s' already exists. No new copy created.", dest_file)
        if known_hash:
            set_cached_hash(dest_file, known_hash, HASH_CACHE)
        return "exists"

    try:
        os.makedirs(dest_dir, exist_ok=True)
        shutil.copy2(src_path, dest_file)
        logging.info("[LOCAL-COPY] File copied to %s", dest_file)
        if known_hash:
            set_cached_hash(dest_file, known_hash, HASH_CACHE)
        else:
            compute_sha256(dest_file)
        return "copied"
    except Exception as exc:
        logging.error("[LOCAL-COPY] Failed to copy '%s' to '%s': %s", src_path, dest_file, exc)
        return None


def set_mtime_from_zotero_date(path: str, date_modified: str | None) -> None:
    """Alinha o mtime de uma cópia materializada com o dateModified do Zotero."""
    parsed = parse_zotero_date(date_modified or "")
    if not parsed:
        return
    timestamp = parsed.timestamp()
    try:
        os.utime(path, (timestamp, timestamp))
    except OSError as exc:
        logging.warning("[ZOT->DRIVE] Could not set mtime of '%s': %s", path, exc)


def _download_zotero_attachment_to_local_file(
    zot: zotero.Zotero,
    item: dict,
    filename: str,
    *,
    backoff_gate: WebCacheBackoffGate | None = None,
) -> str | None:
    """Baixa o arquivo do anexo Zotero para ~/Zotero/storage/<key>/ sem calcular hash.

    Seguro para execução em worker threads: não acessa HASH_CACHE nem usa SIGALRM.
    """
    key = item.get('key')
    if not key or not filename:
        return None

    dest_dir = resolve_local_storage_key_dir(key)
    if not dest_dir:
        logging.warning("[PATH] Invalid Zotero key rejected in download_zotero_attachment_to_local: key=%r", key)
        return None

    if not is_safe_storage_filename(filename):
        logging.warning(
            "[PATH] Invalid filename rejected in download_zotero_attachment_to_local: key=%s filename=%r",
            key,
            filename,
        )
        return None

    dest_file = resolve_confined_path(dest_dir, filename)
    if not dest_file:
        logging.warning(
            "[PATH] Destination outside allowed boundary in download_zotero_attachment_to_local: key=%s filename=%r",
            key,
            filename,
        )
        return None

    if os.path.exists(dest_file):
        return dest_file

    try:
        os.makedirs(dest_dir, exist_ok=True)
        if backoff_gate is not None:
            backoff_gate.wait_if_needed()
        zot.dump(key, filename=filename, path=dest_dir)
    except Exception as exc:
        logging.warning("[ZOT->DRIVE] Failed to download attachment %s from Zotero: %s", key, exc)
        return None

    if not os.path.exists(dest_file):
        logging.warning("[ZOT->DRIVE] Download of attachment %s did not produce expected file: %s", key, dest_file)
        return None

    data = item.get('data', {})
    set_mtime_from_zotero_date(dest_file, data.get('dateModified'))
    logging.info("[ZOT->DRIVE] Attachment %s downloaded to local copy: %s", key, dest_file)
    return dest_file


def download_zotero_attachment_to_local(
    zot: zotero.Zotero,
    item: dict,
    filename: str,
    ) -> str | None:
    """Baixa o arquivo do anexo Zotero para ~/Zotero/storage/<key>/ quando a cópia local falta."""
    dest_file = _download_zotero_attachment_to_local_file(zot, item, filename)
    if dest_file:
        compute_sha256(dest_file)
    return dest_file


WEB_CACHE_COPY_EXCLUDED_FIELDS = {
    "key",
    "version",
    "library",
    "dateAdded",
    "dateModified",
    "collections",
    "relations",
    "parentItem",
    "inPublications",
}


def web_cache_enabled() -> bool:
    """Indica se a cópia limitada para leitura no Zotero Web foi configurada."""
    load_config()
    return bool(WEB_CACHE_GROUP_ID and WEB_CACHE_BUDGET_BYTES > 0)


def _resolve_local_storage_key_dir_from_root(
    local_copy_root: Path | None,
    key: str | None,
) -> str | None:
    """Resolve LOCAL_COPY_DIR/<key> reutilizando local_copy_root pré-resolvido."""
    if local_copy_root is None or not is_safe_zotero_key(key):
        return None
    key_dir_path = os.path.join(str(local_copy_root), key)
    try:
        dir_stat = os.lstat(key_dir_path)
    except OSError:
        return None
    if stat.S_ISDIR(dir_stat.st_mode):
        return key_dir_path
    if stat.S_ISLNK(dir_stat.st_mode):
        confined = _resolve_confined_from_root(local_copy_root, key)
        if confined and os.path.isdir(confined):
            return confined
    return None


def _get_latest_pdf_with_size(key_dir_path: str) -> tuple[str | None, int | None]:
    """Retorna (caminho, size_bytes) do PDF mais recente dentro de um key_dir já confinado."""
    candidates: list[tuple[str, os.DirEntry[str] | None, int | None, float | None]] = []
    key_dir_root: Path | None = None
    try:
        with os.scandir(key_dir_path) as it:
            for entry in it:
                name = entry.name
                if not name.lower().endswith(".pdf"):
                    continue
                if entry.is_symlink():
                    if key_dir_root is None:
                        key_dir_root = Path(key_dir_path)
                    confined = _resolve_confined_from_root(key_dir_root, name)
                    if confined:
                        try:
                            st = os.stat(confined)
                        except OSError:
                            continue
                        if stat.S_ISREG(st.st_mode):
                            candidates.append((confined, None, st.st_size, st.st_mtime))
                elif entry.is_file(follow_symlinks=False):
                    candidates.append((entry.path, entry, None, None))
    except (OSError, ValueError, RuntimeError) as exc:
        logging.warning("[HASH] Failed to list '%s': %s", key_dir_path, exc)
        return None, None

    if not candidates:
        return None, None
    if len(candidates) == 1:
        path, entry, size_bytes, _ = candidates[0]
        if size_bytes is not None:
            return path, size_bytes
        try:
            st = entry.stat(follow_symlinks=False) if entry is not None else os.stat(path)
        except OSError:
            return None, None
        return path, st.st_size

    scored: list[tuple[float, int, str, int]] = []
    for idx, (path, entry, size_bytes, mtime) in enumerate(candidates):
        if size_bytes is None or mtime is None:
            try:
                st = entry.stat(follow_symlinks=False) if entry is not None else os.stat(path)
                size_bytes = st.st_size
                mtime = st.st_mtime
            except OSError:
                continue
        scored.append((mtime, -idx, path, size_bytes))

    if not scored:
        return None, None
    scored.sort(key=itemgetter(0, 1), reverse=True)
    _, _, best_path, best_size = scored[0]
    return best_path, best_size


def _resolve_web_cache_source_with_size(
    item: dict,
    local_copy_root: Path | None,
    target_folder_root: Path | None,
) -> tuple[str | None, int | None]:
    """Resolve (caminho_local, size_bytes) de um anexo dentro das raízes pré-resolvidas."""
    data = item.get("data", {})
    raw_path = str(data.get("path") or "").strip()
    key = item.get("key") or data.get("key")

    if raw_path:
        if "\x00" in raw_path:
            return None, None
        if raw_path.startswith("storage:"):
            filename = raw_path.split(":", 1)[-1]
            if not is_safe_zotero_key(key):
                logging.warning("[PATH] Rejected invalid Zotero key for storage attachment: key=%r", key)
                return None, None
            if not is_safe_storage_filename(filename):
                logging.warning("[PATH] Rejected invalid storage filename: key=%s path=%r", key, raw_path)
                return None, None
            key_dir = _resolve_local_storage_key_dir_from_root(local_copy_root, key)
            if not key_dir:
                return None, None
            candidate = os.path.join(key_dir, filename)
            try:
                file_stat = os.lstat(candidate)
            except OSError:
                file_stat = None
            if file_stat is not None:
                if stat.S_ISREG(file_stat.st_mode):
                    return candidate, file_stat.st_size
                if stat.S_ISLNK(file_stat.st_mode):
                    confined = _resolve_confined_from_root(Path(key_dir), filename)
                    if not confined:
                        logging.warning(
                            "[PATH] Storage attachment path escapes LOCAL_COPY_DIR/%s: path=%r",
                            key,
                            raw_path,
                        )
                        return None, None
                    try:
                        target_stat = os.stat(confined)
                    except OSError:
                        target_stat = None
                    if target_stat is not None and stat.S_ISREG(target_stat.st_mode):
                        return confined, target_stat.st_size
            if data.get("linkMode") == "linked_file":
                return None, None
            return _get_latest_pdf_with_size(key_dir)

        if raw_path.lower().startswith("file:"):
            candidate_path = _parse_file_uri_path(raw_path)
            if not candidate_path:
                logging.warning("[PATH] Rejected invalid file: URI: path=%r", raw_path)
                return None, None
        else:
            candidate_path = raw_path

        resolved = _resolve_confined_from_root(target_folder_root, candidate_path)
        if not resolved:
            logging.warning("[PATH] Rejected linked attachment path outside TARGET_FOLDER: path=%r", raw_path)
            return None, None
        try:
            target_stat = os.stat(resolved)
        except OSError:
            target_stat = None
        if target_stat is not None and stat.S_ISREG(target_stat.st_mode):
            return resolved, target_stat.st_size
        if data.get("linkMode") == "linked_file":
            return None, None
        key_dir = _resolve_local_storage_key_dir_from_root(local_copy_root, key)
        if not key_dir:
            return None, None
        return _get_latest_pdf_with_size(key_dir)

    if data.get("linkMode") == "linked_file":
        return None, None
    key_dir = _resolve_local_storage_key_dir_from_root(local_copy_root, key)
    if not key_dir:
        return None, None
    return _get_latest_pdf_with_size(key_dir)


def build_web_cache_candidates(
    attachments: list[dict],
    parent_items_by_key: dict[str, dict],
    budget_bytes: int | None = None,
    budget_slack_bytes: int = WEB_CACHE_BUDGET_SLACK_BYTES,
    stats: dict | None = None,
) -> list[dict]:
    """Lista PDFs locais da biblioteca principal elegíveis ao cache do Zotero Web.

    Quando ``budget_bytes`` é ``None``, faz varredura completa preservando a ordem de
    entrada. Quando ``budget_bytes`` é positivo, ordena os metadados em memória por
    ``(date_added, source_attachment_key, -index)`` decrescente e resolve arquivos locais
    de forma preguiçosa até preencher o orçamento (parando quando ``remaining_bytes == 0``
    ou ``remaining_bytes <= budget_slack_bytes``). Por padrão ``budget_slack_bytes`` é
    1 MiB (0,37% de 270 MiB) para evitar varrer milhares de PDFs antigos em busca de um
    arquivo mínimo; passe ``budget_slack_bytes=0`` para preenchimento exato da cauda.
    """
    candidates: list[dict] = []
    skipped_unavailable = 0

    if budget_bytes is None:
        local_copy_root = _resolve_confined_root(LOCAL_COPY_DIR)
        target_folder_root = _resolve_confined_root(TARGET_FOLDER)
        for attachment in attachments:
            data = attachment.get("data", {})
            key = attachment.get("key") or data.get("key")
            if not key or not attachment_is_pdf(attachment):
                continue
            local_path, size_bytes = _resolve_web_cache_source_with_size(
                attachment,
                local_copy_root=local_copy_root,
                target_folder_root=target_folder_root,
            )
            if not local_path or size_bytes is None:
                skipped_unavailable += 1
                continue
            parent_key = str(data.get("parentItem") or "")
            parent = parent_items_by_key.get(parent_key)
            date_added = str(data.get("dateAdded") or (parent or {}).get("data", {}).get("dateAdded") or "")
            candidates.append(
                {
                    "source_attachment_key": str(key),
                    "source_parent_key": parent_key,
                    "source_attachment": attachment,
                    "source_parent": parent,
                    "source_md5": str(data.get("md5") or ""),
                    "local_path": local_path,
                    "size_bytes": size_bytes,
                    "date_added": date_added,
                }
            )
        if stats is not None:
            stats["web_cache_skipped_unavailable"] = (
                stats.get("web_cache_skipped_unavailable", 0) + skipped_unavailable
            )
        return candidates

    if budget_bytes <= 0:
        return candidates

    ordered_pdfs: list[tuple[str, str, int, str, dict, dict | None]] = []
    for index, attachment in enumerate(attachments):
        data = attachment.get("data", {})
        key = attachment.get("key") or data.get("key")
        if not key or not attachment_is_pdf(attachment):
            continue
        parent_key = str(data.get("parentItem") or "")
        parent = parent_items_by_key.get(parent_key)
        date_added = str(data.get("dateAdded") or (parent or {}).get("data", {}).get("dateAdded") or "")
        ordered_pdfs.append((date_added, str(key), -index, parent_key, attachment, parent))

    if not ordered_pdfs:
        return candidates

    ordered_pdfs.sort(key=itemgetter(0, 1, 2), reverse=True)

    local_copy_root = _resolve_confined_root(LOCAL_COPY_DIR)
    target_folder_root = _resolve_confined_root(TARGET_FOLDER)
    remaining_bytes = budget_bytes
    effective_slack = max(0, budget_slack_bytes)

    for date_added, source_key, _neg_index, parent_key, attachment, parent in ordered_pdfs:
        local_path, size_bytes = _resolve_web_cache_source_with_size(
            attachment,
            local_copy_root=local_copy_root,
            target_folder_root=target_folder_root,
        )
        if not local_path or size_bytes is None:
            skipped_unavailable += 1
            continue
        if size_bytes <= 0 or size_bytes > remaining_bytes:
            continue
        data = attachment.get("data", {})
        candidates.append(
            {
                "source_attachment_key": source_key,
                "source_parent_key": parent_key,
                "source_attachment": attachment,
                "source_parent": parent,
                "source_md5": str(data.get("md5") or ""),
                "local_path": local_path,
                "size_bytes": size_bytes,
                "date_added": date_added,
            }
        )
        remaining_bytes -= size_bytes
        if remaining_bytes == 0 or remaining_bytes <= effective_slack:
            break

    if stats is not None:
        stats["web_cache_skipped_unavailable"] = (
            stats.get("web_cache_skipped_unavailable", 0) + skipped_unavailable
        )
    return candidates


def select_recent_web_cache_candidates(
    candidates: list[dict],
    budget_bytes: int,
) -> tuple[list[dict], int]:
    """Seleciona PDFs recentes por data de adição sem ultrapassar o orçamento."""
    if budget_bytes <= 0 or not candidates:
        return [], 0

    selected: list[dict] = []
    remaining_bytes = budget_bytes
    heappush = heapq.heappush
    heapreplace = heapq.heapreplace
    batch_size = 32
    direct_sort_threshold = 256
    pool: list[tuple[int, dict]] | None = None

    while True:
        heap: list[tuple[str, str, int, dict]] = []
        heap_len = 0
        min_unseen_size = remaining_bytes + 1
        root_date = ""
        root_key = ""
        root_neg_index = 0

        source = (
            zip(range(0, -len(candidates), -1), candidates)
            if pool is None
            else pool
        )
        for neg_index, candidate in source:
            size_bytes = candidate["size_bytes"]
            if size_bytes <= 0 or size_bytes > remaining_bytes:
                continue
            date_added = candidate["date_added"]
            if heap_len == batch_size:
                if date_added < root_date:
                    if size_bytes < min_unseen_size:
                        min_unseen_size = size_bytes
                elif date_added > root_date:
                    evicted = heapreplace(
                        heap,
                        (date_added, candidate["source_attachment_key"], neg_index, candidate),
                    )
                    evicted_size = evicted[3]["size_bytes"]
                    if evicted_size < min_unseen_size:
                        min_unseen_size = evicted_size
                    root_date, root_key, root_neg_index, _ = heap[0]
                else:
                    source_key = candidate["source_attachment_key"]
                    if source_key > root_key or (
                        source_key == root_key and neg_index > root_neg_index
                    ):
                        evicted = heapreplace(
                            heap,
                            (date_added, source_key, neg_index, candidate),
                        )
                        evicted_size = evicted[3]["size_bytes"]
                        if evicted_size < min_unseen_size:
                            min_unseen_size = evicted_size
                        root_date, root_key, root_neg_index, _ = heap[0]
                    elif size_bytes < min_unseen_size:
                        min_unseen_size = size_bytes
            else:
                heappush(
                    heap,
                    (date_added, candidate["source_attachment_key"], neg_index, candidate),
                )
                heap_len += 1
                if heap_len == batch_size:
                    root_date, root_key, root_neg_index, _ = heap[0]

        if not heap:
            return selected, budget_bytes - remaining_bytes

        heap.sort(reverse=True)
        for _, _, _, candidate in heap:
            size_bytes = candidate["size_bytes"]
            if size_bytes <= remaining_bytes:
                selected.append(candidate)
                remaining_bytes -= size_bytes
                if remaining_bytes == 0:
                    return selected, budget_bytes

        if remaining_bytes < min_unseen_size:
            return selected, budget_bytes - remaining_bytes

        cutoff_date, cutoff_key, cutoff_neg_index, _ = heap[-1]
        next_pool: list[tuple[int, dict]] = []
        cutoff_source = (
            zip(range(0, -len(candidates), -1), candidates)
            if pool is None
            else pool
        )
        for neg_index, candidate in cutoff_source:
            size_bytes = candidate["size_bytes"]
            if size_bytes <= 0 or size_bytes > remaining_bytes:
                continue
            date_added = candidate["date_added"]
            if date_added < cutoff_date:
                next_pool.append((neg_index, candidate))
            elif date_added == cutoff_date:
                source_key = candidate["source_attachment_key"]
                if source_key < cutoff_key or (
                    source_key == cutoff_key and neg_index < cutoff_neg_index
                ):
                    next_pool.append((neg_index, candidate))

        pool = next_pool
        if not pool:
            return selected, budget_bytes - remaining_bytes

        if len(pool) <= direct_sort_threshold:
            tail = [
                (
                    candidate["date_added"],
                    candidate["source_attachment_key"],
                    neg_index,
                    candidate,
                )
                for neg_index, candidate in pool
            ]
            tail.sort(reverse=True)
            for _, _, _, candidate in tail:
                size_bytes = candidate["size_bytes"]
                if size_bytes <= remaining_bytes:
                    selected.append(candidate)
                    remaining_bytes -= size_bytes
                    if remaining_bytes == 0:
                        break
            return selected, budget_bytes - remaining_bytes

        batch_size *= 2


def web_cache_source_marker(item: dict) -> tuple[str, str]:
    """Extrai a chave e o MD5 de origem de um pai criado exclusivamente para o cache."""
    extra = str(item.get("data", {}).get("extra") or "")
    source_key = ""
    source_md5 = ""
    for line in extra.splitlines():
        if line.startswith(WEB_CACHE_SOURCE_EXTRA_PREFIX):
            source_key = line.removeprefix(WEB_CACHE_SOURCE_EXTRA_PREFIX).strip()
        elif line.startswith("Zotero Sync Web Cache source MD5: "):
            source_md5 = line.removeprefix("Zotero Sync Web Cache source MD5: ").strip()
    return source_key, source_md5


def collect_web_cache_parent_items(cache_zot: zotero.Zotero) -> list[dict]:
    """Busca todos os pais marcados pelo sincronizador no grupo de cache."""
    page_size = 100
    start = 0
    items: list[dict] = []
    while True:
        page = cache_zot.top(
            tag=WEB_CACHE_TAG,
            limit=page_size,
            start=start,
            sort="dateAdded",
            direction="desc",
        )
        if not page:
            return items
        items.extend(page)
        if len(page) < page_size:
            return items
        start += page_size


def plan_web_cache_reconciliation(
    selected_candidates: list[dict],
    cached_parent_items: list[dict],
) -> tuple[list[dict], list[dict]]:
    """Retorna PDFs a enviar e pais de cache marcados que podem ser removidos."""
    selected_by_key = {
        candidate["source_attachment_key"]: candidate
        for candidate in selected_candidates
    }
    cached_by_source: dict[str, list[dict]] = {}
    for item in cached_parent_items:
        source_key, _ = web_cache_source_marker(item)
        if source_key:
            cached_by_source.setdefault(source_key, []).append(item)

    additions: list[dict] = []
    removals: list[dict] = []
    for source_key, candidate in selected_by_key.items():
        existing = cached_by_source.pop(source_key, [])
        matching = [
            item for item in existing
            if web_cache_source_marker(item)[1] == candidate["source_md5"]
        ]
        if matching:
            removals.extend(item for item in existing if item is not matching[0])
        else:
            removals.extend(existing)
            additions.append(candidate)
    for stale_items in cached_by_source.values():
        removals.extend(stale_items)
    return additions, removals


def build_web_cache_parent_payload(candidate: dict) -> dict:
    """Clona metadados bibliográficos mínimos para um item que pertence só ao cache."""
    source_parent = candidate.get("source_parent") or {}
    source_data = source_parent.get("data") or {}
    payload = {
        key: value
        for key, value in source_data.items()
        if key not in WEB_CACHE_COPY_EXCLUDED_FIELDS
    }
    attachment_data = candidate["source_attachment"].get("data", {})
    payload["itemType"] = payload.get("itemType") or "document"
    payload["title"] = payload.get("title") or attachment_data.get("title") or attachment_data.get("filename") or candidate["source_attachment_key"]
    tags = list(payload.get("tags") or [])
    if not any(isinstance(tag, dict) and tag.get("tag") == WEB_CACHE_TAG for tag in tags):
        tags.append({"tag": WEB_CACHE_TAG})
    payload["tags"] = tags
    existing_extra = str(payload.get("extra") or "").strip()
    marker_lines = [
        f"{WEB_CACHE_SOURCE_EXTRA_PREFIX}{candidate['source_attachment_key']}",
        f"Zotero Sync Web Cache source MD5: {candidate['source_md5']}",
    ]
    payload["extra"] = "\n".join(line for line in [existing_extra, *marker_lines] if line)
    return payload


def web_cache_upload_succeeded(result: dict | None) -> bool:
    """Aceita upload efetivo ou arquivo já presente no armazenamento do grupo."""
    return bool((result or {}).get("success") or (result or {}).get("unchanged"))


def upload_web_cache_attachment(
    cache_zot: zotero.Zotero,
    local_path: str,
    parent_key: str,
) -> dict:
    """Envia um PDF usando nome relativo no payload e seu diretório como base local."""
    source_path = Path(local_path)
    attachment = cache_zot._attachment_template("imported_file")
    attachment["title"] = source_path.name
    attachment["filename"] = source_path.name
    _zotero, _ = _require_pyzotero()
    return _zotero.Zupload(
        cache_zot,
        [attachment],
        parentid=parent_key,
        basedir=source_path.parent,
    ).upload()


def _resolve_clamped_workers(
    workers: int | None,
    env_var: str,
    default: int,
    min_workers: int,
    max_workers: int,
) -> int:
    """Resolve e limita a contagem de workers com fallback de variável de ambiente."""
    if workers is None:
        raw_env = os.environ.get(env_var, "").strip()
        effective = get_env_int(env_var, default) if raw_env else default
    else:
        effective = workers
    return max(min_workers, min(max_workers, effective))


def resolve_web_cache_upload_workers(workers: int | None = None) -> int:
    """Resolve e limita a concorrência de uploads do web cache entre 1 e 8 workers."""
    return _resolve_clamped_workers(
        workers,
        env_var="ZOTERO_WEB_CACHE_UPLOAD_WORKERS",
        default=WEB_CACHE_UPLOAD_WORKERS,
        min_workers=WEB_CACHE_UPLOAD_WORKERS_MIN,
        max_workers=WEB_CACHE_UPLOAD_WORKERS_MAX,
    )


def resolve_materialize_download_workers(workers: int | None = None) -> int:
    """Resolve e limita a concorrência de downloads de materialização entre 1 e 8 workers."""
    return _resolve_clamped_workers(
        workers,
        env_var="ZOTERO_MATERIALIZE_DOWNLOAD_WORKERS",
        default=MATERIALIZE_DOWNLOAD_WORKERS,
        min_workers=MATERIALIZE_DOWNLOAD_WORKERS_MIN,
        max_workers=MATERIALIZE_DOWNLOAD_WORKERS_MAX,
    )


class WebCacheBackoffGate:
    """Coordena janelas de backoff/rate-limit (HTTP 429 / Backoff) entre workers."""

    def __init__(
        self,
        clock: Callable[[], float] = time.monotonic,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        self._clock = clock
        self._sleep = sleep_fn
        self._lock = threading.Lock()
        self._until = 0.0

    def trigger(self, duration: str | float) -> float:
        """Registra uma janela de backoff compartilhada para todos os workers."""
        try:
            seconds = float(duration)
        except (TypeError, ValueError):
            return 0.0
        if seconds <= 0.0:
            return 0.0
        with self._lock:
            now = self._clock()
            target = now + seconds
            if target > self._until:
                self._until = target
            return max(0.0, self._until - now)

    def wait_if_needed(self) -> float:
        """Aguarda até o término da janela de backoff ativa, se houver."""
        total_slept = 0.0
        while True:
            with self._lock:
                remaining = self._until - self._clock()
            if remaining <= 0.0:
                return total_slept
            self._sleep(remaining)
            total_slept += remaining

    def attach(self, zot: zotero.Zotero) -> zotero.Zotero:
        """Vincula _set_backoff e _check_backoff de um cliente Pyzotero ao gate."""
        original_set = getattr(zot, "_set_backoff", None)

        def _shared_set_backoff(duration: str | float) -> None:
            self.trigger(duration)
            if callable(original_set):
                original_set(duration)

        def _shared_check_backoff() -> None:
            self.wait_if_needed()

        zot._set_backoff = _shared_set_backoff
        zot._check_backoff = _shared_check_backoff
        return zot


def _create_web_cache_client(
    backoff_gate: WebCacheBackoffGate | None = None,
) -> zotero.Zotero:
    """Cria uma instância dedicada de zotero.Zotero para o grupo de web cache."""
    _zotero, _ = _require_pyzotero()
    client = _zotero.Zotero(
        WEB_CACHE_GROUP_ID,
        "group",
        API_KEY,
        upload_timeout=resolve_pyzotero_upload_timeout(),
    )
    if backoff_gate is not None:
        backoff_gate.attach(client)
    return client


def _create_materialize_download_client(
    source_zot: zotero.Zotero,
    backoff_gate: WebCacheBackoffGate | None = None,
) -> zotero.Zotero:
    """Cria uma instância dedicada de zotero.Zotero para download paralelo em worker thread."""
    library_id = getattr(source_zot, "library_id", None) or LIBRARY_ID
    raw_library_type = getattr(source_zot, "library_type", None) or LIBRARY_TYPE
    if raw_library_type == "users":
        library_type = "user"
    elif raw_library_type == "groups":
        library_type = "group"
    else:
        library_type = raw_library_type
    api_key = getattr(source_zot, "api_key", None) or API_KEY
    upload_timeout = getattr(source_zot, "upload_timeout", None)
    if upload_timeout is None:
        upload_timeout = resolve_pyzotero_upload_timeout()
    zotero_mod, _ = _require_pyzotero()
    client = zotero_mod.Zotero(
        library_id,
        library_type,
        api_key,
        upload_timeout=upload_timeout,
    )
    if backoff_gate is not None:
        backoff_gate.attach(client)
    return client


def _close_zotero_client(zot: zotero.Zotero) -> None:
    """Fecha com segurança o cliente HTTP subjacente de uma instância Pyzotero."""
    http_client = getattr(zot, "client", None)
    close_fn = getattr(http_client, "close", None)
    if callable(close_fn):
        try:
            close_fn()
        except Exception:
            pass


def _run_with_zotero_worker_pool(
    items: Sequence[Any],
    *,
    max_workers: int,
    client_factory: Callable[[], Any],
    task_fn: Callable[[Any, Any], Any],
) -> Iterable[Any]:
    """Executa tarefas em paralelo com um cliente Zotero por thread e teardown garantido."""
    if not items:
        return
    thread_local = threading.local()
    worker_clients: list[Any] = []
    clients_lock = threading.Lock()

    def _get_worker_client() -> Any:
        client = getattr(thread_local, "zot", None)
        if client is None:
            client = client_factory()
            thread_local.zot = client
            with clients_lock:
                worker_clients.append(client)
        return client

    def _run_item(item: Any) -> Any:
        return task_fn(_get_worker_client(), item)

    pool_size = min(max_workers, len(items))
    try:
        with ThreadPoolExecutor(max_workers=pool_size) as executor:
            futures = [executor.submit(_run_item, item) for item in items]
            for future in as_completed(futures):
                yield future.result()
    finally:
        for client in worker_clients:
            _close_zotero_client(client)


def _chunked(items: list, size: int):
    """Divide uma lista em blocos de tamanho máximo `size`."""
    effective_size = max(1, int(size))
    for start in range(0, len(items), effective_size):
        yield items[start : start + effective_size]


def _resolve_library_version(
    zot: zotero.Zotero,
    *,
    fallback_fetch: bool = False,
) -> int | None:
    """Obtém a versão atual da biblioteca a partir da última resposta ou da API."""
    version = _extract_last_modified_version(zot)
    if version is not None:
        return version
    if fallback_fetch:
        lmv_fn = getattr(zot, "last_modified_version", None)
        if callable(lmv_fn):
            try:
                fetched = lmv_fn()
            except Exception:
                return None
            if not isinstance(fetched, bool) and isinstance(fetched, (int, str)):
                try:
                    return int(fetched)
                except (TypeError, ValueError):
                    return None
    return None


def delete_web_cache_parent(cache_zot: zotero.Zotero, parent: dict) -> None:
    """Remove somente um pai anteriormente marcado como cache, com seus filhos."""
    cache_zot.delete_item(parent)


def _delete_single_web_cache_parent(
    cache_zot: zotero.Zotero,
    parent: dict,
    *,
    library_version: int | None,
    log_prefix: str,
) -> tuple[bool, int | None]:
    """Remove um único pai de cache e retorna (sucesso, library_version atualizado)."""
    try:
        delete_web_cache_parent(cache_zot, parent)
        next_version = _extract_last_modified_version(cache_zot)
        if next_version is not None:
            library_version = next_version
        return True, library_version
    except Exception as exc:
        logging.error(
            "[WEB-CACHE] %s key=%s: %s",
            log_prefix,
            parent.get("key") if isinstance(parent, dict) else parent,
            exc,
        )
        return False, library_version


def delete_web_cache_parents_batch(
    cache_zot: zotero.Zotero,
    parents: list[dict],
    *,
    batch_size: int = WEB_CACHE_BATCH_SIZE,
    last_modified: int | None = None,
    log_prefix: str = "Failed to remove cache item",
) -> tuple[int, int, int | None]:
    """Remove pais de cache em lotes de até 50 itens com fallback unitário."""
    if not parents:
        return 0, 0, last_modified

    library_version = last_modified
    if library_version is None and len(parents) > 1:
        library_version = _resolve_library_version(cache_zot, fallback_fetch=True)
    if library_version is None and len(parents) > 1:
        versions = [
            int(p["version"])
            for p in parents
            if isinstance(p, dict)
            and not isinstance(p.get("version"), bool)
            and isinstance(p.get("version"), int)
        ]
        if versions:
            library_version = max(versions)

    removed_count = 0
    error_count = 0
    chunks = list(_chunked(parents, min(WEB_CACHE_BATCH_SIZE, max(1, batch_size))))
    total_chunks = len(chunks)

    for chunk_index, chunk in enumerate(chunks):
        if len(chunk) == 1:
            deleted, library_version = _delete_single_web_cache_parent(
                cache_zot,
                chunk[0],
                library_version=library_version,
                log_prefix=log_prefix,
            )
            if deleted:
                removed_count += 1
            else:
                error_count += 1
            continue

        try:
            if library_version is not None:
                cache_zot.delete_item(chunk, last_modified=library_version)
            else:
                cache_zot.delete_item(chunk)
            removed_count += len(chunk)
            next_version = _extract_last_modified_version(cache_zot)
            if next_version is not None:
                library_version = next_version
            elif chunk_index + 1 < total_chunks:
                refreshed = _resolve_library_version(cache_zot, fallback_fetch=True)
                if refreshed is not None:
                    library_version = refreshed
        except Exception as batch_exc:
            logging.warning(
                "[WEB-CACHE] Batch deletion (%d items) failed (%s); falling back to single-item deletion.",
                len(chunk),
                batch_exc,
            )
            for parent in chunk:
                deleted, library_version = _delete_single_web_cache_parent(
                    cache_zot,
                    parent,
                    library_version=library_version,
                    log_prefix=log_prefix,
                )
                if deleted:
                    removed_count += 1
                else:
                    error_count += 1
            if chunk_index + 1 < total_chunks:
                refreshed = _resolve_library_version(cache_zot, fallback_fetch=True)
                if refreshed is not None:
                    library_version = refreshed

    return removed_count, error_count, library_version


def create_web_cache_parents_batch(
    cache_zot: zotero.Zotero,
    candidates: list[dict],
    *,
    batch_size: int = WEB_CACHE_BATCH_SIZE,
    timeout: int | float = WEB_CACHE_CREATE_ITEMS_TIMEOUT_SECONDS,
) -> tuple[list[tuple[dict, str, dict | None]], int]:
    """Cria pais de cache em lotes de até 50 itens e mapeia chaves por índice."""
    created: list[tuple[dict, str, dict | None]] = []
    error_count = 0
    effective_batch = min(WEB_CACHE_BATCH_SIZE, max(1, batch_size))

    for chunk in _chunked(candidates, effective_batch):
        payloads = [build_web_cache_parent_payload(candidate) for candidate in chunk]
        try:
            result = cache_zot.create_items(payloads, timeout=timeout)
        except Exception as exc:
            error_count += len(chunk)
            logging.error(
                "[WEB-CACHE] Failed to create batch of %d cache parents: %s",
                len(chunk),
                exc,
            )
            continue

        result_dict = result if isinstance(result, dict) else {}
        success_map = result_dict.get("success")
        if not isinstance(success_map, dict):
            success_map = {}
        successful_map = result_dict.get("successful")
        if not isinstance(successful_map, dict):
            successful_map = {}
        failed_map = result_dict.get("failed")
        if not isinstance(failed_map, dict):
            failed_map = {}

        for idx, candidate in enumerate(chunk):
            idx_str = str(idx)
            parent_key = success_map.get(idx_str)
            if parent_key is None:
                parent_key = success_map.get(idx)
            if parent_key:
                parent_item = successful_map.get(idx_str)
                if parent_item is None:
                    parent_item = successful_map.get(idx)
                created.append(
                    (
                        candidate,
                        str(parent_key),
                        parent_item if isinstance(parent_item, dict) else None,
                    )
                )
            else:
                failure_detail = failed_map.get(idx_str)
                if failure_detail is None:
                    failure_detail = failed_map.get(idx)
                error_count += 1
                logging.error(
                    "[WEB-CACHE] Failed to copy attachment %s to cache: %s",
                    candidate["source_attachment_key"],
                    failure_detail or "A API não retornou chave para o pai do cache.",
                )

    return created, error_count


def reconcile_zotero_web_cache(
    attachments: list[dict],
    parent_items_by_key: dict[str, dict],
    stats: dict,
) -> None:
    """Mantém a cópia recente e limitada para leitura web em grupo privado separado."""
    stats.setdefault("web_cache_selected", 0)
    stats.setdefault("web_cache_selected_bytes", 0)
    stats.setdefault("web_cache_uploaded", 0)
    stats.setdefault("web_cache_removed", 0)
    stats.setdefault("web_cache_errors", 0)
    stats.setdefault("web_cache_skipped_unavailable", 0)
    if not web_cache_enabled():
        return

    candidates = build_web_cache_candidates(
        attachments,
        parent_items_by_key,
        budget_bytes=WEB_CACHE_BUDGET_BYTES,
        stats=stats,
    )
    selected, selected_bytes = select_recent_web_cache_candidates(
        candidates,
        WEB_CACHE_BUDGET_BYTES,
    )
    stats["web_cache_selected"] = len(selected)
    stats["web_cache_selected_bytes"] = selected_bytes

    backoff_gate = WebCacheBackoffGate()
    cache_zot = _create_web_cache_client(backoff_gate)
    cached_parents = collect_web_cache_parent_items(cache_zot)
    library_version = _resolve_library_version(cache_zot)
    additions, removals = plan_web_cache_reconciliation(selected, cached_parents)

    if removals:
        removed_count, remove_errors, library_version = delete_web_cache_parents_batch(
            cache_zot,
            removals,
            last_modified=library_version,
        )
        stats["web_cache_removed"] += removed_count
        stats["web_cache_errors"] += remove_errors

    if not additions:
        return

    created_parents, create_errors = create_web_cache_parents_batch(cache_zot, additions)
    stats["web_cache_errors"] += create_errors
    if not created_parents:
        return

    failed_parents: list[tuple[str, dict | None]] = []
    worker_count = resolve_web_cache_upload_workers()

    def _upload_one(
        worker_zot: zotero.Zotero,
        candidate: dict,
        parent_key: str,
        parent_item: dict | None,
    ) -> tuple[dict, str, dict | None, Exception | None]:
        try:
            backoff_gate.wait_if_needed()
            result = upload_web_cache_attachment(
                worker_zot,
                candidate["local_path"],
                parent_key,
            )
            if not web_cache_upload_succeeded(result):
                raise RuntimeError(f"PDF upload to cache failed: {result!r}")
            return candidate, parent_key, parent_item, None
        except Exception as exc:
            return candidate, parent_key, parent_item, exc

    def _record_upload_outcome(
        candidate: dict,
        parent_key: str,
        parent_item: dict | None,
        exc: Exception | None,
    ) -> None:
        if exc is None:
            stats["web_cache_uploaded"] += 1
        else:
            stats["web_cache_errors"] += 1
            logging.error(
                "[WEB-CACHE] Failed to copy attachment %s to cache: %s",
                candidate["source_attachment_key"],
                exc,
            )
            failed_parents.append((parent_key, parent_item))

    if worker_count <= 1 or len(created_parents) <= 1:
        for candidate, parent_key, parent_item in created_parents:
            _record_upload_outcome(
                *_upload_one(cache_zot, candidate, parent_key, parent_item)
            )
    else:
        for outcome in _run_with_zotero_worker_pool(
            created_parents,
            max_workers=worker_count,
            client_factory=lambda: _create_web_cache_client(backoff_gate),
            task_fn=lambda worker_zot, entry: _upload_one(worker_zot, *entry),
        ):
            _record_upload_outcome(*outcome)

    if failed_parents:
        parents_to_delete: list[dict] = []
        for parent_key, parent_item in failed_parents:
            if (
                isinstance(parent_item, dict)
                and parent_item.get("key")
                and parent_item.get("version") is not None
            ):
                parents_to_delete.append(parent_item)
                continue
            try:
                fetched_parent = cache_zot.item(parent_key)
                if isinstance(fetched_parent, dict):
                    parents_to_delete.append(fetched_parent)
            except Exception as cleanup_exc:
                logging.error(
                    "[WEB-CACHE] Failed to clean up incomplete parent %s: %s",
                    parent_key,
                    cleanup_exc,
                )

        if parents_to_delete:
            cleanup_version = None
            if len(parents_to_delete) > 1:
                lmv_fn = getattr(cache_zot, "last_modified_version", None)
                if callable(lmv_fn):
                    try:
                        fetched_version = lmv_fn()
                        if not isinstance(fetched_version, bool) and isinstance(fetched_version, (int, str)):
                            cleanup_version = int(fetched_version)
                    except Exception:
                        cleanup_version = None
            if cleanup_version is None:
                cleanup_version = _resolve_library_version(cache_zot)
            delete_web_cache_parents_batch(
                cache_zot,
                parents_to_delete,
                last_modified=cleanup_version,
                log_prefix="Failed to clean up incomplete parent",
            )
def build_drive_hash_index(
    directory: str,
    pdf_paths: list[str],
    stats: dict | None = None,
    stat_lookup: Callable[[str], os.stat_result | None] | None = None,
) -> dict[str, list[dict]]:
    """Indexa PDFs do drive por hash SHA-256 a partir de uma lista já coletada."""
    hash_index: dict[str, list[dict]] = {}
    for path in pdf_paths:
        cached_stat = stat_lookup(path) if stat_lookup is not None else None
        if cached_stat is not None:
            file_hash = compute_sha256(path, stat_result=cached_stat)
        else:
            file_hash = compute_sha256(path)
        if not file_hash:
            if stats is not None:
                stats['recoverable_hash_skips'] = stats.get('recoverable_hash_skips', 0) + 1
            logging.warning("[ZOT->DRIVE] Recoverable hash skip during final index: %s", path)
            continue

        filename = os.path.basename(path)
        relative_path = relpath_from_root(directory, path)
        if cached_stat is not None:
            mtime = cached_stat.st_mtime
        else:
            try:
                mtime = os.path.getmtime(path)
            except OSError:
                mtime = 0.0
        hash_index.setdefault(file_hash, []).append({
            'path': path,
            'filename': filename,
            'relative_path': relative_path,
            'mtime': mtime,
        })
    return hash_index


def build_drive_name_path_indexes(
    directory: str,
    pdf_paths: list[str] | None = None,
) -> tuple[dict[str, str], dict[str, str], dict[str, str], dict[str, str]]:
    """Indexa o drive por nome e caminho relativo sem calcular hash."""
    name_index: dict[str, str] = {}
    aggressive_index: dict[str, str] = {}
    path_index: dict[str, str] = {}
    path_aggressive_index: dict[str, str] = {}
    temp_stats = {'folder_total_pdfs': 0, 'folder_checked_pdfs': 0}
    if pdf_paths is None:
        pdf_paths = collect_all_pdfs(directory, temp_stats)
    for path in pdf_paths:
        filename = os.path.basename(path)
        relative_path = relpath_from_root(directory, path)
        norm = normalize_filename(filename)
        norm_aggressive = normalize_aggressive(filename)
        rel_norm = normalize_relative_path_key(relative_path)
        rel_agg = normalize_relative_path_aggressive_key(relative_path)
        if norm and norm not in name_index:
            name_index[norm] = path
        if norm_aggressive and norm_aggressive not in aggressive_index:
            aggressive_index[norm_aggressive] = path
        if rel_norm and rel_norm not in path_index:
            path_index[rel_norm] = path
        if rel_agg and rel_agg not in path_aggressive_index:
            path_aggressive_index[rel_agg] = path
    return name_index, aggressive_index, path_index, path_aggressive_index


def _resolve_drive_indexes(
    target_folder: str,
    drive_paths: list[str],
    drive_indexes: tuple[dict, dict, dict, dict] | None = None,
) -> tuple[dict, dict, dict, dict]:
    """Return precomputed Drive indexes or build them from target_folder and drive_paths."""
    if drive_indexes is not None:
        return drive_indexes
    return build_drive_name_path_indexes(target_folder, drive_paths)


def _resolve_attachment_drive_path(
    att: dict,
    filename: str,
    target_folder: str,
    parent_items_by_key: dict[str, dict],
    collection_by_key: dict[str, dict],
    drive_indexes: tuple[dict, dict, dict, dict],
) -> tuple[str, str] | None:
    """Resolve an attachment's Drive path and root-relative path via four-tier lookup."""
    (
        drive_name_index,
        drive_aggressive_index,
        drive_path_index,
        drive_path_aggressive_index,
    ) = drive_indexes
    expected_loc = attachment_target_location(
        att,
        filename,
        parent_items_by_key,
        collection_by_key,
    )
    expected_rel = expected_loc.get("relative_path") or filename
    matched_drive_path = (
        drive_path_index.get(normalize_relative_path_key(expected_rel))
        or drive_path_aggressive_index.get(normalize_relative_path_aggressive_key(expected_rel))
        or drive_name_index.get(normalize_filename(filename))
        or drive_aggressive_index.get(normalize_aggressive(filename))
    )
    if not matched_drive_path:
        return None
    return matched_drive_path, relpath_from_root(target_folder, matched_drive_path)


def materialize_zotero_attachments_to_drive(
    zot: zotero.Zotero,
    attachments: list[dict],
    parent_items_by_key: dict[str, dict],
    collection_by_key: dict[str, dict],
    drive_name_index: dict,
    drive_aggressive_index: dict,
    drive_path_index: dict,
    drive_path_aggressive_index: dict,
    drive_hash_index: dict | Callable[[], dict],
    key_to_path: dict[str, str],
    stats: dict,
    tie_conflicts: list[dict[str, str]],
    *,
    download_workers: int | None = None,
    worker_client_factory: Callable[[WebCacheBackoffGate], zotero.Zotero] | None = None,
    backoff_gate: WebCacheBackoffGate | None = None,
    ) -> None:
    """Materializa no drive PDFs conhecidos pelo Zotero respeitando caminhos de coleção."""
    resolved_drive_hash_index: dict | None = None if callable(drive_hash_index) else drive_hash_index

    def get_drive_hash_index() -> dict:
        nonlocal resolved_drive_hash_index
        if resolved_drive_hash_index is None:
            resolved_drive_hash_index = drive_hash_index()
        return resolved_drive_hash_index

    canonical_name_cache: dict[str, str | None] = {}
    protected_canonical_names: set[str] | None = None
    resolved_target_root: Path | None = None
    target_root_resolved = False

    def get_canonical_parent_pdf_filename(parent_key: object) -> str | None:
        if not isinstance(parent_key, str) or not parent_key:
            return None
        if parent_key not in canonical_name_cache:
            parent_item = parent_items_by_key.get(parent_key)
            canonical_name_cache[parent_key] = (
                canonical_parent_pdf_filename(parent_item) if parent_item else None
            )
        return canonical_name_cache[parent_key]

    def get_protected_canonical_names() -> set[str]:
        nonlocal protected_canonical_names
        if protected_canonical_names is None:
            names: set[str] = set()
            for attachment in attachments:
                attachment_data = attachment.get('data', {})
                desired = get_canonical_parent_pdf_filename(attachment_data.get('parentItem'))
                if desired:
                    names.add(normalize_filename(desired))
            protected_canonical_names = names
        return protected_canonical_names

    def get_resolved_target_root() -> Path | None:
        nonlocal resolved_target_root, target_root_resolved
        if not target_root_resolved:
            target_root_resolved = True
            if TARGET_FOLDER:
                try:
                    base_str = str(TARGET_FOLDER).strip()
                    if base_str and "\x00" not in base_str:
                        resolved_target_root = Path(base_str).expanduser().resolve()
                except (OSError, ValueError, RuntimeError):
                    resolved_target_root = None
        return resolved_target_root

    resolved_drive_paths: dict[str, str] = {}

    def resolve_attachment_target(
        item: dict,
        seen_keys: set[str],
        *,
        log_rejections: bool,
    ) -> tuple[dict, str, str, str | None, str, str, str, str] | None:
        data = item.get('data', {})
        key = item.get('key')
        if not key or key in seen_keys:
            return None
        seen_keys.add(key)
        if not is_safe_zotero_key(key):
            if log_rejections:
                logging.warning(
                    "[PATH] Invalid Zotero key rejected in materialize_zotero_attachments_to_drive: key=%r",
                    key,
                )
            return None

        filename = get_filename_from_item(item)
        if not filename or not filename.lower().endswith('.pdf'):
            return None
        filename = os.path.basename(filename)
        metadata_filename = get_canonical_parent_pdf_filename(data.get('parentItem'))
        if metadata_filename:
            filename = metadata_filename

        location = attachment_target_location(
            item,
            filename,
            parent_items_by_key,
            collection_by_key,
        )
        desired_relpath = location["relative_path"]
        rel_norm = normalize_relative_path_key(desired_relpath)
        rel_aggressive = normalize_relative_path_aggressive_key(desired_relpath)
        if (rel_norm and rel_norm in drive_path_index) or (
            rel_aggressive and rel_aggressive in drive_path_aggressive_index
        ):
            return None

        desired_drive_path = resolved_drive_paths.get(key) or resolve_confined_path(
            TARGET_FOLDER,
            desired_relpath,
            resolved_base_root=get_resolved_target_root(),
        )
        if not desired_drive_path:
            if log_rejections:
                logging.warning(
                    "[PATH] Drive destination path outside allowed boundary rejected: key=%s relpath=%r",
                    key,
                    desired_relpath,
                )
            return None
        resolved_drive_paths[key] = desired_drive_path
        return (
            data,
            key,
            filename,
            metadata_filename,
            desired_relpath,
            rel_norm,
            rel_aggressive,
            desired_drive_path,
        )

    def sync_zotero_and_local_attachment_name(
        item: dict,
        key: str,
        local_path: str,
        target_name: str,
    ) -> str:
        current_zotero_name = os.path.basename(get_filename_from_item(item))
        working_item = None
        if current_zotero_name != target_name or os.path.basename(local_path) != target_name:
            working_item = _shallow_copy_attachment_item(item)
        if current_zotero_name != target_name:
            if update_zotero_attachment_filename(zot, key, target_name, working_item):
                stats['canonical_attachment_names'] += 1
            if working_item is not None:
                working_data = working_item.setdefault('data', {})
                working_data['filename'] = target_name
                working_data['title'] = target_name
        if os.path.basename(local_path) != target_name:
            updated_path = rename_local_attachment(zot, key, local_path, target_name, item=working_item)
            if updated_path != local_path:
                key_to_path[key] = updated_path
                local_path = updated_path
                stats['renamed_local'] += 1
        return local_path

    def sync_drive_canonical_name(
        drive_entry: dict,
        drive_path: str,
        target_name: str,
        local_hash: str,
        norm: str,
        norm_aggressive: str,
        log_message: str,
    ) -> None:
        new_path = enforce_drive_canonical_name(drive_path, target_name, local_hash, stats)
        if new_path != drive_path:
            drive_entry['path'] = new_path
            drive_entry['filename'] = os.path.basename(new_path)
            drive_entry['mtime'] = os.path.getmtime(new_path)
            drive_name_index[norm] = new_path
            drive_aggressive_index[norm_aggressive] = new_path
            logging.info(log_message, target_name)

    # Fase 1: varredura em ordem original para coletar downloads ausentes (deduplicados por chave e caminho)
    phase1_seen_keys: set[str] = set()
    planned_rel_norms: set[str] = set()
    planned_rel_aggressives: set[str] = set()
    planned_downloads: list[tuple[str, dict, str]] = []

    for item in attachments:
        resolved_target = resolve_attachment_target(
            item,
            phase1_seen_keys,
            log_rejections=False,
        )
        if resolved_target is None:
            continue
        (
            _data,
            key,
            filename,
            _metadata_filename,
            _desired_relpath,
            rel_norm,
            rel_aggressive,
            _desired_drive_path,
        ) = resolved_target

        if (rel_norm and rel_norm in planned_rel_norms) or (
            rel_aggressive and rel_aggressive in planned_rel_aggressives
        ):
            continue

        local_key_dir = resolve_local_storage_key_dir(key)
        local_path = key_to_path.get(key) or (get_latest_pdf_path(local_key_dir) if local_key_dir else None)
        if rel_norm:
            planned_rel_norms.add(rel_norm)
        if rel_aggressive:
            planned_rel_aggressives.add(rel_aggressive)
        if local_path and os.path.exists(local_path):
            continue

        planned_downloads.append((key, item, filename))

    prefetched_downloads: dict[str, str | None] = {}
    effective_workers = resolve_materialize_download_workers(download_workers)
    effective_factory: Callable[[WebCacheBackoffGate], Any] | None
    if worker_client_factory is not None:
        effective_factory = worker_client_factory
    elif effective_workers > 1 and len(planned_downloads) > 1:
        zotero_mod, _ = _require_pyzotero()
        if isinstance(zot, zotero_mod.Zotero):
            def _default_worker_client_factory(gate: WebCacheBackoffGate) -> Any:
                return _create_materialize_download_client(zot, gate)

            effective_factory = _default_worker_client_factory
        else:
            effective_factory = None
    else:
        effective_factory = None

    if effective_workers > 1 and len(planned_downloads) > 1 and effective_factory is not None:
        active_backoff_gate = backoff_gate if backoff_gate is not None else WebCacheBackoffGate()

        def _worker_download(
            worker_zot: zotero.Zotero,
            entry: tuple[str, dict, str],
        ) -> tuple[str, str | None]:
            key, item, filename = entry
            try:
                downloaded = _download_zotero_attachment_to_local_file(
                    worker_zot,
                    item,
                    filename,
                    backoff_gate=active_backoff_gate,
                )
                return key, downloaded
            except Exception as exc:
                logging.warning("[ZOT->DRIVE] Failed to download attachment %s from Zotero: %s", key, exc)
                return key, None

        total_planned_downloads = len(planned_downloads)
        completed_downloads = 0
        for dl_key, dl_path in _run_with_zotero_worker_pool(
            planned_downloads,
            max_workers=effective_workers,
            client_factory=lambda: effective_factory(active_backoff_gate),
            task_fn=_worker_download,
        ):
            prefetched_downloads[dl_key] = dl_path
            completed_downloads += 1
            if should_publish_progress_update(completed_downloads, total_planned_downloads):
                stage_params = {"current": completed_downloads, "total": total_planned_downloads}
                publish_sync_status(
                    stats,
                    "running",
                    i18n.t("sync.stage.downloading_attachment_progress", **stage_params),
                    phase="materialize_downloads",
                    stage_key="stage.downloading_attachment_progress",
                    stage_params=stage_params,
                    phase_progress=build_phase_progress(
                        "determinate",
                        completed=completed_downloads,
                        total=total_planned_downloads,
                        label=i18n.t("sync.progress.attachments_downloaded"),
                        label_key="progress.attachments_downloaded",
                    ),
                )

    # Fase 2: commit determinístico na thread principal em ordem original
    seen_keys: set[str] = set()
    total_sequential_downloads = len(planned_downloads)
    sequential_downloads_done = 0

    for item in attachments:
        resolved_target = resolve_attachment_target(
            item,
            seen_keys,
            log_rejections=True,
        )
        if resolved_target is None:
            continue
        (
            data,
            key,
            filename,
            metadata_filename,
            desired_relpath,
            rel_norm,
            rel_aggressive,
            desired_drive_path,
        ) = resolved_target

        norm = normalize_filename(filename)
        norm_aggressive = normalize_aggressive(filename)
        if key in prefetched_downloads:
            local_path = prefetched_downloads[key]
            if local_path:
                stats['downloaded_zotero'] += 1
                stats['local_copies'] += 1
        else:
            local_key_dir = resolve_local_storage_key_dir(key)
            local_path = key_to_path.get(key) or (get_latest_pdf_path(local_key_dir) if local_key_dir else None)
            if not local_path or not os.path.exists(local_path):
                local_path = download_zotero_attachment_to_local(zot, item, filename)
                if local_path:
                    stats['downloaded_zotero'] += 1
                    stats['local_copies'] += 1
                if total_sequential_downloads > 0:
                    sequential_downloads_done += 1
                    if should_publish_progress_update(sequential_downloads_done, total_sequential_downloads):
                        stage_params = {"current": sequential_downloads_done, "total": total_sequential_downloads}
                        publish_sync_status(
                            stats,
                            "running",
                            i18n.t("sync.stage.downloading_attachment_progress", **stage_params),
                            phase="materialize_downloads",
                            stage_key="stage.downloading_attachment_progress",
                            stage_params=stage_params,
                            phase_progress=build_phase_progress(
                                "determinate",
                                completed=sequential_downloads_done,
                                total=total_sequential_downloads,
                                label=i18n.t("sync.progress.attachments_downloaded"),
                                label_key="progress.attachments_downloaded",
                            ),
                        )

        if not local_path or not os.path.exists(local_path):
            stats['errors'] += 1
            logging.warning(
                "[ZOT->DRIVE] Attachment %s exists in Zotero, but neither local file nor download is available. Not materialized.",
                key,
            )
            continue

        local_hash = compute_sha256(local_path)
        if not local_hash:
            stats['errors'] += 1
            logging.warning("[ZOT->DRIVE] Could not compute hash of local source for attachment %s.", key)
            continue

        active_drive_hash_index = get_drive_hash_index()
        hash_matches = active_drive_hash_index.get(local_hash, [])
        if hash_matches:
            drive_entry = max(hash_matches, key=lambda entry: entry.get('mtime', 0.0))
            drive_path = drive_entry['path']
            drive_name = drive_entry['filename']
            drive_mtime = drive_entry.get('mtime', 0.0)
            drive_relative_path = drive_entry.get('relative_path') or relpath_from_root(TARGET_FOLDER, drive_path)
            zotero_date_modified = parse_zotero_date(data.get('dateModified', ''))
            zotero_mtime = zotero_date_modified.timestamp() if zotero_date_modified else os.path.getmtime(local_path)

            if drive_name == filename and drive_relative_path == desired_relpath:
                continue
            drive_norm = normalize_filename(drive_name)
            if (
                metadata_filename
                and drive_norm != normalize_filename(metadata_filename)
                and drive_norm in get_protected_canonical_names()
            ):
                dest_path = desired_drive_path
                if os.path.exists(dest_path):
                    dest_hash = compute_sha256(dest_path)
                    if dest_hash and dest_hash == local_hash:
                        logging.info(
                            "[ZOT->DRIVE] Distinct canonical name already exists on drive for shared hash: '%s'.",
                            metadata_filename,
                        )
                        continue
                    stats['errors'] += 1
                    logging.warning(
                        "[ZOT->DRIVE] Distinct canonical name collides with different content. Not overwritten: %s",
                        dest_path,
                    )
                    continue
                try:
                    shutil.copy2(local_path, dest_path)
                    set_mtime_from_zotero_date(dest_path, data.get('dateModified'))
                    set_cached_hash(dest_path, local_hash, HASH_CACHE)
                    metadata_norm = normalize_filename(metadata_filename)
                    metadata_norm_aggressive = normalize_aggressive(metadata_filename)
                    drive_name_index[metadata_norm] = dest_path
                    drive_aggressive_index[metadata_norm_aggressive] = dest_path
                    active_drive_hash_index.setdefault(local_hash, []).append({
                        'path': dest_path,
                        'filename': metadata_filename,
                        'mtime': os.path.getmtime(dest_path),
                    })
                    stats['materialized_drive'] += 1
                    logging.info(
                        "[ZOT->DRIVE] Shared hash also materialized under this attachment's canonical name: '%s'.",
                        metadata_filename,
                    )
                except Exception as exc:
                    stats['errors'] += 1
                    logging.error(
                        "[ZOT->DRIVE] Failed to materialize distinct canonical name '%s': %s",
                        metadata_filename,
                        exc,
                    )
                continue


            if metadata_filename:
                local_path = sync_zotero_and_local_attachment_name(item, key, local_path, metadata_filename)
                sync_drive_canonical_name(
                    drive_entry,
                    drive_path,
                    metadata_filename,
                    local_hash,
                    norm,
                    norm_aggressive,
                    "[ZOT->DRIVE] Drive consolidated to metadata canonical name: '%s'.",
                )
                continue
            if not metadata_filename and drive_norm in get_protected_canonical_names():
                local_path = sync_zotero_and_local_attachment_name(item, key, local_path, drive_name)
                logging.info(
                    "[ZOT->DRIVE] Metadata-protected name of another attachment preserved for shared hash: '%s'.",
                    drive_name,
                )
                continue
            copy_preferred_name = choose_non_copy_canonical_name(drive_name, filename)
            if copy_preferred_name == filename:
                sync_drive_canonical_name(
                    drive_entry,
                    drive_path,
                    filename,
                    local_hash,
                    norm,
                    norm_aggressive,
                    "[ZOT->DRIVE] Drive copy name consolidated to Zotero canonical name: '%s'.",
                )
            elif copy_preferred_name == drive_name:
                updated_path = rename_local_attachment(
                    zot, key, local_path, drive_name, item=_shallow_copy_attachment_item(item)
                )
                if updated_path != local_path:
                    key_to_path[key] = updated_path
                    stats['renamed_local'] += 1
                    logging.info("[ZOT->DRIVE] Zotero updated to non-copy drive name: '%s'.", drive_name)
            elif zotero_mtime > drive_mtime:
                sync_drive_canonical_name(
                    drive_entry,
                    drive_path,
                    filename,
                    local_hash,
                    norm,
                    norm_aggressive,
                    "[ZOT->DRIVE] Drive renamed from newer Zotero name: '%s'.",
                )
            elif drive_mtime > zotero_mtime:
                updated_path = rename_local_attachment(
                    zot, key, local_path, drive_name, item=_shallow_copy_attachment_item(item)
                )
                if updated_path != local_path:
                    key_to_path[key] = updated_path
                    stats['renamed_local'] += 1
                    logging.info("[ZOT->DRIVE] Zotero updated from newer drive name: '%s'.", drive_name)
            else:
                stats['mtime_ties'] += 1
                tie_conflicts.append({
                    'key': key,
                    'drive_name': drive_name,
                    'zotero_name': filename,
                })
                logging.warning("[ZOT->DRIVE] mtime tie between drive and Zotero for key=%s.", key)
            continue

        dest_path = desired_drive_path
        if os.path.exists(dest_path):
            dest_hash = compute_sha256(dest_path)
            if dest_hash and dest_hash == local_hash:
                logging.info("[ZOT->DRIVE] '%s' already exists on drive with the same hash.", filename)
                continue
            stats['errors'] += 1
            logging.warning(
                "[ZOT->DRIVE] Destination already exists with different content. Not overwritten: %s",
                dest_path,
            )
            continue

        try:
            shutil.copy2(local_path, dest_path)
            set_mtime_from_zotero_date(dest_path, data.get('dateModified'))
            set_cached_hash(dest_path, local_hash, HASH_CACHE)
            drive_name_index[norm] = dest_path
            drive_aggressive_index[norm_aggressive] = dest_path
            if rel_norm:
                drive_path_index[rel_norm] = dest_path
            if rel_aggressive:
                drive_path_aggressive_index[rel_aggressive] = dest_path
            active_drive_hash_index.setdefault(local_hash, []).append({
                'path': dest_path,
                'filename': filename,
                'relative_path': desired_relpath,
                'mtime': os.path.getmtime(dest_path),
            })
            stats['materialized_drive'] += 1
            logging.info("[ZOT->DRIVE] Attachment %s materialized on drive: %s", key, dest_path)
        except Exception as exc:
            stats['errors'] += 1
            logging.error("[ZOT->DRIVE] Failed to materialize attachment %s at '%s': %s", key, dest_path, exc)


def find_ambiguous_drive_names(pdf_paths: list[str], drive_root: str) -> set[str]:
    """Nomes de PDF (normalização agressiva) presentes em mais de uma pasta do drive.

    Para esses nomes o caminho físico não identifica a coleção do item: a mesma
    cópia em pastas diferentes faria a coleção Zotero alternar a cada varredura.
    """
    dirs_by_name: dict[str, set[str]] = {}
    for path in pdf_paths:
        name = normalize_aggressive(os.path.basename(path))
        if not name:
            continue
        parent = os.path.dirname(relpath_from_root(drive_root, path))
        dirs_by_name.setdefault(name, set()).add(normalize_relative_path_key(parent))
    return {name for name, dirs in dirs_by_name.items() if len(dirs) > 1}


def reconcile_drive_collection_paths(
    zot: zotero.Zotero,
    attachments: list[dict],
    parent_items_by_key: dict[str, dict],
    collection_by_key: dict[str, dict],
    collection_path_to_key: dict[str, str],
    drive_name_index: dict[str, str],
    drive_aggressive_index: dict[str, str],
    key_to_path: dict[str, str],
    stats: dict,
    ambiguous_drive_names: set[str],
    move_evidence: dict[tuple[str, str], set] | None = None,
    mutate_items: bool = True,
) -> dict[str, dict]:
    """Alinha a coleção do Zotero ao caminho real já existente no drive quando houver conteúdo."""
    stats.setdefault('drive_authoritative_collection_updates', 0)
    pending: list[dict] = []
    pending_keys: set[str] = set()
    updated_standalone_items: dict[str, dict] = {}
    for item in attachments:
        data = item.get('data', {})
        key = item.get('key') or data.get('key')
        filename = get_filename_from_item(item)
        if not key or not filename or not attachment_is_pdf(item):
            continue
        filename = os.path.basename(filename)
        metadata_filename = canonical_parent_pdf_filename(parent_items_by_key.get(data.get('parentItem')))
        if metadata_filename:
            filename = metadata_filename
        current_location = attachment_target_location(item, filename, parent_items_by_key, collection_by_key)

        norm_name = normalize_filename(filename)
        norm_name_aggressive = normalize_aggressive(filename)
        candidate_path = (
            drive_name_index.get(norm_name)
            or drive_aggressive_index.get(norm_name_aggressive)
        )
        if not candidate_path:
            continue
        if normalize_aggressive(os.path.basename(candidate_path)) in ambiguous_drive_names:
            continue

        relative_drive_path = relpath_from_root(TARGET_FOLDER, candidate_path)
        drive_collection_key = infer_collection_key_from_relative_path(
            relative_drive_path,
            collection_path_to_key,
        )
        if not drive_collection_key or drive_collection_key == current_location['collection_key']:
            continue

        local_key_dir = resolve_local_storage_key_dir(key)
        local_path = key_to_path.get(key) or (get_latest_pdf_path(local_key_dir) if local_key_dir else None)
        if not local_path or not os.path.exists(local_path) or not os.path.exists(candidate_path):
            continue
        local_hash = compute_sha256(local_path)
        if not local_hash:
            continue
        candidate_hash = compute_sha256(candidate_path)
        if not candidate_hash or candidate_hash != local_hash:
            continue

        parent_key = data.get('parentItem')
        is_parent_item = bool(parent_key)
        target_item_key = parent_key or key
        if not target_item_key or target_item_key in pending_keys or drive_collection_key not in collection_by_key:
            continue
        target_item = parent_items_by_key.get(parent_key) if is_parent_item else item
        previous_collection_keys = [
            collection_key
            for collection_key in item_collection_keys_from_context(item, parent_items_by_key)
            if collection_key in collection_by_key and collection_key != drive_collection_key
        ]

        try:
            zotero_item = target_item if _has_item_data(target_item) else zot.item(target_item_key)
        except Exception as exc:
            log_event(
                "ZSW-COLL-001",
                "Failed to align item %s to drive collection %s: %s",
                target_item_key,
                drive_collection_key,
                exc,
                subject=target_item_key,
            )
            continue

        prepared = _prepare_item_collection_update(zotero_item, drive_collection_key, collection_by_key)
        if prepared is False:
            logging.debug("[COLLECTION] Item %s is in trash; collection not aligned.", target_item_key)
            continue
        if prepared is None:
            continue

        item_data, current_collections, new_collections = prepared
        pending_keys.add(target_item_key)
        pending.append(
            {
                "key": target_item_key,
                "payload": item_data,
                "item": target_item,
                "fetched_item": zotero_item,
                "is_parent": is_parent_item,
                "drive_collection_key": drive_collection_key,
                "previous_collection_keys": previous_collection_keys,
                "current_collections": current_collections,
                "new_collections": new_collections,
            }
        )

    if not pending:
        return updated_standalone_items

    def _rebuild_collection_on_conflict(batch_entry: dict, fresh_item: dict) -> dict | None | bool:
        retry_prepared = _prepare_item_collection_update(
            fresh_item,
            batch_entry["drive_collection_key"],
            collection_by_key,
        )
        if retry_prepared is False:
            logging.debug(
                "[COLLECTION] Item %s is in trash; collection not aligned.",
                batch_entry["key"],
            )
            return False
        if retry_prepared is None:
            return None
        retry_data, cur_cols, new_cols = retry_prepared
        batch_entry["current_collections"] = cur_cols
        batch_entry["new_collections"] = new_cols
        return retry_data

    batch_result = update_zotero_items_batch(
        zot,
        pending,
        rebuild_on_conflict=_rebuild_collection_on_conflict,
    )

    for entry in pending:
        target_item_key = entry["key"]
        drive_collection_key = entry["drive_collection_key"]
        confirmed_info = batch_result["confirmed"].get(target_item_key)
        if confirmed_info is None:
            exc = batch_result["failed"].get(target_item_key)
            log_event(
                "ZSW-COLL-001",
                "Failed to align item %s to drive collection %s: %s",
                target_item_key,
                drive_collection_key,
                exc,
                subject=target_item_key,
            )
            continue

        target_item = entry["item"]
        if mutate_items:
            if target_item is not None:
                updated_data = dict(confirmed_info["data"])
                if confirmed_info["version"] is not None:
                    updated_data["version"] = confirmed_info["version"]
                    if "version" in target_item:
                        target_item["version"] = confirmed_info["version"]
                target_item["data"] = updated_data
        else:
            base_item = target_item if target_item is not None else entry.get("fetched_item")
            if isinstance(base_item, dict):
                updated_item = _copy_item_with_updated_data(
                    base_item,
                    confirmed_info["data"],
                    confirmed_info["version"],
                )
                if entry["is_parent"]:
                    parent_items_by_key[target_item_key] = updated_item
                else:
                    updated_standalone_items[target_item_key] = updated_item

        if not confirmed_info.get("unchanged"):
            stats['drive_authoritative_collection_updates'] += 1
            if move_evidence is not None:
                for old_key in entry["previous_collection_keys"]:
                    move_evidence.setdefault((old_key, drive_collection_key), set()).add(target_item_key)
            logging.info(
                "[COLLECTION] Item %s now follows drive collection %s (before=%s, after=%s).",
                target_item_key,
                drive_collection_key,
                entry["current_collections"],
                entry["new_collections"],
            )

    return updated_standalone_items


DEFAULT_OBSIDIAN_SNAP_APP_DIR = Path.home() / "snap/obsidian/current/.config/obsidian"
DEFAULT_OBSIDIAN_DEB_APP_DIR = Path.home() / ".config/obsidian"

INVALID_OBSIDIAN_FS_CHARS = re.compile(r'[<>:"/\\|?*\x00-\x1F]')
VALID_OBSIDIAN_VAULT_ID_RE = re.compile(r'^[A-Za-z0-9_-]+\Z')


def validate_obsidian_vault_id(vault_id: str) -> str:
    if not isinstance(vault_id, str) or not vault_id:
        raise ValueError(f"Invalid vault ID (empty): {vault_id!r}")
    if (
        "/" in vault_id
        or "\\" in vault_id
        or ":" in vault_id
        or vault_id in {".", ".."}
        or not VALID_OBSIDIAN_VAULT_ID_RE.fullmatch(vault_id)
    ):
        raise ValueError(f"Invalid vault ID: {vault_id!r}")
    return vault_id


def resolve_obsidian_bundle_obsidian_dir(vaults_bundle: Path, vault_id: str) -> Path:
    validate_obsidian_vault_id(vault_id)
    bundle_root = vaults_bundle.resolve()
    vault_entry_dir = vaults_bundle / vault_id
    candidate = vault_entry_dir / ".obsidian"
    if vault_entry_dir.is_symlink() or candidate.is_symlink():
        raise ValueError(f"Symlink not allowed in bundle for vault '{vault_id}': {candidate}")
    if not vault_entry_dir.resolve().is_relative_to(bundle_root) or not candidate.resolve().is_relative_to(bundle_root):
        raise ValueError(f"Bundle path escapes {bundle_root}: {candidate}")
    return candidate


def path_has_parent_traversal(raw_path: str) -> bool:
    if "\x00" in raw_path:
        return True
    normalized = raw_path.replace("\\", "/")
    return ".." in normalized.split("/")


def obsidian_log(msg: str) -> None:
    print(i18n.t("obsidian.log_prefix", msg=msg))


def obsidian_fail(msg: str, code: int = 1) -> None:
    print(i18n.t("obsidian.error_prefix", msg=msg), file=sys.stderr)
    raise SystemExit(code)


def obsidian_is_windows_noop(kind: str) -> bool:
    return kind == "windows" and os.name != "nt"


def parse_path_map_entries(entries: list[str] | None) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    for raw in entries or []:
        if "=" not in raw:
            obsidian_fail(f"Mapeamento inválido '{raw}'. Use FORMATO antigo=novo")
        old, new = raw.split("=", 1)
        old = old.strip()
        new = new.strip()
        if not old or not new:
            obsidian_fail(f"Mapeamento inválido '{raw}'. Lados antigo e novo são obrigatórios")
        pairs.append((old, new))
    return pairs


def _match_path_prefix(text: str, pairs: list[tuple[str, str]]) -> tuple[str, str | None]:
    if path_has_parent_traversal(text):
        raise ValueError(f"Path contains '..' segment or invalid character: {text!r}")
    normalized_text = text.replace("\\", "/")
    for old, new in pairs:
        if path_has_parent_traversal(new):
            raise ValueError(f"Destination prefix contains '..' segment or invalid character: {new!r}")
        normalized_old = old.replace("\\", "/").rstrip("/")
        if normalized_old:
            matched = normalized_text == normalized_old or normalized_text.startswith(normalized_old + "/")
            suffix = normalized_text[len(normalized_old):] if matched else ""
        else:
            matched = old.replace("\\", "/") == "/" and normalized_text.startswith("/")
            suffix = normalized_text if matched else ""
        if matched:
            if path_has_parent_traversal(suffix):
                raise ValueError(f"Mapped suffix contains disallowed '..' segment: {suffix!r}")
            mapped = new.rstrip("/\\") + suffix
            if path_has_parent_traversal(mapped):
                raise ValueError(f"Mapped path contains disallowed '..' segment: {mapped!r}")
            return mapped, new
    return text, None


def default_windows_obsidian_app_dir() -> Path:
    if os.name != "nt":
        obsidian_fail("Diretório padrão do Windows só é resolvido no próprio Windows")
    appdata = os.environ.get("APPDATA")
    if not appdata:
        obsidian_fail("APPDATA não definido no Windows")
    return Path(appdata) / "Obsidian"


def windows_style_path(path: str) -> str:
    return path.replace("/", "\\\\")


def resolve_obsidian_app_dir(kind: str, explicit_app_dir: str | None) -> tuple[str, Path]:
    if explicit_app_dir:
        return kind, Path(explicit_app_dir).expanduser()

    if kind == "snap":
        return kind, DEFAULT_OBSIDIAN_SNAP_APP_DIR
    if kind == "deb":
        return kind, DEFAULT_OBSIDIAN_DEB_APP_DIR
    if kind == "windows":
        return kind, default_windows_obsidian_app_dir()

    if os.name == "nt":
        windows_dir = default_windows_obsidian_app_dir()
        if windows_dir.exists():
            return "windows", windows_dir

    for candidate_kind, candidate_path in [
        ("snap", DEFAULT_OBSIDIAN_SNAP_APP_DIR),
        ("deb", DEFAULT_OBSIDIAN_DEB_APP_DIR),
    ]:
        if candidate_path.exists():
            return candidate_kind, candidate_path

    obsidian_fail(
        "Não foi possível detectar instalação do Obsidian. Use --source/--target explícito e --app-dir"
    )
    raise AssertionError("unreachable")


def read_json_file(path: Path) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        obsidian_fail(f"Arquivo não encontrado: {path}")
    except json.JSONDecodeError as exc:
        obsidian_fail(f"JSON inválido em {path}: {exc}")
    raise AssertionError("unreachable")


def write_json_file(path: Path, payload: dict, dry_run: bool) -> None:
    if dry_run:
        obsidian_log(i18n.t("obsidian.dry_run.write_json", path=path))
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")


def backup_existing_path(path: Path, dry_run: bool) -> Path | None:
    if path.is_symlink():
        obsidian_fail(f"Symlink não permitido em destino: {path}")
    if not path.exists():
        return None
    backup = path.parent / f"{path.name}.backup-{datetime.now().strftime('%Y%m%d-%H%M%S')}"
    if dry_run:
        obsidian_log(i18n.t("obsidian.dry_run.backup", path=path, backup=backup))
        return backup
    shutil.move(str(path), str(backup))
    return backup


def validate_tree_no_symlinks(root: Path, label: str) -> None:
    if root.is_symlink():
        obsidian_fail(f"Symlink não permitido em {label}: {root}")
    if not root.is_dir():
        return
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        current = Path(dirpath)
        for name in dirnames:
            entry = current / name
            if entry.is_symlink():
                obsidian_fail(f"Symlink não permitido em {label}: {entry}")
        for name in filenames:
            entry = current / name
            if entry.is_symlink():
                obsidian_fail(f"Symlink não permitido em {label}: {entry}")


def copy_tree_checked(src: Path, dst: Path, dry_run: bool) -> None:
    if not src.exists() and not src.is_symlink():
        obsidian_fail(f"Origem não encontrada: {src}")
    validate_tree_no_symlinks(src, "origem")
    if dst.exists() or dst.is_symlink():
        validate_tree_no_symlinks(dst, "destino")
    if dry_run:
        obsidian_log(i18n.t("obsidian.dry_run.copy_tree", src=src, dst=dst))
        return
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(src, dst, dirs_exist_ok=True)


def _validate_path_parents_no_symlinks(
    path: Path,
    label: str,
    allowed_root: Path | None = None,
) -> None:
    if allowed_root is not None and allowed_root.is_symlink():
        obsidian_fail(f"Symlink não permitido em {label}: {allowed_root}")
    resolved_root = allowed_root.resolve() if allowed_root is not None else None
    for parent in path.parents:
        if parent.is_symlink():
            obsidian_fail(f"Symlink não permitido em {label}: {parent}")
        if resolved_root is not None and (
            parent == allowed_root or (parent.exists() and parent.resolve() == resolved_root)
        ):
            break


def copy_file_checked(
    src: Path,
    dst: Path,
    dry_run: bool,
    allowed_src_root: Path | None = None,
    allowed_dst_root: Path | None = None,
) -> None:
    if src.is_symlink():
        obsidian_fail(f"Symlink não permitido em origem: {src}")
    if dst.is_symlink():
        obsidian_fail(f"Symlink não permitido em destino: {dst}")
    _validate_path_parents_no_symlinks(src, "origem", allowed_src_root)
    _validate_path_parents_no_symlinks(dst, "destino", allowed_dst_root)
    if not src.exists():
        obsidian_fail(f"Arquivo origem não encontrado: {src}")
    if not src.is_file():
        obsidian_fail(f"Arquivo origem inválido (não é arquivo regular): {src}")

    if allowed_src_root is not None:
        resolved_src_root = allowed_src_root.resolve()
        resolved_src = src.resolve()
        if not resolved_src.is_relative_to(resolved_src_root):
            obsidian_fail(
                f"Arquivo origem ({resolved_src}) escapa da raiz permitida ({resolved_src_root})"
            )

    if allowed_dst_root is not None:
        resolved_dst_root = allowed_dst_root.resolve()
        resolved_dst_parent = dst.parent.resolve()
        resolved_dst = dst.resolve()
        if not resolved_dst_parent.is_relative_to(resolved_dst_root) or not resolved_dst.is_relative_to(resolved_dst_root):
            obsidian_fail(
                f"Arquivo destino ({resolved_dst}) escapa da raiz permitida ({resolved_dst_root})"
            )

    if dry_run:
        obsidian_log(i18n.t("obsidian.dry_run.copy_file", src=src, dst=dst))
        return
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dst)


def inspect_obsidian_config(kind: str, app_dir: Path) -> dict:
    report = {
        "kind": kind,
        "app_dir": str(app_dir),
        "skipped": False,
        "errors": [],
        "app_dir_exists": app_dir.exists(),
        "obsidian_json_exists": False,
        "obsidian_json_valid": False,
        "vault_total": 0,
        "vault_existing_path": 0,
        "vault_with_obsidian_dir": 0,
        "vault_with_remotely_save": 0,
        "vault_missing_paths": [],
        "ready": False,
    }

    if obsidian_is_windows_noop(kind):
        report["skipped"] = True
        report["ready"] = True
        return report

    if not app_dir.exists():
        report["errors"].append(i18n.t("obsidian.inspect.err_app_dir_missing"))
        return report

    obsidian_json_path = app_dir / "obsidian.json"
    if not obsidian_json_path.exists():
        report["errors"].append(i18n.t("obsidian.inspect.err_json_missing"))
        return report

    report["obsidian_json_exists"] = True
    try:
        payload = json.loads(obsidian_json_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        report["errors"].append(i18n.t("obsidian.inspect.err_json_invalid", error=exc))
        return report

    report["obsidian_json_valid"] = True
    vaults = payload.get("vaults", {})
    if not isinstance(vaults, dict):
        report["errors"].append(i18n.t("obsidian.inspect.err_vaults_not_object"))
        return report

    report["vault_total"] = len(vaults)
    for vault_id, vault_info in vaults.items():
        vault_path_raw = str(vault_info.get("path", "")).strip()
        if not vault_path_raw:
            report["vault_missing_paths"].append(f"{vault_id}:empty")
            continue
        vault_path = Path(vault_path_raw).expanduser()
        if vault_path.exists():
            report["vault_existing_path"] += 1
        else:
            report["vault_missing_paths"].append(f"{vault_id}:{vault_path_raw}")
            continue
        obsidian_dir = vault_path / ".obsidian"
        if obsidian_dir.exists():
            report["vault_with_obsidian_dir"] += 1
            if (obsidian_dir / "plugins/remotely-save/data.json").exists():
                report["vault_with_remotely_save"] += 1

    report["ready"] = report["obsidian_json_valid"]
    return report


def print_obsidian_report(title: str, report: dict) -> None:
    obsidian_log(i18n.t("obsidian.report.header", title=title, kind=report["kind"], app_dir=report["app_dir"]))
    if report["skipped"]:
        obsidian_log(i18n.t("obsidian.report.skipped_windows"))
        return
    obsidian_log(
        i18n.t(
            "obsidian.report.summary",
            app_dir_exists=report["app_dir_exists"],
            obsidian_json_exists=report["obsidian_json_exists"],
            obsidian_json_valid=report["obsidian_json_valid"],
            vault_total=report["vault_total"],
            vault_existing_path=report["vault_existing_path"],
            vault_with_obsidian_dir=report["vault_with_obsidian_dir"],
            vault_with_remotely_save=report["vault_with_remotely_save"],
        )
    )
    for err in report["errors"]:
        obsidian_log(i18n.t("obsidian.report.error", error=err))
    missing = report["vault_missing_paths"]
    if missing:
        preview = ", ".join(missing[:5])
        suffix = " ..." if len(missing) > 5 else ""
        obsidian_log(
            i18n.t(
                "obsidian.report.missing_paths",
                count=len(missing),
                preview=preview,
                suffix=suffix,
            )
        )


def sanitize_obsidian_folder_name(name: str, fallback: str) -> str:
    def _clean(value: str) -> str:
        cleaned = INVALID_OBSIDIAN_FS_CHARS.sub("_", value or "")
        cleaned = re.sub(r"\\s+", " ", cleaned).lstrip(" ").rstrip(" .")
        if cleaned in ("", ".", ".."):
            return ""
        return cleaned

    clean = _clean(name)
    if clean:
        return clean
    clean_fallback = _clean(fallback)
    return clean_fallback or "collection"


def normalize_relative_path_key(relative_path: str) -> str:
    """Normaliza caminho relativo preservando separadores para índices path-aware."""
    parts = [normalize_filename(part) for part in str(relative_path).replace("\\", "/").split("/") if part and part != "."]
    return "/".join(part for part in parts if part)


def normalize_relative_path_aggressive_key(relative_path: str) -> str:
    """Normaliza caminho relativo agressivamente preservando separadores."""
    parts = [normalize_aggressive(part) for part in str(relative_path).replace("\\", "/").split("/") if part and part != "."]
    return "/".join(part for part in parts if part)


def relpath_from_root(root: str | Path, path: str | Path) -> str:
    """Calcula caminho relativo em formato posix."""
    return os.path.relpath(os.path.abspath(path), os.path.abspath(root)).replace(os.sep, "/")


def fetch_zotero_collections(
    zot: zotero.Zotero,
    refresh: bool = True,
    read_only: bool = False,
) -> list[dict]:
    """Busca todas as coleções visíveis da biblioteca, a partir do snapshot incremental."""
    try:
        cache = _get_loaded_library_cache(zot, refresh=refresh)
        return cache.collections(read_only=read_only)
    except Exception as exc:
        logging.warning("[SNAPSHOT] Snapshot unavailable (%s); falling back to full collection listing.", exc)
        return zot.everything(zot.collections())


def build_collection_path_model(collections: list[dict]) -> tuple[dict[str, dict], dict[str | None, list[str]], dict[str, str]]:
    """Monta o modelo de caminhos de coleção a partir da hierarquia do Zotero."""
    by_key: dict[str, dict] = {}
    children: dict[str | None, list[str]] = {}
    for col in collections:
        key = col.get("key")
        data = col.get("data", {})
        if not key:
            continue
        if not is_safe_zotero_key(key):
            logging.warning("[PATH] Invalid Zotero collection key rejected: key=%r", key)
            continue
        by_key[key] = {
            "key": key,
            "name": data.get("name", ""),
            "parent": data.get("parentCollection") or None,
            "relative_parts": [],
            "relative_path": "",
        }

    for key, payload in by_key.items():
        parent = payload["parent"]
        if parent and parent not in by_key:
            parent = None
            payload["parent"] = None
        children.setdefault(parent, []).append(key)

    def assign(parent_key: str | None, parent_parts: list[str]) -> None:
        sibling_keys = children.get(parent_key, [])
        sibling_keys.sort(key=lambda k: (by_key[k]["name"] or "").casefold())
        used_names: dict[str, int] = {}
        for key in sibling_keys:
            original_name = by_key[key]["name"]
            fallback = f"collection-{key.lower()}"
            safe_name = sanitize_obsidian_folder_name(original_name, fallback)
            if not safe_name or safe_name in (".", "..") or "/" in safe_name or "\\" in safe_name or "\x00" in safe_name:
                logging.warning(
                    "[PATH] Invalid collection folder segment rejected: key=%s name=%r",
                    key,
                    original_name,
                )
                continue
            if safe_name in used_names:
                used_names[safe_name] += 1
                safe_name = f"{safe_name} ({used_names[safe_name]})"
            else:
                used_names[safe_name] = 1
            rel_parts = [*parent_parts, safe_name]
            by_key[key]["relative_parts"] = rel_parts
            by_key[key]["relative_path"] = "/".join(rel_parts)
            assign(key, rel_parts)

    assign(None, [])
    path_to_key = {
        normalize_relative_path_key(payload["relative_path"]): key
        for key, payload in by_key.items()
        if payload["relative_path"]
    }
    return by_key, children, path_to_key


def select_primary_collection_key(
    collection_keys: list[str],
    collection_by_key: dict[str, dict],
    preferred_key: str | None = None,
) -> str | None:
    """Escolhe a coleção primária de forma estável."""
    valid = [key for key in collection_keys if key in collection_by_key]
    if preferred_key and preferred_key in valid:
        return preferred_key
    if not valid:
        return None
    return sorted(valid, key=lambda key: (collection_by_key[key]["relative_path"], key))[0]


def item_collection_keys_from_context(
    item: dict,
    parent_items_by_key: dict[str, dict],
) -> list[str]:
    """Retorna coleções relevantes de um anexo, priorizando o pai bibliográfico."""
    data = item.get("data", {})
    parent_key = data.get("parentItem")
    if parent_key and parent_key in parent_items_by_key:
        parent_data = parent_items_by_key[parent_key].get("data", {})
        return list(parent_data.get("collections") or [])
    return list(data.get("collections") or [])


def attachment_target_location(
    item: dict,
    filename: str,
    parent_items_by_key: dict[str, dict],
    collection_by_key: dict[str, dict],
    preferred_collection_key: str | None = None,
) -> dict:
    """Calcula coleção primária e caminho relativo esperado para um anexo."""
    collection_key = select_primary_collection_key(
        item_collection_keys_from_context(item, parent_items_by_key),
        collection_by_key,
        preferred_key=preferred_collection_key,
    )
    if collection_key and collection_key in collection_by_key:
        rel_dir = collection_by_key[collection_key]["relative_path"]
        relative_path = f"{rel_dir}/{filename}" if rel_dir else filename
    else:
        relative_path = filename
    return {
        "collection_key": collection_key,
        "relative_path": relative_path,
    }


def infer_collection_key_from_relative_path(
    relative_path: str,
    path_to_collection_key: dict[str, str],
) -> str | None:
    """Infere a coleção mais específica a partir do caminho relativo."""
    normalized = normalize_relative_path_key(relative_path)
    parts = [part for part in normalized.split("/") if part]
    if len(parts) <= 1:
        return None
    for size in range(len(parts) - 1, 0, -1):
        prefix = "/".join(parts[:size])
        if prefix in path_to_collection_key:
            return path_to_collection_key[prefix]
    return None


def ensure_unified_vault_collection_directories(
    collection_by_key: dict[str, dict],
    vault_root: str | Path,
    stats: dict,
) -> None:
    """Garante as pastas de coleção dentro da única raiz física do vault."""
    stats.setdefault("created_unified_vault_collection_dirs", 0)
    for payload in collection_by_key.values():
        relative_path = payload.get("relative_path")
        if not relative_path:
            continue
        confined_dir = resolve_confined_path(vault_root, relative_path)
        if not confined_dir:
            logging.warning(
                "[PATH] Collection directory outside allowed vault rejected: relative_path=%r",
                relative_path,
            )
            continue
        vault_dir = Path(confined_dir)
        if not vault_dir.is_dir():
            vault_dir.mkdir(parents=True, exist_ok=True)
            stats["created_unified_vault_collection_dirs"] += 1


def _prepare_item_collection_update(
    zotero_item: dict,
    drive_collection_key: str,
    collection_by_key: dict[str, dict],
) -> tuple[dict, list[str], list[str]] | None | bool:
    """Prepara payload de alinhamento de coleções; retorna False para lixeira ou None se já alinhado."""
    item_data = dict(zotero_item.get("data") or zotero_item)
    if item_data.get("deleted"):
        return False
    current_collections = list(item_data.get("collections") or [])
    unmanaged = [key for key in current_collections if key not in collection_by_key]
    managed = [key for key in current_collections if key in collection_by_key]
    if managed == [drive_collection_key]:
        return None
    new_collections = [*unmanaged, drive_collection_key]
    if new_collections == current_collections:
        return None
    item_data["collections"] = new_collections
    return item_data, current_collections, new_collections


def sync_item_collections_to_drive_collection(
    zot: zotero.Zotero,
    item_key: str,
    drive_collection_key: str | None,
    collection_by_key: dict[str, dict],
    item: dict | None = None,
    mutate_item: bool = True,
    item_store: dict[str, dict] | None = None,
) -> bool:
    """Torna a coleção do drive a fonte de verdade entre as coleções espelhadas."""
    if not item_key or not drive_collection_key or drive_collection_key not in collection_by_key:
        return False
    try:
        used_passed_item = _has_item_data(item)
        zotero_item = item if used_passed_item else zot.item(item_key)
        prepared = _prepare_item_collection_update(
            zotero_item,
            drive_collection_key,
            collection_by_key,
        )
        if prepared is False:
            # Item na lixeira: a coleção dele não é gerenciada e o PUT rejeitaria a chave `deleted`.
            logging.debug("[COLLECTION] Item %s is in trash; collection not aligned.", item_key)
            return False
        if prepared is None:
            return False

        item_data, current_collections, new_collections = prepared
        try:
            result = zot.update_item(sanitize_zotero_update_payload(item_data))
        except Exception as exc:
            if not (used_passed_item and _is_zotero_precondition_failed(exc)):
                raise
            logging.info(
                "[COLLECTION] Version conflict (HTTP 412) aligning item %s; reloading item and retrying.",
                item_key,
            )
            fresh_item = zot.item(item_key)
            if not _has_item_data(fresh_item):
                raise RuntimeError(f"Reload of item {item_key} after HTTP 412 returned invalid data.")
            retry_prepared = _prepare_item_collection_update(
                fresh_item,
                drive_collection_key,
                collection_by_key,
            )
            if retry_prepared is False:
                logging.debug("[COLLECTION] Item %s is in trash; collection not aligned.", item_key)
                return False
            if retry_prepared is None:
                if item is not None:
                    fresh_data = dict(fresh_item.get("data") or fresh_item)
                    fresh_ver = fresh_item.get("version", fresh_data.get("version"))
                    if mutate_item:
                        item["data"] = fresh_data
                        if fresh_ver is not None and "version" in item:
                            item["version"] = fresh_ver
                    elif item_store is not None:
                        item_store[item_key] = _copy_item_with_updated_data(
                            item,
                            fresh_data,
                            fresh_ver,
                        )
                return False
            item_data, current_collections, new_collections = retry_prepared
            result = zot.update_item(sanitize_zotero_update_payload(item_data))

        if result is False:
            raise RuntimeError(f"Zotero did not confirm collection alignment for item {item_key}.")

        if mutate_item:
            if item is not None:
                new_version = _extract_last_modified_version(zot)
                if new_version is not None:
                    item_data["version"] = new_version
                    if "version" in item:
                        item["version"] = new_version
                item["data"] = item_data
        elif item_store is not None:
            base_item = item if item is not None else (zotero_item if isinstance(zotero_item, dict) else None)
            if base_item is not None:
                new_version = _extract_last_modified_version(zot)
                item_store[item_key] = _copy_item_with_updated_data(
                    base_item,
                    item_data,
                    new_version,
                )
        logging.info(
            "[COLLECTION] Item %s now follows drive collection %s (before=%s, after=%s).",
            item_key,
            drive_collection_key,
            current_collections,
            new_collections,
        )
        return True
    except Exception as exc:
        log_event(
            "ZSW-COLL-001",
            "Failed to align item %s to drive collection %s: %s",
            item_key,
            drive_collection_key,
            exc,
            subject=item_key,
        )
        return False


def _queue_loop_collection_update(
    pending_updates: dict[str, dict],
    zot: zotero.Zotero,
    target_item_key: str,
    drive_collection_key: str | None,
    collection_by_key: dict[str, dict],
    *,
    item: dict | None = None,
    is_parent: bool = True,
    marks_post_pass1_mutated: bool = False,
) -> str | None:
    """Enfileira alinhamento de coleção para envio em lote após o loop de PDFs."""
    if not target_item_key or not drive_collection_key or drive_collection_key not in collection_by_key:
        return None
    existing = pending_updates.get(target_item_key)
    if existing is not None:
        if marks_post_pass1_mutated:
            existing["marks_post_pass1_mutated"] = True
        return existing["drive_collection_key"]

    try:
        zotero_item = item if _has_item_data(item) else zot.item(target_item_key)
        prepared = _prepare_item_collection_update(
            zotero_item,
            drive_collection_key,
            collection_by_key,
        )
    except Exception as exc:
        log_event(
            "ZSW-COLL-001",
            "Failed to align item %s to drive collection %s: %s",
            target_item_key,
            drive_collection_key,
            exc,
            subject=target_item_key,
        )
        return None

    if prepared is False:
        logging.debug("[COLLECTION] Item %s is in trash; collection not aligned.", target_item_key)
        return None
    if prepared is None:
        return None

    item_data, current_collections, new_collections = prepared
    pending_updates[target_item_key] = {
        "key": target_item_key,
        "payload": item_data,
        "item": item,
        "fetched_item": zotero_item,
        "is_parent": is_parent,
        "drive_collection_key": drive_collection_key,
        "current_collections": current_collections,
        "new_collections": new_collections,
        "marks_post_pass1_mutated": marks_post_pass1_mutated,
    }
    return drive_collection_key


def _flush_loop_collection_updates(
    zot: zotero.Zotero,
    pending_updates: dict[str, dict],
    collection_by_key: dict[str, dict],
    parent_items_by_key: dict[str, dict],
    all_attachments: list[dict],
    attachment_items_by_key: dict[str, dict],
) -> tuple[list[dict], bool, bool]:
    """Envia em lotes de até 50 itens as atualizações de coleção acumuladas no loop de PDFs."""
    if not pending_updates:
        return all_attachments, False, False

    pending = list(pending_updates.values())

    def _rebuild_collection_on_conflict(batch_entry: dict, fresh_item: dict) -> dict | None | bool:
        retry_prepared = _prepare_item_collection_update(
            fresh_item,
            batch_entry["drive_collection_key"],
            collection_by_key,
        )
        if retry_prepared is False:
            logging.debug(
                "[COLLECTION] Item %s is in trash; collection not aligned.",
                batch_entry["key"],
            )
            return False
        if retry_prepared is None:
            return None
        retry_data, cur_cols, new_cols = retry_prepared
        batch_entry["current_collections"] = cur_cols
        batch_entry["new_collections"] = new_cols
        return retry_data

    batch_result = update_zotero_items_batch(
        zot,
        pending,
        rebuild_on_conflict=_rebuild_collection_on_conflict,
    )

    updated_standalone_items: dict[str, dict] = {}
    any_updated = False
    any_post_pass1_mutated = False

    for entry in pending:
        target_item_key = entry["key"]
        drive_collection_key = entry["drive_collection_key"]
        confirmed_info = batch_result["confirmed"].get(target_item_key)
        if confirmed_info is None:
            exc = batch_result["failed"].get(target_item_key)
            log_event(
                "ZSW-COLL-001",
                "Failed to align item %s to drive collection %s: %s",
                target_item_key,
                drive_collection_key,
                exc,
                subject=target_item_key,
            )
            continue

        base_item = entry["item"] if entry["item"] is not None else entry.get("fetched_item")
        if isinstance(base_item, dict):
            updated_item = _copy_item_with_updated_data(
                base_item,
                confirmed_info["data"],
                confirmed_info["version"],
            )
            if entry["is_parent"]:
                parent_items_by_key[target_item_key] = updated_item
            else:
                updated_standalone_items[target_item_key] = updated_item

        if not confirmed_info.get("unchanged"):
            any_updated = True
            if entry.get("marks_post_pass1_mutated"):
                any_post_pass1_mutated = True
            logging.info(
                "[COLLECTION] Item %s now follows drive collection %s (before=%s, after=%s).",
                target_item_key,
                drive_collection_key,
                entry["current_collections"],
                entry["new_collections"],
            )

    if updated_standalone_items:
        all_attachments = _apply_standalone_attachment_updates(
            all_attachments,
            attachment_items_by_key,
            updated_standalone_items,
        )

    return all_attachments, any_updated, any_post_pass1_mutated


def _queue_caso3_attachment_rename(
    pending_renames: dict[str, dict],
    canonical_key: str,
    canonical_path: str,
    desired_name: str,
    entry: dict,
    *,
    item: dict | None = None,
    entry_info: dict | None = None,
    update_entry_info: bool = False,
    count_canonical_name: bool = False,
    log_message: str | None = None,
    fallback_parent_key: str | None = None,
    fallback_parent_item: dict | None = None,
    fallback_webdav_name: str | None = None,
) -> bool:
    """Queue a CASO 3 attachment rename for 50-item batched flush after the PDF loop."""
    if not canonical_key or not is_safe_storage_filename(desired_name):
        return False
    existing = pending_renames.get(canonical_key)
    if existing is not None:
        if count_canonical_name and existing.get("desired_name") == desired_name:
            existing["count_canonical_name"] = True
        return False

    item_copy = (
        _shallow_copy_attachment_item(item)
        if isinstance(item, dict)
        else {"key": canonical_key, "data": {}}
    )
    pending_renames[canonical_key] = {
        "key": canonical_key,
        "item": item_copy,
        "local_path": canonical_path,
        "desired_name": desired_name,
        "entry": entry,
        "entry_info": entry_info,
        "update_entry_info": update_entry_info,
        "count_canonical_name": count_canonical_name,
        "log_message": log_message,
        "fallback_parent_key": fallback_parent_key,
        "fallback_parent_item": fallback_parent_item,
        "fallback_webdav_name": fallback_webdav_name,
    }
    return True


def _flush_caso3_fallback_parent_titles(
    zot: zotero.Zotero,
    pending_fallback_parents: dict[str, dict],
    parent_items_by_key: dict[str, dict],
) -> set[str]:
    """Flush deduplicated CASO 3 fallback parent title updates in 50-item batches."""
    if not pending_fallback_parents:
        return set()

    batch_entries: list[dict] = []
    for parent_key, candidate in pending_fallback_parents.items():
        base_parent = parent_items_by_key.get(parent_key) or candidate.get("parent_item")
        prepared = _prepare_fallback_parent_title_update(base_parent, candidate["webdav_name"])
        if prepared is None:
            continue
        resolved_key, parent_data, cur_title, new_stem = prepared
        batch_entries.append(
            {
                "key": resolved_key,
                "payload": parent_data,
                "parent_item": base_parent,
                "webdav_name": candidate["webdav_name"],
                "cur_title": cur_title,
                "new_stem": new_stem,
            }
        )

    if not batch_entries:
        return set()

    def _rebuild_fallback_parent_on_conflict(batch_entry: dict, fresh_item: dict) -> dict | None | bool:
        fresh_data = fresh_item.get("data", fresh_item) if isinstance(fresh_item, dict) else {}
        if not isinstance(fresh_item, dict) or fresh_item.get("deleted") or fresh_data.get("deleted"):
            return False
        if not is_rerecognizable_fallback_parent(fresh_item):
            return False
        webdav_name = batch_entry["webdav_name"]
        new_stem = Path(canonical_duplicate_filename(os.path.basename(webdav_name))).stem.strip()
        if not new_stem or not is_meaningful_original_title(new_stem):
            return False
        cur_title = str(fresh_data.get("title") or "").strip()
        if normalize_title_for_header_check(new_stem) == normalize_title_for_header_check(cur_title):
            return None
        rebuilt_data = dict(fresh_data)
        rebuilt_data["title"] = new_stem
        batch_entry["cur_title"] = cur_title
        batch_entry["new_stem"] = new_stem
        return rebuilt_data

    batch_result = update_zotero_items_batch(
        zot,
        batch_entries,
        rebuild_on_conflict=_rebuild_fallback_parent_on_conflict,
    )

    updated_parent_keys: set[str] = set()
    for batch_entry in batch_entries:
        parent_key = batch_entry["key"]
        confirmed_info = batch_result["confirmed"].get(parent_key)
        if confirmed_info is None:
            exc = batch_result["failed"].get(parent_key)
            logging.warning(
                "[CASE 3] Failed to update fallback item %s title: %s",
                parent_key,
                exc,
            )
            continue

        base_parent = batch_entry["parent_item"]
        if isinstance(base_parent, dict):
            parent_items_by_key[parent_key] = _copy_item_with_updated_data(
                base_parent,
                confirmed_info["data"],
                confirmed_info["version"],
            )
        if not confirmed_info.get("unchanged"):
            updated_parent_keys.add(parent_key)
            logging.info(
                "[CASE 3] Fallback item %s title updated from drive rename: '%s' -> '%s'.",
                parent_key,
                batch_entry["cur_title"],
                batch_entry["new_stem"],
            )

    return updated_parent_keys


def _flush_caso3_attachment_renames(
    zot: zotero.Zotero,
    pending_renames: dict[str, dict],
    key_to_path: dict[str, str],
    stats: dict,
    all_attachments: list[dict],
    attachment_items_by_key: dict[str, dict],
    parent_items_by_key: dict[str, dict],
    *,
    pending_loop_collection_updates: dict[str, dict] | None = None,
    collection_by_key: dict[str, dict] | None = None,
) -> tuple[list[dict], bool, bool]:
    """Flush queued CASO 3 attachment renames and eligible fallback parent titles in 50-item batches."""
    if not pending_renames:
        return all_attachments, False, False

    confirmed = _flush_attachment_filename_renames_batch(zot, list(pending_renames.values()))

    updated_attachment_items: dict[str, dict] = {}
    pending_fallback_parents: dict[str, dict] = {}
    any_snapshot_dirty = False
    any_post_pass1_mutated = False

    for candidate, confirmed_info, staged_rename in confirmed:
        canonical_key = candidate["key"]
        desired_name = candidate["desired_name"]
        entry = candidate["entry"]
        entry_info = candidate.get("entry_info")

        if staged_rename is not None and staged_rename[2] == "local":
            dest_path = staged_rename[1]
            entry["path"] = dest_path
            entry["filename"] = desired_name
            key_to_path[canonical_key] = dest_path
            if candidate.get("update_entry_info") and entry_info is not None:
                entry_info["original"] = desired_name
                entry_info["dateModified"] = datetime.now(UTC).isoformat().replace("+00:00", "Z")
            stats["renamed_local"] = stats.get("renamed_local", 0) + 1
            if candidate.get("log_message"):
                logging.info(candidate["log_message"], desired_name)

            fallback_parent_item = candidate.get("fallback_parent_item")
            fallback_webdav_name = candidate.get("fallback_webdav_name")
            if fallback_parent_item and fallback_webdav_name:
                fallback_parent_key = str(
                    candidate.get("fallback_parent_key")
                    or fallback_parent_item.get("key")
                    or (fallback_parent_item.get("data") or {}).get("key")
                    or ""
                ).strip()
                if fallback_parent_key and fallback_parent_key not in pending_fallback_parents:
                    pending_fallback_parents[fallback_parent_key] = {
                        "parent_item": fallback_parent_item,
                        "webdav_name": fallback_webdav_name,
                    }

        if candidate.get("count_canonical_name"):
            stats["canonical_attachment_names"] = stats.get("canonical_attachment_names", 0) + 1

        base_item = candidate.get("item")
        if isinstance(base_item, dict):
            updated_attachment_items[canonical_key] = _copy_item_with_updated_data(
                base_item,
                confirmed_info["data"],
                confirmed_info["version"],
            )

        any_snapshot_dirty = True
        any_post_pass1_mutated = True

    if updated_attachment_items:
        all_attachments = _apply_standalone_attachment_updates(
            all_attachments,
            attachment_items_by_key,
            updated_attachment_items,
        )

    updated_parent_keys = _flush_caso3_fallback_parent_titles(
        zot,
        pending_fallback_parents,
        parent_items_by_key,
    )
    if updated_parent_keys:
        any_snapshot_dirty = True

    if pending_loop_collection_updates and collection_by_key is not None and (
        updated_attachment_items or updated_parent_keys
    ):
        for target_key, coll_entry in list(pending_loop_collection_updates.items()):
            if coll_entry.get("is_parent"):
                if target_key not in updated_parent_keys:
                    continue
                fresh_item = parent_items_by_key.get(target_key)
            else:
                if target_key not in updated_attachment_items:
                    continue
                fresh_item = attachment_items_by_key.get(target_key)
            if not isinstance(fresh_item, dict):
                continue
            reprepared = _prepare_item_collection_update(
                fresh_item,
                coll_entry["drive_collection_key"],
                collection_by_key,
            )
            if isinstance(reprepared, tuple):
                new_payload, cur_cols, new_cols = reprepared
                coll_entry["payload"] = new_payload
                coll_entry["item"] = fresh_item
                coll_entry["current_collections"] = cur_cols
                coll_entry["new_collections"] = new_cols
            else:
                pending_loop_collection_updates.pop(target_key, None)

    return all_attachments, any_snapshot_dirty, any_post_pass1_mutated


def normalize_duplicate_collection_core_name(name: str) -> str:
    """Nome-núcleo de uma coleção, sem código de disciplina, sufixo [Autor] ou pontuação."""
    core = re.sub(r'^[A-Z]{2}\d{4}\s*-\s*', '', name or '')
    core = re.sub(r'\s*\[.*?\]\s*$', '', core)
    return normalize_aggressive(core)


def _collection_version(collection: dict) -> int | None:
    return collection.get('version') or (collection.get('data') or {}).get('version')


def _collection_has_items(
    zot: zotero.Zotero,
    collection: dict | None,
    key: str | None = None,
) -> bool:
    """Retorna True se a coleção tem itens, usando meta.numItems > 0 antes da API.

    Só faz curto-circuito para ocupado quando ``meta.numItems`` é inteiro positivo
    (excluindo ``bool``). Quando ``meta.numItems`` é 0, ausente ou inválido, confirma
    com ``zot.collection_items(key, limit=1)`` antes de permitir qualquer remoção.
    """
    meta = collection.get('meta') if isinstance(collection, dict) else None
    num_items = meta.get('numItems') if isinstance(meta, dict) else None
    if isinstance(num_items, int) and not isinstance(num_items, bool) and num_items > 0:
        return True
    col_key = key if key is not None else (collection.get('key') if isinstance(collection, dict) else None)
    return bool(zot.collection_items(col_key, limit=1))


def _delete_empty_collection(
    zot: zotero.Zotero,
    collection: dict,
    reason: str,
    stats: dict | None = None,
) -> bool:
    """Apaga uma coleção Zotero vazia; só devolve True quando a API confirma com 204.

    Aplica o teto de apagamentos por execução, respeita o dry-run e deixa uma linha de
    auditoria em duplicate_actions.jsonl.
    """
    key = collection.get('key')
    name = (collection.get('data') or {}).get('name', '')
    stats = stats if stats is not None else {}
    if stats.get('collections_deleted_this_run', 0) >= MAX_COLLECTION_DELETES_PER_RUN:
        logging.warning(
            "[COLLECTION] Cap of %d deletions per run reached; '%s' (%s) deferred to next run.",
            MAX_COLLECTION_DELETES_PER_RUN, name, key,
        )
        return False
    if folder_sync_dry_run():
        logging.info("[COLLECTION][dry-run] Would delete empty collection '%s' (%s): %s.", name, key, reason)
        return False
    try:
        response = zot.delete_collection({'key': key, 'version': _collection_version(collection)})
    except Exception as exc:
        logging.warning("[COLLECTION] Failed to delete collection %s (%s): %s", key, reason, exc)
        return False
    status = getattr(response, 'status_code', None)
    if status != 204:
        log_event("ZSW-COLL-002", "API refused to delete collection %s (%s): HTTP %s", key, reason, status, subject=key)
        return False
    stats['collections_deleted_this_run'] = stats.get('collections_deleted_this_run', 0) + 1
    record_duplicate_action({
        'action': 'collection_delete', 'collection_key': key, 'original': name, 'reason': reason,
    })
    logging.info("[COLLECTION] Empty collection '%s' (%s) deleted (%s).", name, key, reason)
    return True


def cleanup_empty_duplicate_zotero_collections(
    zot: zotero.Zotero,
    collections: list[dict],
    stats: dict,
) -> bool:
    """Apaga duplicatas vazias de uma coleção irmã, só quando o nome tem sufixo [Autor].

    Duas coleções são duplicatas quando têm o mesmo pai e o mesmo nome-núcleo. A duplicata
    só some se estiver vazia, sem subcoleções, e se exatamente uma irmã tiver conteúdo; com
    mais de uma irmã ocupada não há como saber qual manter.
    """
    stats.setdefault('deleted_empty_duplicate_collections', 0)
    stats.setdefault('skipped_empty_duplicate_collections', 0)
    parents_with_children = {
        (col.get('data') or {}).get('parentCollection') for col in collections
    } - {None, False, ''}

    groups: dict[tuple, list[dict]] = {}
    for col in collections:
        data = col.get('data') or {}
        core = normalize_duplicate_collection_core_name(data.get('name', ''))
        if col.get('key') and core:
            groups.setdefault((data.get('parentCollection') or None, core), []).append(col)

    changed = False
    for members in groups.values():
        if len(members) < 2:
            continue
        occupied: list[dict] = []
        empty: list[dict] = []
        for col in members:
            if col['key'] in parents_with_children or _collection_has_items(zot, col):
                occupied.append(col)
            else:
                empty.append(col)
        if len(occupied) != 1:
            continue
        for col in empty:
            if not re.search(r'\[[^\]]*\]\s*$', (col.get('data') or {}).get('name', '')):
                continue
            if _delete_empty_collection(zot, col, 'duplicata vazia', stats):
                stats['deleted_empty_duplicate_collections'] += 1
                changed = True
            else:
                stats['skipped_empty_duplicate_collections'] += 1
    return changed


def merge_drive_renamed_collections(
    zot: zotero.Zotero,
    collections: list[dict],
    drive_root: str,
    move_evidence: dict[tuple[str, str], set],
    stats: dict,
) -> bool:
    """Apaga a coleção antiga de um rename feito no drive depois que os itens migraram.

    `move_evidence[(antiga, nova)]` guarda os itens que saíram de uma para a outra. A antiga
    só é apagada se todos foram para uma única irmã, ela não tem subcoleções nem itens e a
    pasta antiga do drive está vazia enquanto a nova tem conteúdo.
    """
    stats.setdefault('merged_drive_renamed_collections', 0)
    stats.setdefault('skipped_drive_renamed_collections', 0)
    by_key_raw = {col['key']: col for col in collections if col.get('key')}
    path_by_key, _children, _ = build_collection_path_model(collections)
    parents_with_children = {
        (col.get('data') or {}).get('parentCollection') for col in collections
    } - {None, False, ''}

    destinations: dict[str, set[str]] = {}
    for (old_key, new_key), items in move_evidence.items():
        if items:
            destinations.setdefault(old_key, set()).add(new_key)

    changed = False
    for old_key, new_keys in destinations.items():
        old = by_key_raw.get(old_key)
        new = by_key_raw.get(next(iter(new_keys))) if len(new_keys) == 1 else None
        if (
            old is None
            or new is None
            or old_key not in path_by_key
            or new['key'] not in path_by_key
            or old_key in parents_with_children
            or (old.get('data') or {}).get('parentCollection') != (new.get('data') or {}).get('parentCollection')
        ):
            stats['skipped_drive_renamed_collections'] += 1
            continue
        old_dir = resolve_confined_path(drive_root, *path_by_key[old_key]['relative_parts'])
        new_dir = resolve_confined_path(drive_root, *path_by_key[new['key']]['relative_parts'])
        if not old_dir or not new_dir:
            stats['skipped_drive_renamed_collections'] += 1
            continue
        old_dir_empty = not os.path.isdir(old_dir) or not os.listdir(old_dir)
        new_dir_has_content = os.path.isdir(new_dir) and bool(os.listdir(new_dir))
        if not old_dir_empty or not new_dir_has_content or _collection_has_items(zot, old, key=old_key):
            stats['skipped_drive_renamed_collections'] += 1
            continue
        if not _delete_empty_collection(zot, old, 'renomeada no drive', stats):
            stats['skipped_drive_renamed_collections'] += 1
            continue
        if os.path.isdir(old_dir):
            os.rmdir(old_dir)
        stats['merged_drive_renamed_collections'] += 1
        changed = True
    return changed


def sync_registered_folders_state(drive_root: str | Path, collection_by_key: dict[str, dict]) -> bool:
    """Regrava `.zotero_folders.json` com o caminho atual de cada coleção.

    O arquivo é lido por `get_registered_folders()` para reconhecer pastas gerenciadas;
    sem esta atualização ele ficaria com caminhos de coleções já renomeadas.
    """
    state = {
        key: payload['relative_path']
        for key, payload in collection_by_key.items()
        if payload.get('relative_path')
    }
    state_file = Path(drive_root) / '.zotero_folders.json'
    temporary = state_file.with_name(state_file.name + '.tmp')
    try:
        temporary.write_text(json.dumps(state, ensure_ascii=False, indent=2, sort_keys=True), encoding='utf-8')
        os.replace(temporary, state_file)
    except OSError as exc:
        logging.error("[COLLECTION] Could not write %s: %s", state_file, exc)
        return False
    return True


# --- Sincronização bidirecional pasta do drive <> coleção Zotero -----------------------
#
# A identidade estável de uma coleção é a chave Zotero. O livro-razão `.zotero_folders.json`
# (chave -> caminho relativo da última execução limpa) permite distinguir "o usuário
# renomeou/moveu/apagou" de "isto é novo". Cada mudança estrutural vira a operação
# equivalente no lado que NÃO mudou, em vez de criar uma coleção nova, mover todos os PDFs
# e apagar a antiga. Itens nunca são apagados por nenhum destes caminhos.

FOLDER_LEDGER_NAME = '.zotero_folders.json'
MAX_COLLECTION_DELETES_PER_RUN = 10
FOLDER_RENAME_MIN_OVERLAP = 0.5


def folder_sync_dry_run() -> bool:
    """Com ZOTERO_FOLDER_SYNC_DRY_RUN=1 o plano é registrado no log e nada é alterado."""
    return os.environ.get('ZOTERO_FOLDER_SYNC_DRY_RUN') == '1'


_WINDOWS_DRIVE_PREFIX_RE = re.compile(r'^[A-Za-z]:')


def validate_vault_relative_path(drive_root: str | Path, relative_path: str) -> tuple[str, ...]:
    """Valida um caminho relativo do livro-razão e garante contenção estrita sob `drive_root`."""
    if not isinstance(relative_path, str) or not relative_path:
        raise ValueError("empty relative path")
    if '\x00' in relative_path:
        raise ValueError("path contains null byte")
    if relative_path.startswith('/'):
        raise ValueError("absolute path not allowed")
    if '\\' in relative_path:
        raise ValueError("backslash not allowed")
    if _WINDOWS_DRIVE_PREFIX_RE.match(relative_path):
        raise ValueError("Windows drive prefix not allowed")
    parts = tuple(relative_path.split('/'))
    if any(not part or part in ('.', '..') for part in parts):
        raise ValueError("invalid path segment ('.', '..', or empty)")
    try:
        root_resolved = Path(drive_root).resolve()
        candidate = root_resolved.joinpath(*parts).resolve()
    except (OSError, RuntimeError) as exc:
        raise ValueError(f"could not resolve path: {exc}") from exc
    if not candidate.is_relative_to(root_resolved) or candidate == root_resolved:
        raise ValueError("path escapes vault root")
    return parts


def load_folder_ledger(drive_root: str | Path) -> dict[str, str]:
    """Lê o livro-razão chave -> caminho. Arquivo ausente ou ilegível equivale a vazio."""
    state_file = Path(drive_root) / FOLDER_LEDGER_NAME
    try:
        raw = json.loads(state_file.read_text(encoding='utf-8'))
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as exc:
        logging.warning("[FOLDER-SYNC] Unreadable folder ledger (%s); treating as missing.", exc)
        return {}
    if not isinstance(raw, dict):
        return {}
    validated: dict[str, str] = {}
    for k, v in raw.items():
        if not isinstance(k, str) or not isinstance(v, str):
            logging.warning("[FOLDER-SYNC] Invalid folder ledger entry ignored (%r -> %r): invalid type.", k, v)
            continue
        try:
            validate_vault_relative_path(drive_root, v)
        except ValueError as exc:
            logging.warning("[FOLDER-SYNC] Invalid folder ledger entry ignored (%r -> %r): %s.", k, v, exc)
            continue
        validated[k] = v
    return validated


def folder_ledger_max_age_days() -> int:
    """Idade máxima do livro-razão para ainda valer como memória (ZOTERO_FOLDER_LEDGER_MAX_AGE_DAYS)."""
    try:
        return max(1, int(os.environ.get('ZOTERO_FOLDER_LEDGER_MAX_AGE_DAYS', '14')))
    except ValueError:
        return 14


def folder_ledger_age_days(drive_root: str | Path) -> float | None:
    try:
        return (time.time() - os.path.getmtime(Path(drive_root) / FOLDER_LEDGER_NAME)) / 86400
    except OSError:
        return None


def _vault_dir(drive_root: str | Path, relative_path: str) -> str:
    parts = validate_vault_relative_path(drive_root, relative_path)
    return os.path.join(str(drive_root), *parts)


def _dir_has_files(path: str) -> bool:
    """True se houver qualquer arquivo visível sob `path` (PDFs, notas .md, anexos)."""
    for _root, _dirs, files in os.walk(path):
        if any(not name.startswith('.') for name in files):
            return True
    return False


def _remove_empty_tree(path: str) -> bool:
    """Remove uma árvore sem nenhum arquivo. Falha (False) se sobrar qualquer arquivo."""
    try:
        for root, _dirs, _files in os.walk(path, topdown=False):
            os.rmdir(root)
    except OSError:
        return False
    return True


def rename_cache_prefix(cache: dict[str, dict], old_dir: str, new_dir: str) -> int:
    """Move no cache de hash todas as entradas de uma pasta renomeada, sem rehashear."""
    _ensure_loaded_before_global_mutation(cache)
    old_prefix = _normalize_cache_path(old_dir).rstrip(os.sep) + os.sep
    new_prefix = _normalize_cache_path(new_dir).rstrip(os.sep) + os.sep
    moved = [key for key in cache if key.startswith(old_prefix)]
    if moved:
        for key in moved:
            cache[new_prefix + key[len(old_prefix):]] = cache.pop(key)
        _mark_hash_cache_dirty(cache)
    return len(moved)


def drive_ledger_is_healthy(drive_root: str | Path, ledger: dict[str, str]) -> bool:
    """Evita agir sobre um mount vazio ou desmontado.

    Se o livro-razão lembra de pastas e NENHUMA existe, o drive provavelmente não está
    montado: tratar isso como "todas as pastas foram apagadas" removeria coleções à toa.
    """
    if not os.path.isdir(str(drive_root)):
        return False
    if not ledger:
        return True
    for rel in ledger.values():
        try:
            target = _vault_dir(drive_root, rel)
        except ValueError as exc:
            logging.warning("[FOLDER-SYNC] Unsafe path ignored during drive check (%r): %s.", rel, exc)
            continue
        if os.path.isdir(target):
            return True
    return False


def build_collection_pdf_names(
    attachments: list[dict],
    parent_items_by_key: dict[str, dict],
) -> dict[str, set[str]]:
    """Nomes normalizados dos PDFs de cada coleção, pelo nome original e pelo canônico."""
    names: dict[str, set[str]] = {}
    for item in attachments:
        if not attachment_is_pdf(item):
            continue
        data = item.get('data', {})
        filename = get_filename_from_item(item)
        if not filename:
            continue
        variants = {normalize_aggressive(os.path.basename(filename))}
        canonical = canonical_parent_pdf_filename(parent_items_by_key.get(data.get('parentItem')))
        if canonical:
            variants.add(normalize_aggressive(canonical))
        variants.discard('')
        for collection_key in item_collection_keys_from_context(item, parent_items_by_key):
            names.setdefault(collection_key, set()).update(variants)
    return names


def plan_collection_folder_actions(
    collection_by_key: dict[str, dict],
    ledger: dict[str, str],
    drive_root: str | Path,
    pdf_names_by_collection: dict[str, set[str]],
    path_to_key: dict[str, str],
) -> list[dict]:
    """Compara livro-razão, Zotero e drive e devolve as ações; só lê, nunca escreve."""
    from collections import Counter as _Counter

    actions: list[dict] = []
    renamed_prefixes: list[tuple[str, str]] = []

    # 1. Mudanças feitas no Zotero: o caminho atual difere do lembrado. Rasas primeiro,
    #    para que renomear um pai leve os filhos junto (caminho efetivo igual ao novo).
    def _depth(key: str) -> int:
        col = collection_by_key.get(key)
        return (col['relative_path'] if col else ledger[key]).count('/')

    for key in sorted(ledger, key=lambda k: (_depth(k), k)):
        old = ledger[key]
        for src, dst in renamed_prefixes:
            if old == src or old.startswith(src + '/'):
                old = dst + old[len(src):]
        col = collection_by_key.get(key)
        if col is None:
            try:
                old_dir = _vault_dir(drive_root, old)
            except ValueError as exc:
                actions.append({'type': 'conflict', 'key': key, 'reason': f"caminho inseguro '{old}': {exc}"})
                continue
            if os.path.isdir(old_dir) and not _dir_has_files(old_dir):
                actions.append({'type': 'remove_empty_drive_dir', 'key': key, 'path': old})
            continue
        new = col['relative_path']
        if old != new:
            try:
                _vault_dir(drive_root, old)
                _vault_dir(drive_root, new)
            except ValueError as exc:
                actions.append({
                    'type': 'conflict', 'key': key,
                    'reason': f"caminho inseguro '{old}' -> '{new}': {exc}",
                })
                continue
            actions.append({'type': 'rename_drive_dir', 'key': key, 'old': old, 'new': new})
            renamed_prefixes.append((old, new))

    # 2. Mudanças feitas no drive: o Zotero ainda bate com o razão, mas a pasta sumiu.
    vanished: list[str] = []
    for key in sorted(collection_by_key, key=lambda k: collection_by_key[k]['relative_path'].count('/')):
        path = collection_by_key[key]['relative_path']
        if ledger.get(key) != path:
            continue
        try:
            path_dir = _vault_dir(drive_root, path)
        except ValueError as exc:
            actions.append({'type': 'conflict', 'key': key, 'reason': f"caminho inseguro '{path}': {exc}"})
            continue
        if os.path.isdir(path_dir):
            continue
        parent_rel = path.rpartition('/')[0]
        try:
            parent_dir = _vault_dir(drive_root, parent_rel) if parent_rel else str(drive_root)
        except ValueError as exc:
            actions.append({'type': 'conflict', 'key': key, 'reason': f"caminho pai inseguro '{parent_rel}': {exc}"})
            continue
        if os.path.isdir(parent_dir):  # pai ausente: tratado no nível do ancestral
            vanished.append(key)

    proposals: list[tuple[str, str, str]] = []
    unmatched_siblings_by_parent: dict[str, list[tuple[str, str, set[str]]]] = {}
    for key in vanished:
        zotero_names = pdf_names_by_collection.get(key) or set()
        if not zotero_names:
            continue
        parent_rel = collection_by_key[key]['relative_path'].rpartition('/')[0]
        try:
            parent_dir = _vault_dir(drive_root, parent_rel) if parent_rel else str(drive_root)
        except ValueError as exc:
            actions.append({'type': 'conflict', 'key': key, 'reason': f"caminho pai inseguro '{parent_rel}': {exc}"})
            continue
        if parent_rel not in unmatched_siblings_by_parent:
            cached_siblings: list[tuple[str, str, set[str]]] = []
            try:
                with os.scandir(parent_dir) as parent_entries:
                    siblings = sorted(parent_entries, key=lambda entry: entry.name)
            except OSError:
                siblings = []
            for entry in siblings:
                if not entry.is_dir() or entry.name.startswith('.'):
                    continue
                rel = f"{parent_rel}/{entry.name}" if parent_rel else entry.name
                if normalize_relative_path_key(rel) in path_to_key:
                    continue
                try:
                    with os.scandir(entry.path) as child_entries:
                        drive_names = {
                            normalize_aggressive(child.name)
                            for child in child_entries
                            if child.is_file() and child.name.lower().endswith('.pdf')
                        }
                except OSError:
                    continue
                cached_siblings.append((rel, entry.name, drive_names))
            unmatched_siblings_by_parent[parent_rel] = cached_siblings
        for rel, entry_name, drive_names in unmatched_siblings_by_parent[parent_rel]:
            matched = len(drive_names & zotero_names)
            if (
                matched
                and matched / len(drive_names) >= FOLDER_RENAME_MIN_OVERLAP
                and matched / len(zotero_names) >= FOLDER_RENAME_MIN_OVERLAP
            ):
                proposals.append((key, rel, entry_name))

    per_key = _Counter(p[0] for p in proposals)
    per_dir = _Counter(p[1] for p in proposals)
    for key, rel, new_name in proposals:
        if per_key[key] == 1 and per_dir[rel] == 1:
            actions.append({
                'type': 'rename_collection', 'key': key,
                'old_name': collection_by_key[key]['name'], 'new_name': new_name, 'path': rel,
            })
        else:
            actions.append({'type': 'conflict', 'key': key, 'reason': f"renomeação ambígua para '{rel}'"})

    # 3. Pasta apagada sem destino identificável: só coleção vazia e sem filhos é removida.
    has_children = {col['parent'] for col in collection_by_key.values() if col.get('parent')}
    proposed_keys = {p[0] for p in proposals}
    for key in vanished:
        if key in proposed_keys or key in has_children or pdf_names_by_collection.get(key):
            continue
        actions.append({
            'type': 'delete_empty_collection', 'key': key,
            'path': collection_by_key[key]['relative_path'],
        })
    return actions


def apply_collection_folder_actions(
    zot: zotero.Zotero,
    actions: list[dict],
    collections: list[dict],
    drive_root: str | Path,
    stats: dict,
    dry_run: bool = False,
) -> tuple[bool, bool]:
    """Executa o plano. Devolve (drive_mudou, coleções_mudaram)."""
    raw_by_key = {col['key']: col for col in collections if col.get('key')}
    drive_changed = collections_changed = False
    prefix = '[FOLDER-SYNC][dry-run]' if dry_run else '[FOLDER-SYNC]'

    for action in actions:
        kind = action['type']
        key = action.get('key')
        if kind == 'conflict':
            stats['folder_sync_conflicts'] += 1
            log_event("ZSW-FOLD-001", "%s Conflict on collection %s: %s.", prefix, key, action['reason'], subject=key)

        elif kind == 'rename_drive_dir':
            try:
                src = _vault_dir(drive_root, action['old'])
                dst = _vault_dir(drive_root, action['new'])
            except ValueError as exc:
                stats['folder_sync_errors'] += 1
                logging.error(
                    "%s Unsafe path blocked while renaming '%s' -> '%s': %s",
                    prefix, action['old'], action['new'], exc,
                )
                continue
            if not os.path.isdir(src):
                continue  # já veio junto com o pai, ou nunca existiu
            if os.path.exists(dst) and not _dir_has_files(dst) and _dir_has_files(src):
                if not dry_run and not _remove_empty_tree(dst):
                    stats['folder_sync_conflicts'] += 1
                    log_event("ZSW-FOLD-001", "%s Destination '%s' exists and is not empty.", prefix, action['new'],
                              subject=action['new'])
                    continue
            elif os.path.exists(dst):
                if not _dir_has_files(src):
                    logging.info("%s Empty old folder '%s' removed (destination '%s' already exists).", prefix, action['old'], action['new'])
                    if not dry_run:
                        _remove_empty_tree(src)
                        drive_changed = True
                else:
                    stats['folder_sync_conflicts'] += 1
                    log_event(
                        "ZSW-FOLD-001",
                        "%s '%s' and '%s' both have content; nothing was moved. Files will be relocated one by one.",
                        prefix, action['old'], action['new'], subject=f"{action['old']}>{action['new']}",
                    )
                continue
            logging.info("%s Collection moved/renamed in Zotero: folder '%s' -> '%s'.", prefix, action['old'], action['new'])
            if dry_run:
                continue
            try:
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                os.rename(src, dst)
            except OSError as exc:
                stats['folder_sync_errors'] += 1
                logging.error("%s Failed to rename folder '%s': %s", prefix, action['old'], exc)
                continue
            rename_cache_prefix(HASH_CACHE, src, dst)
            record_duplicate_action({
                'action': 'folder_rename', 'collection_key': key,
                'original': action['old'], 'kept': action['new'], 'reason': 'coleção renomeada no Zotero',
            })
            stats['folder_sync_drive_renames'] += 1
            drive_changed = True

        elif kind == 'rename_collection':
            raw = raw_by_key.get(key)
            if raw is None:
                continue
            logging.info(
                "%s Folder renamed on drive: collection %s '%s' -> '%s'.",
                prefix, key, action['old_name'], action['new_name'],
            )
            if dry_run:
                continue
            payload = dict(raw.get('data') or {})
            payload.update({'key': key, 'name': action['new_name'], 'version': _collection_version(raw)})
            try:
                response = zot.update_collection(payload)
            except Exception as exc:
                stats['folder_sync_errors'] += 1
                logging.error("%s Failed to rename collection %s: %s", prefix, key, exc)
                continue
            status = getattr(response, 'status_code', None)
            if status not in (200, 204):
                stats['folder_sync_errors'] += 1
                logging.warning("%s API refused to rename collection %s: HTTP %s", prefix, key, status)
                continue
            record_duplicate_action({
                'action': 'collection_rename', 'collection_key': key,
                'original': action['old_name'], 'kept': action['new_name'], 'reason': 'pasta renomeada no drive',
            })
            stats['folder_sync_collection_renames'] += 1
            collections_changed = True

        elif kind == 'delete_empty_collection':
            raw = raw_by_key.get(key)
            if raw is None:
                continue
            try:
                occupied = _collection_has_items(zot, raw, key=key)
            except Exception as exc:
                stats['folder_sync_errors'] += 1
                logging.warning("%s Could not check collection %s: %s", prefix, key, exc)
                continue
            if occupied:
                continue  # tem itens: a pasta será recriada, nada é apagado
            if _delete_empty_collection(zot, raw, 'pasta removida do drive', stats):
                stats['folder_sync_collection_deletes'] += 1
                collections_changed = True

        elif kind == 'remove_empty_drive_dir':
            try:
                target_dir = _vault_dir(drive_root, action['path'])
            except ValueError as exc:
                stats['folder_sync_errors'] += 1
                logging.error(
                    "%s Unsafe path blocked while removing '%s': %s",
                    prefix, action['path'], exc,
                )
                continue
            logging.info("%s Collection deleted in Zotero: empty folder '%s' removed.", prefix, action['path'])
            if not dry_run and _remove_empty_tree(target_dir):
                drive_changed = True
    return drive_changed, collections_changed


def reconcile_collection_folder_renames(
    zot: zotero.Zotero,
    collections: list[dict],
    attachments: list[dict],
    parent_items_by_key: dict[str, dict],
    drive_root: str | Path,
    stats: dict,
    drive_scan: DriveScan | None = None,
) -> bool:
    """Passo do sync: planeja e aplica renomeações/remoções entre pastas e coleções.

    Devolve True quando coleções do Zotero mudaram (o chamador deve recarregá-las).
    """
    for counter in (
        'folder_sync_drive_renames', 'folder_sync_collection_renames',
        'folder_sync_collection_deletes', 'folder_sync_conflicts', 'folder_sync_errors',
    ):
        stats.setdefault(counter, 0)
    ledger = load_folder_ledger(drive_root)
    if not ledger:
        logging.info("[FOLDER-SYNC] No previous folder ledger; this run will only initialize it.")
        return False
    age_days = folder_ledger_age_days(drive_root)
    if age_days is not None and age_days > folder_ledger_max_age_days():
        logging.warning(
            "[FOLDER-SYNC] Folder ledger is %.0f days old (limit %d): too stale to determine renames or deletions. This run will only refresh it.", age_days, folder_ledger_max_age_days(),
        )
        return False
    if not drive_ledger_is_healthy(drive_root, ledger):
        stats['folder_sync_blocked'] = True
        stats['folder_sync_errors'] += 1
        log_event(
            "ZSW-FOLD-003",
            "No folder from the ledger exists in '%s'; the drive appears unmounted. No structural action will be taken in this run.", drive_root,
        )
        return False
    collection_by_key, _children, path_to_key = build_collection_path_model(collections)
    actions = plan_collection_folder_actions(
        collection_by_key, ledger, drive_root,
        build_collection_pdf_names(attachments, parent_items_by_key), path_to_key,
    )
    if not actions:
        return False
    logging.info("[FOLDER-SYNC] %d action(s) planned.", len(actions))
    drive_changed, collections_changed = apply_collection_folder_actions(
        zot, actions, collections, drive_root, stats, dry_run=folder_sync_dry_run(),
    )
    if drive_changed and drive_scan is not None:
        drive_scan.invalidate()
    return collections_changed


def prune_superseded_collections(
    zot: zotero.Zotero,
    collections: list[dict],
    drive_root: str | Path,
    move_evidence: dict[tuple[str, str], set],
    stats: dict,
) -> bool:
    """Apaga coleções vazias que sobraram: renomeadas no drive (com evidência) e duplicatas."""
    if stats.get('folder_sync_blocked'):
        return False
    merged = merge_drive_renamed_collections(zot, collections, str(drive_root), move_evidence, stats)
    if merged:  # versões das coleções mudaram; a limpeza precisa da lista nova
        collections = fetch_zotero_collections(zot, refresh=True, read_only=True)
    cleaned = cleanup_empty_duplicate_zotero_collections(zot, collections, stats)
    return merged or cleaned


def write_folder_ledger_if_clean(
    drive_root: str | Path,
    collection_by_key: dict[str, dict],
    stats: dict,
) -> bool:
    """Grava o livro-razão no fim de uma execução sem falha estrutural."""
    if folder_sync_dry_run():
        logging.info("[FOLDER-SYNC][dry-run] Folder ledger not written.")
        return False
    if stats.get('folder_sync_blocked') or stats.get('folder_sync_errors'):
        logging.warning("[FOLDER-SYNC] Folder ledger preserved: a structural error occurred in this run.")
        return False
    return sync_registered_folders_state(drive_root, collection_by_key)


def load_synced_pdf_ledger(path: str | None = None) -> dict | None:
    """Load the versioned ledger of previously synced Drive PDFs."""
    target = path or SYNCED_PDF_LEDGER_FILE
    try:
        with open(target, "r", encoding="utf-8") as fh:
            payload = json.load(fh)
    except (OSError, ValueError):
        return None
    if not isinstance(payload, dict):
        return None
    if payload.get("version") != SYNCED_PDF_LEDGER_VERSION:
        return None
    entries = payload.get("entries")
    if not isinstance(entries, dict):
        return None
    return {
        "version": SYNCED_PDF_LEDGER_VERSION,
        "updated_at": str(payload.get("updated_at") or ""),
        "entries": {
            str(k): v for k, v in entries.items()
            if isinstance(k, str) and isinstance(v, dict)
        },
    }


def save_synced_pdf_ledger(
    entries: dict[str, dict],
    path: str | None = None,
    *,
    updated_at: str | None = None,
) -> None:
    """Persist the synced PDFs ledger atomically."""
    target = path or SYNCED_PDF_LEDGER_FILE
    parent_dir = os.path.dirname(target)
    if parent_dir:
        os.makedirs(parent_dir, exist_ok=True)
    tmp_path = f"{target}.tmp.{os.getpid()}"
    payload = {
        "version": SYNCED_PDF_LEDGER_VERSION,
        "updated_at": updated_at or datetime.now(UTC).isoformat(),
        "entries": dict(entries or {}),
    }
    try:
        with open(tmp_path, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, ensure_ascii=False, indent=2, sort_keys=True)
        os.replace(tmp_path, target)
    except OSError as exc:
        logging.warning("[DRIVE-DEL] Failed to save PDF ledger to '%s': %s", target, exc)
        try:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)
        except OSError:
            pass


def build_synced_pdf_ledger_entries(
    target_folder: str,
    attachments: list[dict],
    parent_items_by_key: dict[str, dict],
    collection_by_key: dict[str, dict],
    drive_paths: list[str],
    key_to_path: dict[str, str],
    *,
    drive_indexes: tuple[dict, dict, dict, dict] | None = None,
    stat_lookup: Callable[[str], os.stat_result | None] | None = None,
) -> dict[str, dict]:
    """Build ledger entries for PDF attachments currently confirmed present on Drive."""
    resolved_indexes = _resolve_drive_indexes(target_folder, drive_paths, drive_indexes)
    entries: dict[str, dict] = {}
    for att in attachments:
        if not attachment_is_pdf(att):
            continue
        data = att.get("data", {})
        if data.get("deleted"):
            continue
        att_key = str(att.get("key") or data.get("key") or "").strip()
        if not att_key:
            continue
        filename = os.path.basename(get_filename_from_item(att) or "")
        if not filename:
            continue
        parent_key = str(data.get("parentItem") or "").strip()
        resolved = _resolve_attachment_drive_path(
            att,
            filename,
            target_folder,
            parent_items_by_key,
            collection_by_key,
            resolved_indexes,
        )
        if resolved is None:
            continue
        matched_drive_path, relpath = resolved
        drive_stat = stat_lookup(matched_drive_path) if stat_lookup is not None else None
        cached_hash = (
            get_cached_hash(matched_drive_path, HASH_CACHE, stat_result=drive_stat)
            if (stat_lookup is None or drive_stat is not None)
            else None
        ) or ""
        if not cached_hash:
            local_path = key_to_path.get(att_key)
            if local_path:
                cached_hash = get_cached_hash(local_path, HASH_CACHE) or ""
        entries[att_key] = {
            "relative_path": relpath,
            "filename": filename,
            "parent_key": parent_key,
            "hash": cached_hash,
        }
    return entries


def write_synced_pdf_ledger_if_clean(
    target_folder: str,
    attachments: list[dict],
    parent_items_by_key: dict[str, dict],
    collection_by_key: dict[str, dict],
    drive_paths: list[str],
    key_to_path: dict[str, str],
    stats: dict,
    *,
    path: str | None = None,
    drive_indexes: tuple[dict, dict, dict, dict] | None = None,
    stat_lookup: Callable[[str], os.stat_result | None] | None = None,
) -> bool:
    """Persist the synced PDFs ledger only after a clean sync on a non-empty Drive."""
    if not drive_paths:
        logging.warning("[DRIVE-DEL] PDF ledger preserved: drive scan was empty.")
        return False
    if int(stats.get("errors", 0) or 0) > 0:
        logging.warning("[DRIVE-DEL] PDF ledger preserved: errors occurred in this run.")
        return False
    if int(stats.get("recoverable_hash_skips", 0) or 0) > 0:
        logging.warning("[DRIVE-DEL] PDF ledger preserved: recoverable hash skips occurred.")
        return False
    if int(stats.get("drive_deleted_blocked_safety_cap", 0) or 0) > 0:
        logging.warning(
            "[DRIVE-DEL] PDF ledger preserved: bulk deletion blocked by safety cap."
        )
        return False
    entries = build_synced_pdf_ledger_entries(
        target_folder,
        attachments,
        parent_items_by_key,
        collection_by_key,
        drive_paths,
        key_to_path,
        drive_indexes=drive_indexes,
        stat_lookup=stat_lookup,
    )
    if not entries:
        return False
    save_synced_pdf_ledger(entries, path=path)
    return True


def plan_drive_deleted_zotero_trash(
    ledger: dict | None,
    attachments: list[dict],
    parent_items_by_key: dict[str, dict],
    drive_name_index: dict,
    drive_aggressive_index: dict,
    drive_path_index: dict,
    drive_path_aggressive_index: dict,
    drive_hash_lookup: Callable[[], dict] | dict,
    *,
    now: datetime | None = None,
    max_deletes: int = DRIVE_DELETE_MAX_PER_RUN,
    max_ratio: float = DRIVE_DELETE_MAX_RATIO,
    max_age_days: int = DRIVE_DELETE_LEDGER_MAX_AGE_DAYS,
    allow_bulk_delete: bool = False,
) -> tuple[list[dict], str]:
    """Identify previously synced PDFs removed on Drive, guarded by age, mount, hash, recency, and caps."""
    if not isinstance(ledger, dict) or ledger.get("version") != SYNCED_PDF_LEDGER_VERSION:
        return [], "no_ledger"
    ledger_entries = ledger.get("entries")
    if not isinstance(ledger_entries, dict) or not ledger_entries:
        return [], "empty_ledger"
    if not drive_name_index:
        return [], "empty_drive"

    updated_dt = parse_zotero_date(str(ledger.get("updated_at") or ""))
    if updated_dt is None:
        return [], "invalid_ledger_date"
    if updated_dt.tzinfo is None:
        updated_dt = updated_dt.replace(tzinfo=UTC)
    current_dt = now or datetime.now(UTC)
    if current_dt.tzinfo is None:
        current_dt = current_dt.replace(tzinfo=UTC)
    if (current_dt - updated_dt) > timedelta(days=max_age_days):
        logging.warning("[DRIVE-DEL] Stale ledger (> %d days); deletions skipped in this run.", max_age_days)
        return [], "stale_ledger"

    att_by_key = build_item_by_key(attachments)
    raw_missing: list[tuple[str, dict, dict]] = []
    for att_key, entry in ledger_entries.items():
        if not isinstance(entry, dict):
            continue
        att_item = att_by_key.get(att_key)
        if not att_item or not attachment_is_pdf(att_item):
            continue
        att_data = att_item.get("data", {})
        if att_data.get("deleted"):
            continue
        relpath = str(entry.get("relative_path") or "")
        ledger_filename = os.path.basename(str(entry.get("filename") or ""))
        current_filename = os.path.basename(get_filename_from_item(att_item) or "")
        if (
            ledger_filename
            and current_filename
            and normalize_filename(ledger_filename) != normalize_filename(current_filename)
        ):
            continue
        filename = current_filename or ledger_filename
        if relpath and (
            normalize_relative_path_key(relpath) in drive_path_index
            or normalize_relative_path_aggressive_key(relpath) in drive_path_aggressive_index
        ):
            continue
        if filename and (
            normalize_filename(filename) in drive_name_index
            or normalize_aggressive(filename) in drive_aggressive_index
        ):
            continue
        raw_missing.append((att_key, entry, att_item))

    if not raw_missing:
        return [], "none"

    drive_hashes = drive_hash_lookup() if callable(drive_hash_lookup) else (drive_hash_lookup or {})
    candidates: list[dict] = []
    for att_key, entry, att_item in raw_missing:
        att_data = att_item.get("data", {})
        entry_hash = str(entry.get("hash") or "").strip()
        if entry_hash and entry_hash in drive_hashes:
            logging.info(
                "[DRIVE-DEL] '%s' (%s) missing from old path, but hash still exists on drive (moved/renamed).",
                entry.get("filename") or att_key,
                att_key,
            )
            continue

        att_mod = parse_zotero_date(str(att_data.get("dateModified") or ""))
        if att_mod is not None:
            if att_mod.tzinfo is None:
                att_mod = att_mod.replace(tzinfo=UTC)
            if att_mod > updated_dt:
                logging.info("[DRIVE-DEL] '%s' (%s) modified in Zotero after ledger snapshot; preserving.", entry.get("filename") or att_key, att_key)
                continue

        parent_key = str(att_data.get("parentItem") or entry.get("parent_key") or "").strip()
        parent_item = parent_items_by_key.get(parent_key) if parent_key else None
        if parent_item:
            par_mod = parse_zotero_date(str(parent_item.get("data", parent_item).get("dateModified") or ""))
            if par_mod is not None:
                if par_mod.tzinfo is None:
                    par_mod = par_mod.replace(tzinfo=UTC)
                if par_mod > updated_dt:
                    logging.info("[DRIVE-DEL] Parent %s of %s modified in Zotero after ledger snapshot; preserving.", parent_key, att_key)
                    continue

        candidates.append(
            {
                "attachment_key": att_key,
                "parent_key": parent_key,
                "filename": os.path.basename(get_filename_from_item(att_item) or entry.get("filename") or ""),
                "relative_path": str(entry.get("relative_path") or ""),
                "attachment_item": att_item,
            }
        )

    if not candidates:
        return [], "none"
    exceeds_safety_cap = len(candidates) > max_deletes or (
        len(ledger_entries) >= 20 and (len(candidates) / len(ledger_entries)) > max_ratio
    )
    if exceeds_safety_cap and not allow_bulk_delete:
        logging.warning(
            "[DRIVE-DEL] Safety cap: %d/%d PDF(s) missing from drive exceed the limit (%d or %.0f%%). Nothing was moved to trash.",
            len(candidates),
            len(ledger_entries),
            max_deletes,
            max_ratio * 100,
        )
        return candidates, "safety_cap_exceeded"
    if exceeds_safety_cap and allow_bulk_delete:
        logging.warning(
            "[DRIVE-DEL] Explicit override active (--confirm-bulk-drive-delete): allowing %d/%d PDF(s) missing from drive to be moved to Zotero Trash.",
            len(candidates),
            len(ledger_entries),
        )
    return candidates, "ok"


def reconcile_drive_deleted_pdfs(
    zot: zotero.Zotero,
    attachments: list[dict],
    parent_items_by_key: dict[str, dict],
    drive_name_index: dict,
    drive_aggressive_index: dict,
    drive_path_index: dict,
    drive_path_aggressive_index: dict,
    drive_hash_lookup: Callable[[], dict] | dict,
    stats: dict,
    *,
    ledger_path: str | None = None,
    now: datetime | None = None,
    max_deletes: int = DRIVE_DELETE_MAX_PER_RUN,
    max_ratio: float = DRIVE_DELETE_MAX_RATIO,
    allow_bulk_delete: bool = False,
) -> tuple[list[dict], bool, set[str]]:
    """Move Zotero attachments (and empty parents) to recoverable Trash when deleted on Drive."""
    stats.setdefault("drive_deleted_trashed_zotero", 0)
    stats.setdefault("drive_deleted_blocked_safety_cap", 0)
    ledger = load_synced_pdf_ledger(ledger_path)
    candidates, status = plan_drive_deleted_zotero_trash(
        ledger,
        attachments,
        parent_items_by_key,
        drive_name_index,
        drive_aggressive_index,
        drive_path_index,
        drive_path_aggressive_index,
        drive_hash_lookup,
        now=now,
        max_deletes=max_deletes,
        max_ratio=max_ratio,
        allow_bulk_delete=allow_bulk_delete,
    )
    if status == "safety_cap_exceeded":
        blocked_keys = {
            str(c["attachment_key"])
            for c in candidates
            if c.get("attachment_key")
        }
        blocked_count = len(blocked_keys) or len(candidates)
        ledger_count = len(ledger.get("entries") or {}) if isinstance(ledger, dict) else 0
        stats["drive_deleted_blocked_safety_cap"] = blocked_count
        log_event(
            "ZSW-DEL-001",
            "Safety cap blocked %d/%d Drive deletion(s) (limit %d or %.0f%%); no items were moved to Zotero Trash and blocked PDFs will not be re-downloaded in this cycle.",
            blocked_count,
            ledger_count,
            max_deletes,
            max_ratio * 100,
            subject="drive_delete_safety_cap",
            blocked_count=blocked_count,
            ledger_count=ledger_count,
            max_deletes=max_deletes,
            max_ratio=max_ratio,
        )
        stats["pending"] = max(int(stats.get("pending", 0) or 0), RUN.total("pending"))
        return attachments, False, blocked_keys
    if status != "ok" or not candidates:
        return attachments, False, set()

    candidate_att_keys = {c["attachment_key"] for c in candidates}
    candidate_att_by_key = {c["attachment_key"]: c["attachment_item"] for c in candidates}
    trashed_att_keys: set[str] = set()
    trashed_parent_keys: set[str] = set()

    unique_parent_keys = {
        c["parent_key"]
        for c in candidates
        if c.get("parent_key") and c["parent_key"] in parent_items_by_key
    }
    cached_children_by_parent: dict[str, list[dict]] | None = None
    if unique_parent_keys and stats.get("library_fetch_mode") in {"full", "incremental", "unchanged"}:
        try:
            cache = get_library_cache(zot)
            if cache.last_mode in {"full", "incremental", "unchanged"}:
                cached_children_by_parent = cache.children_for_parents(unique_parent_keys)
        except Exception as exc:
            logging.warning(
                "[DRIVE-DEL] Failed to read children from snapshot (%s); falling back to zot.children().",
                exc,
            )

    children_by_parent: dict[str, list[dict]] = {}
    parent_lookup_errors: dict[str, Exception] = {}
    for parent_key in unique_parent_keys:
        if cached_children_by_parent is not None and parent_key in cached_children_by_parent:
            children_by_parent[parent_key] = cached_children_by_parent[parent_key]
        else:
            try:
                children_by_parent[parent_key] = zot.children(parent_key)
            except Exception as exc:
                parent_lookup_errors[parent_key] = exc

    empty_parent_plans: dict[str, dict] = {}
    attachment_only_entries: list[dict] = []
    seen_candidate_keys: set[str] = set()

    for entry in candidates:
        att_key = entry["attachment_key"]
        if att_key in seen_candidate_keys:
            continue
        seen_candidate_keys.add(att_key)
        parent_key = entry["parent_key"]

        if parent_key and parent_key in parent_items_by_key:
            if parent_key in parent_lookup_errors:
                stats["errors"] = stats.get("errors", 0) + 1
                logging.warning(
                    "[DRIVE-DEL] Failed to move '%s' (%s) to trash: %s",
                    entry["filename"],
                    att_key,
                    parent_lookup_errors[parent_key],
                )
                continue

            if parent_key in empty_parent_plans:
                empty_parent_plans[parent_key]["att_keys"].append(att_key)
                continue

            children = children_by_parent.get(parent_key, [])
            surviving_children = [
                child for child in children
                if not (child.get("data") or {}).get("deleted")
                and (child.get("key") or (child.get("data") or {}).get("key")) not in candidate_att_keys
            ]
            if not surviving_children:
                parent_item = parent_items_by_key[parent_key]
                parent_title = str((parent_item.get("data") or parent_item).get("title") or "")
                non_deleted_children: list[dict] = []
                seen_child_keys: set[str] = set()
                for child in children:
                    child_data = child.get("data") or {}
                    if child_data.get("deleted"):
                        continue
                    child_key = child.get("key") or child_data.get("key")
                    if not child_key or child_key in seen_child_keys:
                        continue
                    seen_child_keys.add(child_key)
                    child_item = child
                    if not (child.get("version") or child_data.get("version")):
                        fallback_item = candidate_att_by_key.get(child_key)
                        if fallback_item is not None:
                            child_item = fallback_item
                    non_deleted_children.append({"key": child_key, "item": child_item})
                empty_parent_plans[parent_key] = {
                    "parent_key": parent_key,
                    "parent_item": parent_item,
                    "parent_title": parent_title,
                    "first_entry": entry,
                    "att_keys": [att_key],
                    "children": children,
                    "children_to_trash": non_deleted_children,
                }
                continue

        attachment_only_entries.append(entry)

    if not _supports_batch_trash_post(zot):
        for plan in empty_parent_plans.values():
            parent_key = plan["parent_key"]
            entry = plan["first_entry"]
            att_key = entry["attachment_key"]
            try:
                trashed_children = move_item_to_zotero_trash(
                    zot,
                    parent_key,
                    action="drive_delete_trash",
                    reason="deleted_on_drive",
                    title=plan["parent_title"],
                    children=plan["children"],
                    item=plan["parent_item"],
                )
                trashed_parent_keys.add(parent_key)
                trashed_att_keys.update(plan["att_keys"])
                trashed_att_keys.update(trashed_children)
                parent_items_by_key.pop(parent_key, None)
                stats["drive_deleted_trashed_zotero"] += 1
                logging.info(
                    "[DRIVE-DEL] '%s' deleted on drive -> parent %s and attachment(s) moved to Zotero trash.",
                    entry["filename"],
                    parent_key,
                )
            except Exception as exc:
                stats["errors"] = stats.get("errors", 0) + 1
                logging.warning("[DRIVE-DEL] Failed to move '%s' (%s) to trash: %s", entry["filename"], att_key, exc)

        for entry in attachment_only_entries:
            att_key = entry["attachment_key"]
            if att_key in trashed_att_keys:
                continue
            parent_key = entry["parent_key"]
            att_item = entry["attachment_item"]
            att_version = att_item.get("version") or (att_item.get("data") or {}).get("version")
            try:
                patch_item_deleted_flag(zot, att_key, att_version)
                record_duplicate_action(
                    {
                        "action": "drive_delete_trash_attachment",
                        "reason": "deleted_on_drive",
                        "item_key": att_key,
                        "parent_key": parent_key or None,
                        "title": entry["filename"][:200],
                    }
                )
                trashed_att_keys.add(att_key)
                stats["drive_deleted_trashed_zotero"] += 1
                logging.info(
                    "[DRIVE-DEL] '%s' (%s) deleted on drive -> attachment moved to Zotero trash.",
                    entry["filename"],
                    att_key,
                )
            except Exception as exc:
                stats["errors"] = stats.get("errors", 0) + 1
                logging.warning("[DRIVE-DEL] Failed to move '%s' (%s) to trash: %s", entry["filename"], att_key, exc)
    else:
        # Phase 1: batch-trash all child attachments of empty parents and all standalone/attachment-only items.
        phase1_entries: list[dict] = []
        phase1_seen: set[str] = set()
        for plan in empty_parent_plans.values():
            for child_entry in plan["children_to_trash"]:
                ckey = child_entry["key"]
                if ckey not in phase1_seen:
                    phase1_seen.add(ckey)
                    phase1_entries.append(child_entry)
        for entry in attachment_only_entries:
            att_key = entry["attachment_key"]
            if att_key not in phase1_seen:
                phase1_seen.add(att_key)
                phase1_entries.append({"key": att_key, "item": entry["attachment_item"]})

        phase1_result = trash_zotero_items_batch(zot, phase1_entries)
        phase1_confirmed: set[str] = phase1_result["confirmed"]
        phase1_failed: dict[str, object] = phase1_result["failed"]

        for entry in attachment_only_entries:
            att_key = entry["attachment_key"]
            parent_key = entry["parent_key"]
            if att_key in phase1_confirmed:
                record_duplicate_action(
                    {
                        "action": "drive_delete_trash_attachment",
                        "reason": "deleted_on_drive",
                        "item_key": att_key,
                        "parent_key": parent_key or None,
                        "title": entry["filename"][:200],
                    }
                )
                trashed_att_keys.add(att_key)
                stats["drive_deleted_trashed_zotero"] += 1
                logging.info(
                    "[DRIVE-DEL] '%s' (%s) deleted on drive -> attachment moved to Zotero trash.",
                    entry["filename"],
                    att_key,
                )
            else:
                err = phase1_failed.get(att_key, "falha ao mover anexo para a lixeira")
                stats["errors"] = stats.get("errors", 0) + 1
                logging.warning("[DRIVE-DEL] Failed to move '%s' (%s) to trash: %s", entry["filename"], att_key, err)

        # Phase 2: batch-trash only empty parents whose children were all confirmed trashed in Phase 1.
        phase2_plans: list[dict] = []
        phase2_entries: list[dict] = []
        for plan in empty_parent_plans.values():
            parent_key = plan["parent_key"]
            child_keys = [c["key"] for c in plan["children_to_trash"]]
            confirmed_child_keys = [ck for ck in child_keys if ck in phase1_confirmed]
            trashed_att_keys.update(confirmed_child_keys)
            failed_child_keys = [ck for ck in child_keys if ck not in phase1_confirmed]
            if failed_child_keys:
                entry = plan["first_entry"]
                first_failed = failed_child_keys[0]
                err = phase1_failed.get(first_failed, "falha ao mover anexo filho para a lixeira")
                stats["errors"] = stats.get("errors", 0) + 1
                logging.warning(
                    "[DRIVE-DEL] Failed to move '%s' (%s) to trash: %s",
                    entry["filename"],
                    first_failed,
                    err,
                )
                continue
            plan["confirmed_child_keys"] = confirmed_child_keys
            phase2_plans.append(plan)
            phase2_entries.append({"key": parent_key, "item": plan["parent_item"]})

        if phase2_entries:
            phase2_result = trash_zotero_items_batch(zot, phase2_entries)
            phase2_confirmed: set[str] = phase2_result["confirmed"]
            phase2_failed: dict[str, object] = phase2_result["failed"]

            for plan in phase2_plans:
                parent_key = plan["parent_key"]
                entry = plan["first_entry"]
                record_base = {
                    "reason": "deleted_on_drive",
                    "item_key": parent_key,
                    "kept_key": None,
                    "title": plan["parent_title"][:200],
                    "children_trashed": list(plan["confirmed_child_keys"]),
                }
                if parent_key in phase2_confirmed:
                    record_duplicate_action({**record_base, "action": "drive_delete_trash"})
                    trashed_parent_keys.add(parent_key)
                    trashed_att_keys.update(plan["att_keys"])
                    trashed_att_keys.update(plan["confirmed_child_keys"])
                    parent_items_by_key.pop(parent_key, None)
                    stats["drive_deleted_trashed_zotero"] += 1
                    logging.info(
                        "[DRIVE-DEL] '%s' deleted on drive -> parent %s and attachment(s) moved to Zotero trash.",
                        entry["filename"],
                        parent_key,
                    )
                else:
                    record_duplicate_action({**record_base, "action": "drive_delete_trash_partial"})
                    err = phase2_failed.get(parent_key, "falha ao mover item pai para a lixeira")
                    stats["errors"] = stats.get("errors", 0) + 1
                    logging.warning(
                        "[DRIVE-DEL] Failed to move '%s' (%s) to trash: %s",
                        entry["filename"],
                        entry["attachment_key"],
                        err,
                    )

    if not trashed_att_keys:
        return attachments, False, set()
    remaining = [
        att for att in attachments
        if (att.get("key") or (att.get("data") or {}).get("key")) not in trashed_att_keys
    ]
    return remaining, True, set()


def nonempty_directory_paths_from_files(root: str | Path, file_paths: list[str]) -> list[str]:
    """Deriva diretórios relativos que contêm PDFs a partir de uma lista de caminhos já coletada."""
    root_abs = os.path.abspath(str(root))
    discovered: set[str] = set()
    for file_path in file_paths:
        if not file_path or not file_path.lower().endswith('.pdf'):
            continue
        parent_dir = os.path.dirname(os.path.abspath(file_path))
        relative_dir = relpath_from_root(root_abs, parent_dir)
        if not relative_dir or relative_dir == '.' or relative_dir == '..' or relative_dir.startswith('../'):
            continue
        parts = [part for part in relative_dir.split('/') if part]
        if any(_is_skipped_drive_dir(part) for part in parts):
            continue
        if parts and parts[0] == DRIVE_OCR_SHORTCUT_FOLDER_NAME:
            continue
        discovered.add(relative_dir)
    return sorted(discovered, key=lambda value: (value.count('/'), value.casefold()))


def collect_nonempty_directory_paths(root: str | Path) -> list[str]:
    """Lista diretórios relativos que contêm PDFs, ignorando pastas ocultas e notas do vault."""
    root = os.path.abspath(str(root))
    if not os.path.isdir(root):
        return []
    discovered: set[str] = set()
    for current_root, dirnames, filenames in os.walk(root):
        dirnames[:] = [
            name for name in dirnames
            if not _is_skipped_drive_dir(name)
            and not _is_managed_drive_ocr_dir(root, current_root, name)
        ]
        relative_dir = relpath_from_root(root, current_root)
        has_pdfs = any(name.lower().endswith('.pdf') for name in filenames)
        if has_pdfs and relative_dir != '.':
            discovered.add(relative_dir)
    return sorted(discovered, key=lambda value: (value.count('/'), value.casefold()))


def ensure_drive_content_collections(
    zot: zotero.Zotero,
    drive_root: str,
    collection_by_key: dict[str, dict],
    collection_path_to_key: dict[str, str],
    stats: dict,
    drive_scan: DriveScan | None = None,
) -> bool:
    """Cria coleções Zotero ausentes para pastas não vazias já existentes no drive."""
    stats.setdefault('created_zotero_collections_from_drive', 0)
    changed = False
    relative_dirs = (
        nonempty_directory_paths_from_files(drive_root, drive_scan.paths())
        if drive_scan is not None
        else collect_nonempty_directory_paths(drive_root)
    )

    missing_by_depth: dict[int, list[dict]] = {}
    seen_normalized: set[str] = set()
    for relative_path in relative_dirs:
        normalized = normalize_relative_path_key(relative_path)
        if not normalized or normalized in collection_path_to_key:
            continue

        built_parts: list[str] = []
        for part in [part for part in relative_path.split('/') if part]:
            built_parts.append(part)
            partial_path = '/'.join(built_parts)
            normalized_partial = normalize_relative_path_key(partial_path)
            if normalized_partial in collection_path_to_key or normalized_partial in seen_normalized:
                continue
            seen_normalized.add(normalized_partial)
            depth = len(built_parts) - 1
            parent_partial = '/'.join(built_parts[:-1]) if depth > 0 else None
            parent_normalized = normalize_relative_path_key(parent_partial) if parent_partial else None
            missing_by_depth.setdefault(depth, []).append(
                {
                    'name': part,
                    'partial_path': partial_path,
                    'normalized_partial': normalized_partial,
                    'relative_parts': list(built_parts),
                    'parent_normalized': parent_normalized,
                }
            )

    for depth in sorted(missing_by_depth):
        ready_entries: list[dict] = []
        for entry in missing_by_depth[depth]:
            parent_collection_key = None
            if entry['parent_normalized'] is not None:
                parent_collection_key = collection_path_to_key.get(entry['parent_normalized'])
                if not parent_collection_key:
                    continue
            ready_entries.append({**entry, 'parent_collection_key': parent_collection_key})

        for chunk in _chunked(ready_entries, WEB_CACHE_BATCH_SIZE):
            payloads = [
                {
                    'name': entry['name'],
                    'parentCollection': entry['parent_collection_key'] or '',
                }
                for entry in chunk
            ]
            try:
                created = zot.create_collection(payloads)
            except Exception as exc:
                logging.warning(
                    "[COLLECTION] Failed to create batch of %d collections (depth %d): %s",
                    len(chunk),
                    depth,
                    exc,
                )
                continue

            created_dict = created if isinstance(created, dict) else {}
            successful_map = created_dict.get('successful')
            if not isinstance(successful_map, dict):
                successful_map = {}
            success_map = created_dict.get('success')
            if not isinstance(success_map, dict):
                success_map = {}

            for idx, entry in enumerate(chunk):
                idx_str = str(idx)
                created_obj = successful_map.get(idx_str)
                if created_obj is None:
                    created_obj = successful_map.get(idx)
                created_key = created_obj.get('key') if isinstance(created_obj, dict) else None
                if not created_key:
                    created_key = success_map.get(idx_str)
                if not created_key:
                    created_key = success_map.get(idx)
                if not created_key:
                    logging.warning(
                        "[COLLECTION] Collection '%s' created without a clear returned key for path '%s'.",
                        entry['name'],
                        entry['partial_path'],
                    )
                    continue
                created_key = str(created_key)
                collection_by_key[created_key] = {
                    'key': created_key,
                    'name': entry['name'],
                    'parent': entry['parent_collection_key'],
                    'relative_parts': list(entry['relative_parts']),
                    'relative_path': entry['partial_path'],
                }
                collection_path_to_key[entry['normalized_partial']] = created_key
                stats['created_zotero_collections_from_drive'] += 1
                changed = True
                logging.info(
                    "[COLLECTION] Collection created from drive content: '%s' (key=%s).",
                    entry['partial_path'],
                    created_key,
                )
    return changed

def build_expected_attachment_path_indexes(
    attachments: list[dict],
    parent_items_by_key: dict[str, dict],
    collection_by_key: dict[str, dict],
) -> tuple[dict[str, dict], dict[str, dict]]:
    """Indexa caminhos esperados de anexos por relative_path."""
    path_index: dict[str, dict] = {}
    path_aggressive_index: dict[str, dict] = {}
    for item in attachments:
        data = item.get("data", {})
        key = item.get("key") or data.get("key")
        filename = get_filename_from_item(item)
        if not key or not filename:
            continue
        filename = os.path.basename(filename)
        location = attachment_target_location(
            item,
            filename,
            parent_items_by_key,
            collection_by_key,
        )
        info = {
            "key": key,
            "original": filename,
            "dateModified": data.get("dateModified"),
            "relative_path": location["relative_path"],
            "collection_key": location["collection_key"],
        }
        rel_basic = normalize_relative_path_key(location["relative_path"])
        rel_aggressive = normalize_relative_path_aggressive_key(location["relative_path"])
        if rel_basic and rel_basic not in path_index:
            path_index[rel_basic] = info
        if rel_aggressive and rel_aggressive not in path_aggressive_index:
            path_aggressive_index[rel_aggressive] = info
    return path_index, path_aggressive_index


def resolve_unified_vault_root() -> Path:
    """Retorna a raiz física única compartilhada pelo Drive e pelo Obsidian."""
    raw_target = (TARGET_FOLDER or "").strip()
    if not raw_target:
        raise ValueError(
            "Target folder (ZOTERO_SYNC_TARGET_FOLDER) is not configured to resolve the unified vault root."
        )
    return Path(raw_target).expanduser().resolve()


def mirror_zotero_collections_to_obsidian(
    zot: zotero.Zotero,
    target_root: Path,
    apply_changes: bool,
) -> dict:
    target_root = Path(target_root)
    collections = fetch_zotero_collections(zot, refresh=True, read_only=True)
    obsidian_log(i18n.t("obsidian.mirror.collections_found", count=len(collections)))
    obsidian_log(i18n.t("obsidian.mirror.target", target=target_root))
    obsidian_log(i18n.t("obsidian.mirror.mode", mode="APPLY" if apply_changes else "DRY-RUN"))

    by_key, children, _ = build_collection_path_model(collections)

    created = 0
    existed = 0
    collisions = 0

    def mirror_subtree(parent_key: str | None, base_path: Path) -> None:
        nonlocal created, existed, collisions
        sibling_keys = children.get(parent_key, [])
        sibling_keys.sort(key=lambda k: (by_key[k]["relative_path"], k))
        for key in sibling_keys:
            relative_parts = by_key[key].get("relative_parts") or []
            if not relative_parts:
                continue
            confined_next = resolve_confined_path(target_root, *relative_parts)
            if not confined_next:
                logging.warning(
                    "[PATH] Obsidian collection directory outside allowed root rejected: key=%s parts=%r",
                    key,
                    relative_parts,
                )
                continue
            next_path = Path(confined_next)
            if next_path.exists():
                existed += 1
                print(f"= {next_path}")
            else:
                created += 1
                if apply_changes:
                    next_path.mkdir(parents=True, exist_ok=True)
                    print(f"+ {next_path}")
                else:
                    print(f"~ {next_path}")
            mirror_subtree(key, next_path)

    if apply_changes:
        target_root.mkdir(parents=True, exist_ok=True)
    mirror_subtree(None, target_root)
    obsidian_log(i18n.t("obsidian.mirror.existing_folders", count=existed))
    obsidian_log(
        i18n.t("obsidian.mirror.created_folders", count=created)
        if apply_changes
        else i18n.t("obsidian.mirror.created_folders_simulated", count=created)
    )
    obsidian_log(i18n.t("obsidian.mirror.collisions_resolved", count=collisions))
    return {
        "existing": existed,
        "created": created,
        "collisions": collisions,
        "collection_total": len(collections),
        "target_root": str(target_root),
        "apply": apply_changes,
    }


def run_obsidian_verify_mode(args: argparse.Namespace) -> None:
    if obsidian_is_windows_noop(args.kind):
        obsidian_log(i18n.t("obsidian.verify.windows_noop"))
        return
    kind, app_dir = resolve_obsidian_app_dir(args.kind, args.app_dir)
    report = inspect_obsidian_config(kind, app_dir)
    print_obsidian_report(i18n.t("obsidian.report.title_verify"), report)
    if args.strict and not report["ready"]:
        obsidian_fail("Verificação falhou em modo --strict")


def resolve_cli_dry_run(args: argparse.Namespace) -> bool:
    """Resolve se um subcomando mutável deve rodar em modo dry-run (padrão seguro).

    Subcomandos registrados via `add_dry_run_apply_flags` sempre expõem `args.apply`
    e `args.dry_run`, rodando em dry-run salvo quando `--apply` é passado.
    Chamadores programáticos legados sem `args.apply` preservam o comportamento de `args.dry_run`.
    """
    if hasattr(args, "apply"):
        return bool(getattr(args, "dry_run", False)) or not bool(getattr(args, "apply", False))
    return bool(getattr(args, "dry_run", True))


def run_obsidian_export_mode(args: argparse.Namespace) -> None:
    if obsidian_is_windows_noop(args.source):
        obsidian_log(i18n.t("obsidian.export.windows_noop"))
        return
    dry_run = resolve_cli_dry_run(args)
    obsidian_log(i18n.t("obsidian.export.mode_dry_run") if dry_run else i18n.t("obsidian.export.mode_apply"))
    source_kind, app_dir = resolve_obsidian_app_dir(args.source, args.app_dir)
    if app_dir.is_symlink():
        obsidian_fail(f"Symlink não permitido em origem: {app_dir}")
    source_report = inspect_obsidian_config(source_kind, app_dir)
    print_obsidian_report(i18n.t("obsidian.report.title_pre_export"), source_report)
    if not source_report["ready"]:
        obsidian_fail("Configuração de origem inválida para exportar")

    obsidian_json_path = app_dir / "obsidian.json"
    if obsidian_json_path.is_symlink():
        obsidian_fail(f"Symlink não permitido em origem: {obsidian_json_path}")
    obsidian_json = read_json_file(obsidian_json_path)
    vaults_info = obsidian_json.get("vaults", {})
    if not isinstance(vaults_info, dict):
        obsidian_fail("campo 'vaults' não é objeto no obsidian.json de origem")

    out_dir = Path(args.out).expanduser()
    if out_dir.is_symlink():
        obsidian_fail(f"Symlink não permitido em destino: {out_dir}")
    app_bundle = out_dir / "app"
    if app_bundle.is_symlink():
        obsidian_fail(f"Symlink não permitido em destino: {app_bundle}")
    vaults_bundle = out_dir / "vaults"
    validated_vaults: list[tuple[str, dict, Path]] = []
    for vault_id, info in vaults_info.items():
        if not isinstance(info, dict):
            obsidian_fail(f"Entrada de vault inválida para '{vault_id}' no obsidian.json de origem")
        try:
            bundle_target = resolve_obsidian_bundle_obsidian_dir(vaults_bundle, vault_id)
        except ValueError as exc:
            obsidian_fail(str(exc))
        validated_vaults.append((vault_id, info, bundle_target))

    if out_dir.exists() and not args.force:
        obsidian_fail(f"Diretório de saída já existe: {out_dir}. Use --force para sobrescrever")
    if out_dir.exists() and args.force and not dry_run:
        shutil.rmtree(out_dir)

    resolved_app_dir = app_dir.resolve()
    resolved_app_bundle = app_bundle.resolve()
    for candidate in sorted(app_dir.glob("*.json")):
        copy_file_checked(
            candidate,
            app_bundle / candidate.name,
            dry_run,
            allowed_src_root=resolved_app_dir,
            allowed_dst_root=resolved_app_bundle,
        )

    exported = 0
    skipped = 0
    for vault_id, info, _ in validated_vaults:
        vault_path = Path(info.get("path", "")).expanduser()
        obsidian_dir = vault_path / ".obsidian"
        try:
            bundle_target = resolve_obsidian_bundle_obsidian_dir(vaults_bundle, vault_id)
        except ValueError as exc:
            obsidian_fail(str(exc))
        if obsidian_dir.exists():
            copy_tree_checked(obsidian_dir, bundle_target, dry_run)
            exported += 1
        else:
            skipped += 1
            obsidian_log(i18n.t("obsidian.export.warn_no_obsidian_dir", vault_id=vault_id, path=obsidian_dir))

    manifest = {
        "created_at": datetime.now(UTC).isoformat(),
        "source_kind": source_kind,
        "source_app_dir": str(app_dir),
        "vault_count": len(vaults_info),
        "exported_vault_count": exported,
        "skipped_vault_count": skipped,
    }
    write_json_file(out_dir / "manifest.json", manifest, dry_run)
    obsidian_log(i18n.t("obsidian.export.done_dir", out_dir=out_dir))
    obsidian_log(i18n.t("obsidian.export.done_counts", exported=exported, skipped=skipped))
    if dry_run:
        obsidian_log(
            i18n.t("obsidian.export.dry_run_done", script=Path(__file__).name, out=args.out)
        )


def resolve_target_vault_path_with_root(
    original_path: str,
    target_kind: str,
    map_pairs: list[tuple[str, str]],
) -> tuple[str, str | None]:
    mapped, matched_root = _match_path_prefix(original_path, map_pairs)
    if target_kind == "windows":
        mapped = windows_style_path(mapped)
        if matched_root is not None:
            matched_root = windows_style_path(matched_root)
    return mapped, matched_root


def ensure_unified_vault_registry_entry(
    vaults: dict[str, dict],
    vault_root: Path,
) -> tuple[dict[str, dict], bool]:
    """Preserva vaults existentes e registra a raiz unificada quando ausente."""
    normalized_root = str(vault_root.expanduser().resolve())
    merged = copy.deepcopy(vaults)
    for info in merged.values():
        raw_path = str(info.get("path", "")).strip()
        if raw_path and str(Path(raw_path).expanduser().resolve()) == normalized_root:
            return merged, False
    vault_id = hashlib.sha256(normalized_root.encode("utf-8")).hexdigest()[:16]
    merged[vault_id] = {
        "path": normalized_root,
        "ts": int(datetime.now(UTC).timestamp() * 1000),
    }
    return merged, True


def run_obsidian_apply_mode(args: argparse.Namespace) -> None:
    if obsidian_is_windows_noop(args.target):
        obsidian_log(i18n.t("obsidian.apply.windows_noop"))
        return

    dry_run = resolve_cli_dry_run(args)
    obsidian_log(i18n.t("obsidian.apply.mode_dry_run") if dry_run else i18n.t("obsidian.apply.mode_apply"))

    bundle_dir = Path(args.bundle).expanduser()
    if bundle_dir.is_symlink():
        obsidian_fail(f"Symlink não permitido em origem: {bundle_dir}")
    if not bundle_dir.exists():
        obsidian_fail(f"Bundle não encontrado: {bundle_dir}")
    app_bundle = bundle_dir / "app"
    if app_bundle.is_symlink():
        obsidian_fail(f"Symlink não permitido em origem: {app_bundle}")
    vaults_bundle = bundle_dir / "vaults"
    source_obsidian_json_path = app_bundle / "obsidian.json"
    if source_obsidian_json_path.is_symlink():
        obsidian_fail(f"Symlink não permitido em origem: {source_obsidian_json_path}")
    source_obsidian_json = read_json_file(source_obsidian_json_path)

    target_kind, target_app_dir = resolve_obsidian_app_dir(args.target, args.app_dir)
    if target_app_dir.is_symlink():
        obsidian_fail(f"Symlink não permitido em destino: {target_app_dir}")
    map_pairs = parse_path_map_entries(args.map)
    pre_report = inspect_obsidian_config(target_kind, target_app_dir)
    print_obsidian_report(i18n.t("obsidian.report.title_pre_apply"), pre_report)
    target_obsidian_json_path = target_app_dir / "obsidian.json"
    if target_obsidian_json_path.is_symlink():
        obsidian_fail(f"Symlink não permitido em destino: {target_obsidian_json_path}")
    existing_vaults: dict[str, dict] = {}
    if target_obsidian_json_path.exists():
        existing_payload = read_json_file(target_obsidian_json_path)
        configured_vaults = existing_payload.get("vaults", {})
        if not isinstance(configured_vaults, dict):
            obsidian_fail("campo 'vaults' não é objeto no Obsidian de destino")
        existing_vaults = configured_vaults


    source_vaults = source_obsidian_json.get("vaults", {})
    if not isinstance(source_vaults, dict):
        obsidian_fail("campo 'vaults' não é objeto no obsidian.json do bundle")

    if not (TARGET_FOLDER or "").strip():
        load_config()
    try:
        unified_root: Path | None = resolve_unified_vault_root()
    except ValueError:
        unified_root = None
    mapped_roots: list[Path] = []
    for _, new_prefix in map_pairs:
        if path_has_parent_traversal(new_prefix):
            obsidian_fail(f"Prefixo de destino contém segmento '..' ou caractere inválido: {new_prefix!r}")
        root_path = Path(new_prefix) if (target_kind == "windows" and os.name == "nt") else Path(new_prefix).expanduser()
        mapped_roots.append(root_path.resolve())

    existing_vault_roots: set[Path] = set()
    for info in existing_vaults.values():
        if not isinstance(info, dict):
            continue
        raw_existing = str(info.get("path", "")).strip()
        if raw_existing and not path_has_parent_traversal(raw_existing):
            existing_path = Path(raw_existing) if (target_kind == "windows" and os.name == "nt") else Path(raw_existing).expanduser()
            existing_vault_roots.add(existing_path.resolve())

    prepared_vaults: list[tuple[str, dict, str, Path, Path]] = []
    for vault_id, vault_info in source_vaults.items():
        try:
            validate_obsidian_vault_id(vault_id)
            source_obsidian_dir = resolve_obsidian_bundle_obsidian_dir(vaults_bundle, vault_id)
        except ValueError as exc:
            obsidian_fail(str(exc))

        if not isinstance(vault_info, dict):
            obsidian_fail(f"Entrada de vault inválida para '{vault_id}' no obsidian.json do bundle")

        original_path = str(vault_info.get("path", "")).strip()
        if not original_path:
            obsidian_log(i18n.t("obsidian.apply.warn_invalid_path", vault_id=vault_id))
            continue

        try:
            mapped_path, matched_root = resolve_target_vault_path_with_root(
                original_path, target_kind, map_pairs
            )
        except ValueError as exc:
            obsidian_fail(f"Caminho inválido para vault '{vault_id}': {exc}")

        local_vault_path = Path(mapped_path).expanduser()
        if target_kind == "windows" and os.name == "nt":
            local_vault_path = Path(mapped_path)
        resolved_target = local_vault_path.resolve()

        if matched_root is not None:
            allowed_root = Path(matched_root) if (target_kind == "windows" and os.name == "nt") else Path(matched_root).expanduser()
            resolved_allowed_root = allowed_root.resolve()
            if not resolved_target.is_relative_to(resolved_allowed_root):
                obsidian_fail(
                    f"Caminho do vault '{vault_id}' ({resolved_target}) escapa da raiz mapeada ({resolved_allowed_root})"
                )
        else:
            is_allowed_unmapped = (
                (unified_root is not None and resolved_target.is_relative_to(unified_root))
                or any(resolved_target.is_relative_to(r) for r in mapped_roots)
                or resolved_target in existing_vault_roots
            )
            if not is_allowed_unmapped:
                obsidian_fail(
                    f"Caminho não mapeado para vault '{vault_id}' fora das raízes permitidas: {resolved_target}. "
                    "Use --map para mapear explicitamente o destino"
                )

        target_obsidian_dir = local_vault_path / ".obsidian"
        if target_obsidian_dir.is_symlink() or not target_obsidian_dir.resolve().is_relative_to(resolved_target):
            obsidian_fail(
                f"Pasta .obsidian inválida ou fora do vault '{vault_id}': {target_obsidian_dir}"
            )
        prepared_vaults.append((vault_id, vault_info, mapped_path, local_vault_path, source_obsidian_dir))

    if target_app_dir.exists():
        for existing_json in sorted(target_app_dir.glob("*.json")):
            backup_existing_path(existing_json, dry_run)

    resolved_app_bundle = app_bundle.resolve()
    resolved_target_app_dir = target_app_dir.resolve()
    for bundled_json in sorted(app_bundle.glob("*.json")):
        if bundled_json.name == "obsidian.json":
            continue
        copy_file_checked(
            bundled_json,
            target_app_dir / bundled_json.name,
            dry_run,
            allowed_src_root=resolved_app_bundle,
            allowed_dst_root=resolved_target_app_dir,
        )

    target_vaults: dict[str, dict] = copy.deepcopy(existing_vaults)
    for vault_id, vault_info, mapped_path, local_vault_path, _ in prepared_vaults:
        if not local_vault_path.exists():
            if args.create_missing_vaults:
                if dry_run:
                    obsidian_log(i18n.t("obsidian.dry_run.create_missing_vault", path=local_vault_path))
                else:
                    local_vault_path.mkdir(parents=True, exist_ok=True)
            else:
                obsidian_log(
                    i18n.t("obsidian.apply.warn_missing_vault", vault_id=vault_id, path=local_vault_path)
                )
                continue

        target_obsidian_dir = local_vault_path / ".obsidian"
        if target_obsidian_dir.is_symlink() or not target_obsidian_dir.resolve().is_relative_to(local_vault_path.resolve()):
            obsidian_fail(
                f"Pasta .obsidian inválida ou fora do vault '{vault_id}': {target_obsidian_dir}"
            )
        backup_existing_path(target_obsidian_dir, dry_run)
        try:
            source_obsidian_dir = resolve_obsidian_bundle_obsidian_dir(vaults_bundle, vault_id)
        except ValueError as exc:
            obsidian_fail(str(exc))
        if source_obsidian_dir.exists():
            copy_tree_checked(source_obsidian_dir, target_obsidian_dir, dry_run)
        else:
            obsidian_log(i18n.t("obsidian.apply.warn_bundle_no_obsidian", vault_id=vault_id))

        target_vaults[vault_id] = {
            **vault_info,
            "path": mapped_path,
        }
    if unified_root is not None:
        target_vaults, unified_vault_added = ensure_unified_vault_registry_entry(
            target_vaults,
            unified_root,
        )
        if unified_vault_added:
            obsidian_log(i18n.t("obsidian.apply.unified_registered", root=unified_root))


    rewritten = {
        **source_obsidian_json,
        "vaults": target_vaults,
    }
    write_json_file(target_obsidian_json_path, rewritten, dry_run)
    post_report = inspect_obsidian_config(target_kind, target_app_dir)
    print_obsidian_report(i18n.t("obsidian.report.title_post_apply"), post_report)
    obsidian_log(i18n.t("obsidian.apply.done_dir", target_dir=target_app_dir))
    obsidian_log(i18n.t("obsidian.apply.done_count", count=len(target_vaults)))
    if dry_run and not getattr(args, "_suppress_dry_run_reminder", False):
        obsidian_log(
            i18n.t("obsidian.apply.dry_run_done", script=Path(__file__).name, bundle=args.bundle)
        )


def run_obsidian_mirror_mode(args: argparse.Namespace) -> None:
    dry_run = resolve_cli_dry_run(args)
    apply_changes = not dry_run
    obsidian_log(i18n.t("obsidian.mirror.connecting"))
    zot = connect_zotero_client()
    try:
        target_root = resolve_unified_vault_root()
    except ValueError as exc:
        obsidian_fail(str(exc))
    mirror_zotero_collections_to_obsidian(zot, target_root, apply_changes)
    if dry_run and not getattr(args, "_suppress_dry_run_reminder", False):
        obsidian_log(i18n.t("obsidian.mirror.dry_run_done", script=Path(__file__).name))


def run_obsidian_setup_mode(args: argparse.Namespace) -> None:
    load_config()
    dry_run = resolve_cli_dry_run(args)
    apply_args = argparse.Namespace(
        target=args.target,
        app_dir=args.app_dir,
        bundle=args.bundle,
        map=args.map,
        create_missing_vaults=args.create_missing_vaults,
        dry_run=dry_run,
        apply=not dry_run,
        _suppress_dry_run_reminder=True,
    )
    mirror_args = argparse.Namespace(
        dry_run=dry_run,
        apply=not dry_run,
        _suppress_dry_run_reminder=True,
    )
    run_obsidian_apply_mode(apply_args)
    if getattr(args, "skip_mirror", False):
        obsidian_log(i18n.t("obsidian.setup.skip_mirror"))
    else:
        run_obsidian_mirror_mode(mirror_args)
    if dry_run:
        obsidian_log(
            i18n.t("obsidian.setup.dry_run_done", script=Path(__file__).name, bundle=args.bundle)
        )


def _report_bootstrap_plugin_status(script_path: Path, timeout_seconds: int = 2) -> bool:
    """Check Zotero Desktop recognizer plugin health via plugin-ping and print guidance."""
    xpi_path = script_path.parent / "zotero-sync-recognizer.xpi"
    status, _payload = request_local_json(
        ZOTERO_DESKTOP_RECOGNIZER_PING_URL,
        timeout_seconds=timeout_seconds,
    )
    if status == 200:
        print(i18n.t("bootstrap.plugin.ok"))
        return True
    if status == 401:
        print(i18n.t("bootstrap.plugin.auth_error"))
        print(
            i18n.t(
                "bootstrap.plugin.auth_error_hint",
                token_file=PLUGIN_AUTH_TOKEN_FILE,
                script=script_path.name,
            )
        )
        return False
    print(i18n.t("bootstrap.plugin.unreachable"))
    print(i18n.t("bootstrap.plugin.install_hint", xpi=xpi_path))
    print(i18n.t("bootstrap.plugin.verify_hint", script=script_path.name))
    return False


def _check_bootstrap_target_folder(drive_path: Path | None) -> tuple[bool, str]:
    """Check whether the configured sync target folder exists and is readable."""
    if drive_path is None or not str(drive_path).strip():
        return False, i18n.t("bootstrap.drive.folder_not_configured")
    if not drive_path.is_dir():
        return False, i18n.t("bootstrap.drive.folder_not_found", path=drive_path)
    if not os.access(drive_path, os.R_OK):
        return False, i18n.t("bootstrap.drive.folder_no_read", path=drive_path)
    return True, ""


def run_bootstrap(*, reconfigure: bool = False) -> int:
    """Configure Zotero Sync interactively and idempotently."""
    import importlib

    script_path = Path(__file__).resolve()
    home_dir = Path.home()
    config_dir = home_dir / ".config" / "zotero_sync_webdav"
    env_file = config_dir / "zotero_sync.env"
    env_values, active_env_source = _resolve_config_env_values(home_dir=home_dir)
    configured_lib_type = _sanitize_env_value(env_values.get("ZOTERO_LIBRARY_TYPE", "user")) or "user"
    configured_target_raw = _sanitize_env_value(env_values.get("ZOTERO_SYNC_TARGET_FOLDER", ""))
    configured_mount_unit = _sanitize_env_value(env_values.get("ZOTERO_MOUNT_UNIT", ""))
    drive_path: Path | None = (
        Path(resolve_target_folder(configured_target_raw)) if configured_target_raw else None
    )

    print("=" * 60)
    print(i18n.t("bootstrap.banner"))
    print("=" * 60)
    print()

    # --- Step 1: System dependencies ---
    print(i18n.t("bootstrap.section.system"))
    print("-" * 40)
    sys_deps = {
        "python3": i18n.t("bootstrap.system.desc.python3"),
        "pdftotext": i18n.t("bootstrap.system.desc.pdftotext"),
        "zotero": i18n.t("bootstrap.system.desc.zotero"),
    }
    optional_sys_deps = {
        "rclone": i18n.t("bootstrap.system.desc.rclone"),
    }
    configured_zotero_binary = _sanitize_env_value(env_values.get("ZOTERO_DESKTOP_BINARY", ""))
    missing_sys = []
    for cmd, desc in sys_deps.items():
        if cmd == "zotero":
            found, zotero_err = _resolve_bootstrap_zotero_binary(
                configured_zotero_binary,
                shutil.which("zotero"),
                home_dir=home_dir,
                which_fn=shutil.which,
            )
            if found:
                print(f"  ✔ {cmd}: {found}")
            else:
                reason = zotero_err or "NOT FOUND"
                print(f"  ✗ {cmd}: {reason} — {desc}")
                missing_sys.append(cmd)
            continue
        found = shutil.which(cmd)
        if found:
            print(f"  ✔ {cmd}: {found}")
        else:
            print(i18n.t("bootstrap.system.not_found", cmd=cmd, desc=desc))
            missing_sys.append(cmd)
    for cmd, desc in optional_sys_deps.items():
        found = shutil.which(cmd)
        if found:
            print(i18n.t("bootstrap.system.optional_found", cmd=cmd, path=found))
        else:
            print(i18n.t("bootstrap.system.optional_not_found", cmd=cmd, desc=desc))
    if missing_sys:
        print()
        print(i18n.t("bootstrap.system.install_header"))
        apt_map = {"pdftotext": "poppler-utils"}
        apt_pkgs = [apt_map.get(m, m) for m in missing_sys if m != "zotero"]
        if apt_pkgs:
            print(f"    sudo apt install {' '.join(apt_pkgs)}")
        if "zotero" in missing_sys:
            print(i18n.t("bootstrap.system.zotero_url"))
            print(i18n.t("bootstrap.system.zotero_link_hint"))
    print()

    # --- Step 2: Python dependencies ---
    print(i18n.t("bootstrap.section.python"))
    print("-" * 40)
    py_deps = ["pyzotero", "python-dotenv", "tqdm"]
    missing_py = []
    for pkg in py_deps:
        try:
            import_name = "dotenv" if pkg == "python-dotenv" else pkg
            importlib.import_module(import_name)
            print(f"  ✔ {pkg}")
        except ImportError:
            print(i18n.t("bootstrap.python.not_installed", pkg=pkg))
            missing_py.append(pkg)
    if missing_py:
        print()
        print(f"    pip install {' '.join(missing_py)}")
    print()

    systemd_available, systemd_reason = _check_systemd_user_available()

    def _check_mount_unit(unit_name: str) -> bool:
        if not unit_name:
            print(i18n.t("bootstrap.drive.mount_not_configured"))
            return True
        if not systemd_available:
            print(i18n.t("bootstrap.drive.mount_skipped", unit=unit_name, reason=systemd_reason))
            return True
        active = _query_systemd_user_unit("is-active", unit_name) == "active"
        if active:
            print(i18n.t("bootstrap.drive.mount_active", unit=unit_name))
            return True
        print(i18n.t("bootstrap.drive.mount_inactive", unit=unit_name))
        print(i18n.t("bootstrap.drive.mount_start_hint", unit=unit_name))
        return False

    # --- Step 3: Target folder and optional mount unit ---
    print(i18n.t("bootstrap.section.drive"))
    print("-" * 40)
    mount_ok = _check_mount_unit(configured_mount_unit)
    if drive_path is not None:
        target_folder_ok, target_folder_err = _check_bootstrap_target_folder(drive_path)
        if target_folder_ok:
            print(i18n.t("bootstrap.drive.folder_ok", path=drive_path))
        else:
            print(f"  ✗ {target_folder_err}")
    else:
        target_folder_ok = False
        target_folder_err = i18n.t("bootstrap.drive.folder_not_configured")
        print(i18n.t("bootstrap.drive.folder_not_set_yet"))
    print()

    # --- Step 4: .env / credentials ---
    print(i18n.t("bootstrap.section.credentials"))
    print("-" * 40)
    env_ok = False
    api_ok = False
    validated_in_step4 = False
    config_updated = False
    if active_env_source is not None and not reconfigure:
        if active_env_source == env_file:
            print(f"  ✔ {env_file}")
        elif active_env_source == Path.cwd() / ".env":
            print(i18n.t("bootstrap.creds.env_local"))
        else:
            print(f"  ✔ {active_env_source}")
        env_ok = True
    else:
        if active_env_source is None:
            print(i18n.t("bootstrap.creds.env_not_found"))
            print()
            if _is_interactive_stdin():
                print(i18n.t("bootstrap.creds.creating_interactive"))
        else:
            print(i18n.t("bootstrap.creds.reconfiguring", path=env_file))
        saved_ok, validated_ok, new_values = _prompt_and_validate_bootstrap_credentials(
            env_file=env_file,
            default_target_folder=str(drive_path) if drive_path is not None else "",
            default_library_type=configured_lib_type,
            existing_values=env_values,
            can_validate_api="pyzotero" not in missing_py,
        )
        if saved_ok:
            env_ok = True
            api_ok = validated_ok
            validated_in_step4 = validated_ok
            config_updated = True
            env_values.update(new_values)
            active_env_source = env_file
            configured_lib_type = new_values.get("ZOTERO_LIBRARY_TYPE", configured_lib_type)
            if "ZOTERO_MOUNT_UNIT" in new_values:
                new_mount_unit = _sanitize_env_value(new_values["ZOTERO_MOUNT_UNIT"])
                if new_mount_unit != configured_mount_unit:
                    configured_mount_unit = new_mount_unit
                    mount_ok = _check_mount_unit(configured_mount_unit)
            if new_values.get("ZOTERO_SYNC_TARGET_FOLDER"):
                updated_drive_path = Path(resolve_target_folder(new_values["ZOTERO_SYNC_TARGET_FOLDER"]))
                if updated_drive_path != drive_path:
                    drive_path = updated_drive_path
                    target_folder_ok, target_folder_err = _check_bootstrap_target_folder(drive_path)
                    if target_folder_ok:
                        print(i18n.t("bootstrap.drive.folder_ok", path=drive_path))
                    else:
                        print(f"  ✗ {target_folder_err}")
    print()

    # --- Step 5: Validate Zotero API connection ---
    print(i18n.t("bootstrap.section.api"))
    print("-" * 40)
    if validated_in_step4 and api_ok:
        _lib = _sanitize_env_value(env_values.get("ZOTERO_LIBRARY_ID", ""))
        _lib_type = _sanitize_env_value(env_values.get("ZOTERO_LIBRARY_TYPE", configured_lib_type)) or "user"
        print(i18n.t("bootstrap.status.api_connected", library_id=_lib, library_type=_lib_type))
    elif env_ok and not missing_py:
        _lib = _sanitize_env_value(env_values.get("ZOTERO_LIBRARY_ID", ""))
        _lib_type = _sanitize_env_value(env_values.get("ZOTERO_LIBRARY_TYPE", configured_lib_type)) or "user"
        _key = _sanitize_env_value(env_values.get("ZOTERO_API_KEY", ""))
        if _lib and _key:
            ok, err_msg = _validate_zotero_credentials(_lib, _lib_type, _key)
            if ok:
                print(i18n.t("bootstrap.status.api_connected", library_id=_lib, library_type=_lib_type))
                api_ok = True
            else:
                print(i18n.t("bootstrap.status.api_failed", error=err_msg))
        else:
            print(i18n.t("bootstrap.creds.empty_values"))

        if not api_ok:
            broken_path = active_env_source or env_file
            print(i18n.t("bootstrap.creds.env_current", path=broken_path))
            if _is_interactive_stdin():
                try:
                    wants_repair = _prompt_yes_no(
                        i18n.t("bootstrap.creds.update_prompt"),
                        default=False,
                    )
                except (EOFError, KeyboardInterrupt):
                    print()
                    wants_repair = False
                if wants_repair:
                    saved_ok, validated_ok, new_values = _prompt_and_validate_bootstrap_credentials(
                        env_file=env_file,
                        default_target_folder=str(drive_path) if drive_path is not None else "",
                        default_library_type=_lib_type,
                        existing_values=env_values,
                        can_validate_api=True,
                    )
                    if saved_ok and validated_ok:
                        api_ok = True
                        env_ok = True
                        config_updated = True
                        env_values.update(new_values)
                        active_env_source = env_file
                        if "ZOTERO_MOUNT_UNIT" in new_values:
                            new_mount_unit = _sanitize_env_value(new_values["ZOTERO_MOUNT_UNIT"])
                            if new_mount_unit != configured_mount_unit:
                                configured_mount_unit = new_mount_unit
                                mount_ok = _check_mount_unit(configured_mount_unit)
                        if new_values.get("ZOTERO_SYNC_TARGET_FOLDER"):
                            updated_drive_path = Path(
                                resolve_target_folder(new_values["ZOTERO_SYNC_TARGET_FOLDER"])
                            )
                            if updated_drive_path != drive_path:
                                drive_path = updated_drive_path
                                target_folder_ok, target_folder_err = _check_bootstrap_target_folder(
                                    drive_path
                                )
                                if target_folder_ok:
                                    print(i18n.t("bootstrap.drive.folder_ok", path=drive_path))
                                else:
                                    print(f"  ✗ {target_folder_err}")
                        print(
                            i18n.t(
                                "bootstrap.status.api_connected",
                                library_id=new_values["ZOTERO_LIBRARY_ID"],
                                library_type=new_values["ZOTERO_LIBRARY_TYPE"],
                            )
                        )
            else:
                print(i18n.t("bootstrap.creds.edit_and_retry", path=broken_path))
    else:
        print(i18n.t("bootstrap.status.api_skipped"))
    print()

    drive_ok = mount_ok and target_folder_ok

    # --- Step 6: Install systemd services ---
    print(i18n.t("bootstrap.section.systemd"))
    print("-" * 40)
    autostart_ok = False
    if not systemd_available:
        print(i18n.t("bootstrap.systemd.skip_unavailable", reason=systemd_reason))
        _print_manual_scheduling_guidance(script_path)
        autostart_ok = True
    else:
        timer_active = _query_systemd_user_unit("is-active", "zotero-sync.timer") == "active"
        if timer_active:
            print(i18n.t("bootstrap.systemd.timer_active"))
        else:
            print(i18n.t("bootstrap.systemd.timer_inactive"))
        watcher_ok = _query_systemd_user_unit("is-enabled", "zotero-sync-watch.service") == "enabled"
        if watcher_ok:
            print(i18n.t("bootstrap.systemd.watcher_enabled"))
        else:
            print(i18n.t("bootstrap.systemd.watcher_missing"))

        if not target_folder_ok:
            print()
            print(i18n.t("bootstrap.systemd.target_unavailable", path=drive_path or "unset"))
            print(i18n.t("bootstrap.systemd.mount_and_retry"))
            print(f"    python3 {script_path.name} bootstrap")
        elif not timer_active or not watcher_ok or (reconfigure and config_updated):
            print()
            if api_ok and drive_ok and not missing_py:
                print(i18n.t("bootstrap.systemd.installing"))
                setup_rc = run_setup_autostart_mode([])
                if setup_rc != 0:
                    print(i18n.t("bootstrap.systemd.install_failed", code=setup_rc))
                timer_active = _query_systemd_user_unit("is-active", "zotero-sync.timer") == "active"
                watcher_ok = _query_systemd_user_unit("is-enabled", "zotero-sync-watch.service") == "enabled"
                print(
                    i18n.t("bootstrap.systemd.timer_active")
                    if timer_active
                    else i18n.t("bootstrap.systemd.timer_inactive_after")
                )
                print(
                    i18n.t("bootstrap.systemd.watcher_enabled")
                    if watcher_ok
                    else i18n.t("bootstrap.systemd.watcher_disabled_after")
                )
            elif not drive_ok:
                print(i18n.t("bootstrap.systemd.skip_mount_inactive", unit=configured_mount_unit))
                if configured_mount_unit:
                    print(i18n.t("bootstrap.systemd.enable_mount_hint"))
                    print(f"    systemctl --user enable --now {configured_mount_unit}")
                print(f"    python3 {script_path.name} bootstrap")
            else:
                print(i18n.t("bootstrap.systemd.resolve_previous"))
                print(f"    python3 {script_path.name} setup-autostart")
        autostart_ok = timer_active and watcher_ok
    print()
    print(i18n.t("bootstrap.section.plugin"))
    print("-" * 40)
    _report_bootstrap_plugin_status(script_path)
    print()

    # --- Summary ---
    print("=" * 60)
    all_ok = (
        not missing_sys
        and not missing_py
        and drive_ok
        and env_ok
        and api_ok
        and autostart_ok
    )
    if all_ok:
        print(i18n.t("bootstrap.status.all_ok"))
        print()
        print(i18n.t("bootstrap.replicate.header"))
        print(i18n.t("bootstrap.replicate.step1"))
        print(i18n.t("bootstrap.replicate.step2"))
        print(i18n.t("bootstrap.replicate.step3", script=script_path.name))
    else:
        print(i18n.t("bootstrap.status.pending_items"))
        if not drive_ok:
            if configured_mount_unit and not mount_ok:
                print(
                    i18n.t(
                        "bootstrap.status.pending_mount_unit_hint",
                        unit=configured_mount_unit,
                        path=drive_path or "ZOTERO_SYNC_TARGET_FOLDER",
                    )
                )
            else:
                print(
                    i18n.t(
                        "bootstrap.status.pending_folder_hint",
                        path=drive_path or "ZOTERO_SYNC_TARGET_FOLDER",
                    )
                )
    print("=" * 60)
    return 0 if all_ok else 1
def add_dry_run_apply_flags(
    subparser: argparse.ArgumentParser,
    *,
    dry_run_help: str | None = None,
    apply_help: str | None = None,
    include_executar_alias: bool = False,
) -> argparse._MutuallyExclusiveGroup:
    """Register the standard mutually exclusive --dry-run / --apply contract."""
    resolved_dry_run_help = dry_run_help if dry_run_help is not None else i18n.t('cli.flag.dry_run_default')
    resolved_apply_help = apply_help if apply_help is not None else i18n.t('cli.flag.apply_default')
    mode_group = subparser.add_mutually_exclusive_group()
    mode_group.add_argument('--dry-run', action='store_true', help=resolved_dry_run_help)
    mode_group.add_argument('--apply', action='store_true', help=resolved_apply_help)
    if include_executar_alias:
        mode_group.add_argument(
            '--executar',
            action='store_true',
            help=i18n.t('cli.cmd.remove_duplicates.executar_alias'),
        )
    return mode_group


def build_cli_parser() -> argparse.ArgumentParser:
    """Build the unified CLI for the Zotero/WebDAV workflow."""
    lang_parent = argparse.ArgumentParser(add_help=False)
    lang_parent.add_argument(
        '--lang',
        default=argparse.SUPPRESS,
        type=i18n.validate_lang_arg,
        help=i18n.t('cli.flag.lang.help'),
    )

    parser = argparse.ArgumentParser(
        description=i18n.t('cli.description'),
    )
    parser.add_argument(
        '--lang',
        default=None,
        type=i18n.validate_lang_arg,
        help=i18n.t('cli.flag.lang.help'),
    )
    parser.add_argument(
        '--confirm-bulk-drive-delete',
        action='store_true',
        default=False,
        help=i18n.t('cli.flag.confirm_bulk_drive_delete.help'),
    )
    subparsers = parser.add_subparsers(dest='command')

    sync_parser = subparsers.add_parser('sync', parents=[lang_parent], help=i18n.t('cli.cmd.sync.help'))
    sync_parser.add_argument(
        '--confirm-bulk-drive-delete',
        action='store_true',
        default=argparse.SUPPRESS,
        help=i18n.t('cli.flag.confirm_bulk_drive_delete.help'),
    )
    subparsers.add_parser(
        'diagnose',
        aliases=['diagnostico'],
        parents=[lang_parent],
        help=i18n.t('cli.cmd.diagnose.help'),
    )
    subparsers.add_parser(
        'plugin-ping',
        parents=[lang_parent],
        help=i18n.t('cli.cmd.plugin_ping.help'),
    )

    remove_parser = subparsers.add_parser(
        'remove-duplicates',
        aliases=['remove-duplicatas'],
        parents=[lang_parent],
        help=i18n.t('cli.cmd.remove_duplicates.help'),
    )
    add_dry_run_apply_flags(
        remove_parser,
        dry_run_help=i18n.t('cli.cmd.remove_duplicates.dry_run'),
        apply_help=i18n.t('cli.cmd.remove_duplicates.apply'),
        include_executar_alias=True,
    )

    subparsers.add_parser(
        'duplicates-report',
        aliases=['duplicatas-relatorio'],
        parents=[lang_parent],
        help=i18n.t('cli.cmd.duplicates_report.help'),
    )

    subparsers.add_parser(
        'library-health',
        aliases=['biblioteca-relatorio'],
        parents=[lang_parent],
        help=i18n.t('cli.cmd.library_health.help'),
    )

    explain_parser = subparsers.add_parser(
        'explain',
        aliases=['explicar'],
        parents=[lang_parent],
        help=i18n.t('cli.cmd.explain.help'),
    )
    explain_parser.add_argument('code', nargs='?')

    events_parser = subparsers.add_parser(
        'events',
        aliases=['eventos'],
        parents=[lang_parent],
        help=i18n.t('cli.cmd.events.help'),
    )
    events_parser.add_argument('--code', '--codigo', dest='code', help=i18n.t('cli.cmd.events.arg.code'))
    events_parser.add_argument('--run', help=i18n.t('cli.cmd.events.arg.run'))
    events_parser.add_argument('--days', '--dias', dest='days', type=int, default=1, help=i18n.t('cli.cmd.events.arg.days'))
    events_parser.add_argument('--limit', '--limite', dest='limit', type=int, default=50, help=i18n.t('cli.cmd.events.arg.limit'))

    obsidian_verify_parser = subparsers.add_parser(
        'obsidian-verify',
        parents=[lang_parent],
        help=i18n.t('cli.cmd.obsidian_verify.help'),
    )
    obsidian_verify_parser.add_argument('--kind', choices=['auto', 'snap', 'deb', 'windows'], default='auto')
    obsidian_verify_parser.add_argument('--app-dir', help=i18n.t('cli.cmd.obsidian_verify.arg.app_dir'))
    obsidian_verify_parser.add_argument('--strict', action='store_true', help=i18n.t('cli.cmd.obsidian_verify.arg.strict'))

    obsidian_export_parser = subparsers.add_parser(
        'obsidian-export',
        parents=[lang_parent],
        help=i18n.t('cli.cmd.obsidian_export.help'),
    )
    obsidian_export_parser.add_argument('--source', choices=['auto', 'snap', 'deb', 'windows'], default='auto')
    obsidian_export_parser.add_argument('--app-dir', help=i18n.t('cli.cmd.obsidian_export.arg.app_dir'))
    obsidian_export_parser.add_argument('--out', required=True, help=i18n.t('cli.cmd.obsidian_export.arg.out'))
    obsidian_export_parser.add_argument('--force', action='store_true', help=i18n.t('cli.cmd.obsidian_export.arg.force'))
    add_dry_run_apply_flags(
        obsidian_export_parser,
        dry_run_help=i18n.t('cli.cmd.obsidian_export.dry_run'),
        apply_help=i18n.t('cli.cmd.obsidian_export.apply'),
    )

    obsidian_apply_parser = subparsers.add_parser(
        'obsidian-apply',
        parents=[lang_parent],
        help=i18n.t('cli.cmd.obsidian_apply.help'),
    )
    obsidian_apply_parser.add_argument('--target', choices=['auto', 'snap', 'deb', 'windows'], default='auto')
    obsidian_apply_parser.add_argument('--app-dir', help=i18n.t('cli.cmd.obsidian_apply.arg.app_dir'))
    obsidian_apply_parser.add_argument('--bundle', required=True, help=i18n.t('cli.cmd.obsidian_apply.arg.bundle'))
    obsidian_apply_parser.add_argument('--map', action='append', help=i18n.t('cli.cmd.obsidian_apply.arg.map'))
    obsidian_apply_parser.add_argument(
        '--create-missing-vaults',
        action='store_true',
        help=i18n.t('cli.cmd.obsidian_apply.arg.create_missing_vaults'),
    )
    add_dry_run_apply_flags(
        obsidian_apply_parser,
        dry_run_help=i18n.t('cli.cmd.obsidian_apply.dry_run'),
        apply_help=i18n.t('cli.cmd.obsidian_apply.apply'),
    )

    obsidian_mirror_parser = subparsers.add_parser(
        'obsidian-mirror',
        parents=[lang_parent],
        help=i18n.t('cli.cmd.obsidian_mirror.help'),
    )
    add_dry_run_apply_flags(
        obsidian_mirror_parser,
        dry_run_help=i18n.t('cli.cmd.obsidian_mirror.dry_run'),
        apply_help=i18n.t('cli.cmd.obsidian_mirror.apply'),
    )

    obsidian_setup_parser = subparsers.add_parser(
        'obsidian-setup',
        parents=[lang_parent],
        help=i18n.t('cli.cmd.obsidian_setup.help'),
    )
    obsidian_setup_parser.add_argument('--target', choices=['auto', 'snap', 'deb', 'windows'], default='auto')
    obsidian_setup_parser.add_argument('--app-dir', help=i18n.t('cli.cmd.obsidian_setup.arg.app_dir'))
    obsidian_setup_parser.add_argument('--bundle', required=True, help=i18n.t('cli.cmd.obsidian_setup.arg.bundle'))
    obsidian_setup_parser.add_argument('--map', action='append', help=i18n.t('cli.cmd.obsidian_setup.arg.map'))
    obsidian_setup_parser.add_argument(
        '--create-missing-vaults',
        action='store_true',
        help=i18n.t('cli.cmd.obsidian_setup.arg.create_missing_vaults'),
    )
    add_dry_run_apply_flags(
        obsidian_setup_parser,
        dry_run_help=i18n.t('cli.cmd.obsidian_setup.dry_run'),
        apply_help=i18n.t('cli.cmd.obsidian_setup.apply'),
    )
    obsidian_setup_parser.add_argument(
        '--skip-mirror',
        action='store_true',
        help=i18n.t('cli.cmd.obsidian_setup.arg.skip_mirror'),
    )

    setup_parser = subparsers.add_parser(
        'setup-autostart',
        parents=[lang_parent],
        help=i18n.t('cli.cmd.setup_autostart.help'),
    )
    setup_parser.add_argument(
        '--dry-run',
        action='store_true',
        help=i18n.t('cli.cmd.setup_autostart.dry_run'),
    )
    subparsers.add_parser(
        'build-xpi',
        parents=[lang_parent],
        help=i18n.t('cli.cmd.build_xpi.help'),
    )
    recovery_parser = subparsers.add_parser(
        'recover-orphans',
        parents=[lang_parent],
        help=i18n.t('cli.cmd.recover_orphans.help'),
    )
    add_dry_run_apply_flags(
        recovery_parser,
        dry_run_help=i18n.t('cli.cmd.recover_orphans.dry_run'),
        apply_help=i18n.t('cli.cmd.recover_orphans.apply'),
    )

    repair_titles_parser = subparsers.add_parser(
        'repair-titles',
        aliases=['reparar-titulos'],
        parents=[lang_parent],
        help=i18n.t('cli.cmd.repair_titles.help'),
    )
    add_dry_run_apply_flags(
        repair_titles_parser,
        dry_run_help=i18n.t('cli.cmd.repair_titles.dry_run'),
        apply_help=i18n.t('cli.cmd.repair_titles.apply'),
    )

    bootstrap_parser = subparsers.add_parser(
        'bootstrap',
        parents=[lang_parent],
        help=i18n.t('cli.cmd.bootstrap.help'),
    )
    bootstrap_parser.add_argument(
        '--reconfigure',
        action='store_true',
        help=i18n.t('cli.cmd.bootstrap.reconfigure'),
    )

    subparsers.add_parser(
        'watch-zotero',
        parents=[lang_parent],
        help=i18n.t('cli.cmd.watch_zotero.help'),
    )

    return parser


def run_plugin_ping_mode(timeout_seconds: int = 3) -> int:
    """Query the recognizer plugin /ping endpoint with authentication and print a readable summary."""
    status, payload = request_local_json(
        ZOTERO_DESKTOP_RECOGNIZER_PING_URL,
        timeout_seconds=timeout_seconds,
    )
    if status == 200:
        plugin_name = (
            payload.get("plugin", "zotero-sync-recognizer")
            if isinstance(payload, dict)
            else "zotero-sync-recognizer"
        )
        print(i18n.t("ping.ok"))
        print(i18n.t("ping.endpoint", url=ZOTERO_DESKTOP_RECOGNIZER_PING_URL))
        print(i18n.t("ping.plugin", plugin=plugin_name))
        return 0
    if status == 401:
        print(i18n.t("ping.auth_failed"))
        print(i18n.t("ping.endpoint", url=ZOTERO_DESKTOP_RECOGNIZER_PING_URL))
        print(i18n.t("ping.auth_failed_action", token_path=PLUGIN_AUTH_TOKEN_FILE))
        return 1
    if status is None:
        detail = payload.get("error", str(payload)) if isinstance(payload, dict) else str(payload)
        print(i18n.t("ping.connect_failed"))
        print(i18n.t("ping.endpoint", url=ZOTERO_DESKTOP_RECOGNIZER_PING_URL))
        print(i18n.t("ping.detail", detail=detail))
        print(i18n.t("ping.connect_failed_action"))
        return 1
    detail = payload.get("error", payload) if isinstance(payload, dict) else payload
    print(i18n.t("ping.unexpected_error", status=status))
    print(i18n.t("ping.endpoint", url=ZOTERO_DESKTOP_RECOGNIZER_PING_URL))
    if detail:
        print(i18n.t("ping.detail", detail=detail))
    return 1


def run_recover_orphans_mode(dry_run: bool = True) -> None:
    """Recover orphan PDFs: known to Zotero but missing from Drive."""
    check_environment_requirements()
    print(i18n.t("recover.header"))
    mode_text = i18n.t("recover.mode_dry_run") if dry_run else i18n.t("recover.mode_apply")
    print(i18n.t("recover.mode", mode=mode_text))

    zot = connect_zotero_client()
    print(i18n.t("common.zotero_api_ok"))
    
    stats = {
        'zotero_attachments_scanned': 0,
        'zotero_unique_filenames': 0,
        'errors': 0,
        'materialized_drive': 0,
        'downloaded_zotero': 0,
        'renamed_webdav': 0,
        'moved_drive_files_to_collection': 0,
        'recoverable_hash_skips': 0,
    }
    (all_attachments, existing_filenames, existing_filenames_aggressive) = collect_all_attachments(
        zot,
        stats,
        read_only=True,
        include_indexes=False,
    )
    
    collections = fetch_zotero_collections(zot, refresh=False, read_only=True)
    collection_by_key, children_map, collection_path_to_key = build_collection_path_model(collections)
    
    parent_items = collect_all_bibliographic_items(zot, stats, refresh=False, read_only=True)
    parent_items_by_key = build_item_by_key(parent_items)
    
    drive_scan = DriveScan(TARGET_FOLDER, stats)
    drive_paths = drive_scan.paths()
    (
        drive_name_index,
        drive_aggressive_index,
        drive_path_index,
        drive_path_aggressive_index,
    ) = build_drive_name_path_indexes(TARGET_FOLDER, drive_paths)
    
    key_to_path: dict[str, str] = {}
    
    # Find orphaned attachments
    orphan_count = 0
    for item in all_attachments:
        filename = get_filename_from_item(item)
        if not filename or not filename.lower().endswith('.pdf'):
            continue
        filename = os.path.basename(filename)
        norm = normalize_filename(filename)
        agg = normalize_aggressive(filename)
        if norm in drive_name_index or agg in drive_aggressive_index:
            continue
        orphan_count += 1
    
    print(i18n.t("recover.found_orphans", count=orphan_count))

    if dry_run:
        print(i18n.t("recover.dry_run_notice"))
        print(i18n.t("recover.dry_run_hint", script=Path(__file__).name))
        return

    if orphan_count == 0:
        print(i18n.t("recover.nothing_to_recover"))
        return

    tie_conflicts: list[dict[str, str]] = []
    materialize_zotero_attachments_to_drive(
        zot,
        all_attachments,
        parent_items_by_key,
        collection_by_key,
        drive_name_index,
        drive_aggressive_index,
        drive_path_index,
        drive_path_aggressive_index,
        lambda: build_drive_hash_index(TARGET_FOLDER, drive_paths, stats, stat_lookup=drive_scan.stat_for),
        key_to_path,
        stats,
        tie_conflicts,
    )

    print(i18n.t("recover.done_header"))
    print(i18n.t("recover.done_materialized", count=stats['materialized_drive']))
    print(i18n.t("recover.done_downloaded", count=stats['downloaded_zotero']))
    print(i18n.t("recover.done_errors", count=stats['errors']))

    if stats['errors'] > 0:
        sys.exit(1)

def preflight_checks() -> list[str]:
    """Validate prerequisites before starting synchronization.

    Returns a list of errors. An empty list means everything is OK.
    """
    errors: list[str] = []

    # 1. Environment variables
    try:
        check_environment_requirements()
    except RuntimeError as e:
        errors.append(str(e))
        return errors  # without config, checking the rest is meaningless

    # 2. Target folder exists and is readable
    if not TARGET_FOLDER:
        errors.append(i18n.t("preflight.target_empty"))
    elif not os.path.isdir(TARGET_FOLDER):
        errors.append(i18n.t("preflight.target_missing", folder=TARGET_FOLDER))
    elif not os.access(TARGET_FOLDER, os.R_OK):
        errors.append(i18n.t("preflight.target_unreadable", folder=TARGET_FOLDER))

    # 3. Local storage exists and is writable
    if os.path.isdir(LOCAL_COPY_DIR):
        if not os.access(LOCAL_COPY_DIR, os.W_OK):
            errors.append(i18n.t("preflight.local_storage_unwritable", folder=LOCAL_COPY_DIR))
    else:
        try:
            os.makedirs(LOCAL_COPY_DIR, exist_ok=True)
        except OSError as exc:
            errors.append(i18n.t("preflight.local_storage_create_failed", folder=LOCAL_COPY_DIR, error=exc))

    # 4. Zotero Desktop (optional, non-blocking)
    return errors




class SyncLockBusy(SystemExit):
    """Outra instância detém o lock do sync.

    É um SystemExit com código 1 para o comando `sync` avulso continuar terminando com falha,
    mas o laço do watcher a captura e apenas adia o ciclo em vez de encerrar o processo.
    """

    def __init__(self) -> None:
        super().__init__(1)


def resolve_single_instance_lock_dir() -> str:
    """Resolve um diretório privado do usuário para o lock de instância única."""
    xdg_runtime_dir = os.environ.get("XDG_RUNTIME_DIR", "").strip()
    if xdg_runtime_dir and os.path.isabs(xdg_runtime_dir):
        try:
            st = os.lstat(xdg_runtime_dir)
            if (
                stat.S_ISDIR(st.st_mode)
                and st.st_uid == os.getuid()
                and stat.S_IMODE(st.st_mode) == 0o700
            ):
                return xdg_runtime_dir
        except OSError:
            pass

    lock_dir = CACHE_DIR
    os.makedirs(lock_dir, mode=0o700, exist_ok=True)
    os.chmod(lock_dir, 0o700)
    return lock_dir


def ensure_single_instance() -> None:
    """Garante que apenas uma instância do script rode usando fcntl lock."""
    import fcntl
    global _SINGLE_INSTANCE_LOCK_FD
    if '_SINGLE_INSTANCE_LOCK_FD' in globals() and _SINGLE_INSTANCE_LOCK_FD is not None:
        return

    fd: int | None = None
    try:
        lock_dir = resolve_single_instance_lock_dir()
        lock_file = os.path.join(lock_dir, "zotero_sync_webdav.lock")
        open_flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(lock_file, open_flags, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        _SINGLE_INSTANCE_LOCK_FD = fd
    except BlockingIOError:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        log_event("ZSW-SYS-001", "Another instance of Zotero Sync is already running. Aborting.")
        print(i18n.t("sync.already_running"))
        raise SyncLockBusy()
    except Exception as e:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        logging.warning("[SYSTEM] Could not create instance lock file: %s", e)

def get_registered_folders(target_folder: str) -> dict[str, str]:
    return load_folder_ledger(target_folder)

def preprocess_drive_duplicate_folders(
    target_folder: str,
    stats: dict,
    drive_scan: DriveScan | None = None,
) -> None:
    import shutil
    logging.info("[DEDUP-FOLDER] Checking duplicate folders on Drive...")
    if not target_folder or not os.path.isdir(target_folder):
        return
    registered_folders = get_registered_folders(target_folder)
    registered_paths = set(registered_folders.values())

    _get_core_name = normalize_duplicate_collection_core_name

    walked_dirs: list[tuple[str, list[str]]] = []
    pdf_counts_by_dir: dict[str, int] = {}
    pdf_entries: list[tuple[float, str]] = []
    pdf_stats: dict[str, os.stat_result] = {}

    try:
        for root, dirnames, filenames in os.walk(target_folder):
            dirnames[:] = [
                name for name in dirnames
                if not _is_skipped_drive_dir(name)
                and not _is_managed_drive_ocr_dir(target_folder, root, name)
            ]
            walked_dirs.append((root, list(dirnames)))
            pdf_count = 0
            for name in filenames:
                if not name.lower().endswith('.pdf'):
                    continue
                pdf_count += 1
                if drive_scan is not None:
                    file_path = os.path.join(root, name)
                    try:
                        file_stat = os.stat(file_path)
                    except OSError as exc:
                        logging.warning("[SCAN] Could not read mtime of '%s': %s", file_path, exc)
                        continue
                    pdf_stats[file_path] = file_stat
                    pdf_entries.append((file_stat.st_mtime, file_path))
            pdf_counts_by_dir[root] = pdf_count
    except FileNotFoundError:
        logging.error("Target folder not found: %s", target_folder)
        return
    except PermissionError:
        logging.error("Permission denied accessing folder: %s", target_folder)
        return
    except Exception as exc:
        logging.error("Error scanning folder '%s': %s", target_folder, exc)
        return

    mutated = False
    for root, dirs in reversed(walked_dirs):
        groups = {}
        for d in dirs:
            if d.startswith('.'):
                continue
            core = _get_core_name(d)
            if core:
                groups.setdefault(core, []).append(d)
        for dup_dirs in groups.values():
            if len(dup_dirs) > 1:
                canon_dir = None
                canon_score = -1
                for d in dup_dirs:
                    dir_full_path = os.path.join(root, d)
                    full_rel_path = relpath_from_root(target_folder, dir_full_path)
                    score = 0
                    if full_rel_path in registered_paths:
                        score += 1000
                    if dir_full_path in pdf_counts_by_dir:
                        pdf_count = pdf_counts_by_dir[dir_full_path]
                    else:
                        try:
                            pdf_count = len([f for f in os.listdir(dir_full_path) if f.lower().endswith('.pdf')])
                        except OSError:
                            pdf_count = 0
                    score += pdf_count
                    if score > canon_score:
                        canon_score = score
                        canon_dir = d
                if canon_dir:
                    dup_dirs.remove(canon_dir)
                    canon_full_path = os.path.join(root, canon_dir)
                    for dup in dup_dirs:
                        dup_full_path = os.path.join(root, dup)
                        for item in os.listdir(dup_full_path):
                            src_item = os.path.join(dup_full_path, item)
                            dst_item = os.path.join(canon_full_path, item)
                            if os.path.isfile(src_item) and item.lower().endswith('.pdf'):
                                if not os.path.exists(dst_item):
                                    shutil.move(src_item, dst_item)
                                    mutated = True
                                else:
                                    src_hash = compute_sha256(src_item)
                                    dst_hash = compute_sha256(dst_item)
                                    if src_hash and src_hash == dst_hash:
                                        if quarantine_file(
                                            src_item,
                                            action="folder_dedup_same_hash",
                                            reason="same_hash_in_canonical_folder",
                                            kept_path=dst_item,
                                            file_hash=src_hash,
                                        ):
                                            mutated = True
                                        else:
                                            logging.warning("[DEDUP-FOLDER] Quarantine failed; keeping '%s'.", src_item)
                                    else:
                                        base, ext = os.path.splitext(item)
                                        shutil.move(src_item, os.path.join(canon_full_path, f"{base} (cópia){ext}"))
                                        mutated = True
                            elif os.path.isfile(src_item) and not os.path.exists(dst_item):
                                shutil.move(src_item, dst_item)
                                mutated = True
                        try:
                            remaining = os.listdir(dup_full_path)
                            if not remaining or all(f.startswith('.') for f in remaining):
                                shutil.rmtree(dup_full_path)
                                mutated = True
                                stats.setdefault('pruned_drive_duplicates', 0)
                                stats['pruned_drive_duplicates'] += 1
                        except Exception:
                            pass

    if drive_scan is not None:
        if mutated:
            drive_scan.invalidate()
        else:
            if pdf_entries:
                pdf_entries.sort(key=lambda x: x[0], reverse=True)
                stats['folder_total_pdfs'] = len(pdf_entries)
                stats['folder_checked_pdfs'] = len(pdf_entries)
                logging.info("[SCAN] PDFs found: %d", len(pdf_entries))
                drive_scan.replace([path for _, path in pdf_entries], stat_map=pdf_stats)
            else:
                logging.info("[SCAN] No PDFs found in %s.", target_folder)
                drive_scan.replace([])

def run_sync_mode(
    notification_policy: dict | None = None,
    *,
    allow_bulk_drive_delete: bool = False,
):
    """Executa a sincronização observando API do Zotero, drive montado e storage local."""
    notification_policy = notification_policy or {"announce_start": False, "progress": False, "completion": True}
    # O lock vem antes da notificação: um ciclo que não vai rodar não deve anunciar início.
    ensure_single_instance()
    if notification_policy.get("announce_start"):
        send_sync_progress_notification(build_first_open_sync_notification_body())
    purge_quarantine()
    purge_old_logs()
    _HASH_RUN_STATE["timeouts"] = 0
    RUN.reset()
    logging.info("[RUN] run_id=%s started.", RUN.run_id)
    
    # 0. Preflight
    pf_errors = preflight_checks()
    if pf_errors:
        for e in pf_errors:
            log_event("ZSW-SYS-002", "%s", e, subject=str(e), in_stats=True)
        pf_summary = i18n.t("preflight.failed_header") + "\n" + "\n".join(f"  - {e}" for e in pf_errors)
        print(pf_summary)
        pf_stats = {
            "errors": len(pf_errors),
            "last_error": pf_errors[0],
        }
        pf_outcome = SyncOutcome(
            terminal_state="failed",
            exit_code=1,
            stage=i18n.t("preflight.stage_unavailable"),
            error_message=pf_errors[0],
            notification_urgency="critical",
            stage_key="stage.preflight_unavailable",
        )
        finalize_execution(
            pf_stats,
            pf_summary,
            notify_completion=True,
            outcome=pf_outcome,
        )
        sys.exit(pf_outcome.exit_code)

    print(i18n.t("sync.starting"))
    stats = {
        'added': 0,
        'skipped': 0,
        'errors': 0,
        'recoverable_hash_skips': 0,
        'zotero_attachments_scanned': 0,
        'zotero_unique_filenames': 0,
        'folder_total_pdfs': 0,
        'folder_checked_pdfs': 0,
        'local_copies': 0,
        'processed': 0,
        'hash_matches': 0,
        'renamed_webdav': 0,
        'renamed_local': 0,
        'updated_content': 0,
        'mtime_ties': 0,
        'pruned_drive_duplicates': 0,
        'materialized_drive': 0,
        'downloaded_zotero': 0,
        'zotero_bibliographic_scanned': 0,
        'zotero_bibliographic_indexed': 0,
        'attached_to_existing_parent': 0,
        'blocked_duplicate_risk': 0,
        'bibliographic_duplicate_groups': 0,
        'auto_removed_bibliographic_duplicates': 0,
        'auto_duplicate_cleanup_skipped': 0,
        'merged_duplicate_metadata': 0,
        'canonical_attachment_names': 0,
        'repaired_institutional_titles': 0,
        'title_review_needed': 0,
        'title_review_tags_applied': 0,
        'title_review_tags_removed': 0,
        'title_review_items': [],
        'no_ocr_pdfs': 0,
        'no_ocr_tags_applied': 0,
        'no_ocr_tags_removed': 0,
        'no_ocr_shortcuts_total': 0,
        'no_ocr_shortcuts_created': 0,
        'no_ocr_shortcuts_removed': 0,
        'no_ocr_folder_removed': 0,
        'no_ocr_shortcuts_errors': 0,
        'drive_deleted_trashed_zotero': 0,
        'drive_deleted_blocked_safety_cap': 0,
        'normalized_standalone_attachments': 0,
        'desktop_plugin_updates': 0,
        'desktop_recognition_requested': 0,
        'desktop_recognition_processed': 0,
        'desktop_recognition_skipped': 0,
        'desktop_parent_fallbacks': 0,
        'created_unified_vault_collection_dirs': 0,
        'created_zotero_collections_from_drive': 0,
        'drive_authoritative_collection_updates': 0,
        'preprocessed_drive_copy_variants': 0,
        'blocked_drive_copy_variants': 0,
        'moved_drive_files_to_collection': 0,
        'folder_sync_drive_renames': 0,
        'folder_sync_collection_renames': 0,
        'folder_sync_collection_deletes': 0,
        'folder_sync_conflicts': 0,
        'folder_sync_errors': 0,
        'merged_drive_renamed_collections': 0,
        'deleted_empty_duplicate_collections': 0,
        'review_tags_applied': 0,
        'review_tags_removed': 0,
        'current_review_duplicate_keys': set(),
        'web_cache_selected': 0,
        'web_cache_selected_bytes': 0,
        'web_cache_uploaded': 0,
        'web_cache_removed': 0,
        'web_cache_errors': 0,
        'web_cache_skipped_unavailable': 0,
    }
    stats["sync_started_at"] = datetime.now(UTC).isoformat()
    publish_sync_status(
        stats,
        "running",
        i18n.t("sync.stage.preparing"),
        phase="preparing",
        stage_key="stage.preparing",
        phase_progress=build_phase_progress(
            "indeterminate",
            label=i18n.t("sync.progress.preparing"),
            label_key="progress.preparing",
        ),
    )

    summary: str | None = None
    try:
        outcome, summary = _execute_sync_body(
            stats,
            allow_bulk_drive_delete=allow_bulk_drive_delete,
        )
    except SyncAbortError as exc:
        record_sync_error(stats, exc.error_message)
        outcome = exc.to_outcome()
    except Exception as exc:
        message = f"Unexpected error during sync: {exc}"
        logging.error("[SYNC] %s", message, exc_info=True)
        record_sync_error(stats, message)
        outcome = SyncOutcome(
            terminal_state="failed",
            exit_code=1,
            stage=i18n.t("sync.stage.unexpected_error"),
            error_message=message,
            notification_urgency="critical",
            stage_key="stage.unexpected_error",
        )

    notify_completion = (
        bool(notification_policy.get("completion", True))
        or outcome.terminal_state == "failed"
    )
    notify_when_idle = bool(notification_policy.get("verbose_completion", False))
    finalize_execution(
        stats,
        summary,
        notify_completion=notify_completion,
        outcome=outcome,
        notify_when_idle=notify_when_idle,
    )
    if outcome.exit_code != 0:
        sys.exit(outcome.exit_code)


def _execute_sync_body(
    stats: dict,
    *,
    allow_bulk_drive_delete: bool = False,
) -> tuple[SyncOutcome, str | None]:
    """Executa o corpo principal da sincronização e retorna o SyncOutcome terminal."""
    tie_conflicts: list[dict[str, str]] = []


    # 0.5. Pre-sync Drive folder/file deduplication and renaming
    print(i18n.t("sync.pre_dedup"))
    drive_scan = DriveScan(TARGET_FOLDER, stats)
    preprocess_drive_duplicate_folders(TARGET_FOLDER, stats, drive_scan=drive_scan)
    if os.path.isdir(TARGET_FOLDER):
        original_drive_paths = drive_scan.paths()
        normalized_drive_paths = preprocess_drive_copy_variants(
            original_drive_paths,
            stats,
            trust_existing=True,
        )
        if normalized_drive_paths != original_drive_paths:
            drive_scan.replace(normalized_drive_paths)

    # 1. Connect to Zotero
    try:
        check_environment_requirements()
        zot = connect_zotero_client()
        print(i18n.t("common.zotero_api_ok"))
    except Exception as e:
        logging.error(f"Failed to connect to Zotero API. Check your credentials. Error: {e}")
        raise SyncAbortError(
            f"Failed to connect to Zotero API: {e}",
            stage=i18n.t("sync.stage.zotero_connect_failed"),
            stage_key="stage.zotero_connect_failed",
        ) from e

    library_cache = _get_active_library_cache_for_deferred_persistence(zot)
    with library_cache.deferred_persistence() if library_cache is not None else nullcontext():
        return _execute_sync_with_zotero(
            zot,
            stats,
            drive_scan,
            tie_conflicts,
            allow_bulk_drive_delete=allow_bulk_drive_delete,
        )


def _get_active_library_cache_for_deferred_persistence(zot: zotero.Zotero) -> ZoteroLibraryCache | None:
    """Obtém o cache ativo quando ele suporta persistência adiada por ciclo de sync."""
    try:
        cache = get_library_cache(zot)
    except Exception:
        return None
    if hasattr(cache, "deferred_persistence") and hasattr(cache, "flush"):
        return cache
    return None


def _execute_sync_with_zotero(
    zot: zotero.Zotero,
    stats: dict,
    drive_scan: DriveScan,
    tie_conflicts: list[dict[str, str]],
    *,
    allow_bulk_drive_delete: bool = False,
) -> tuple[SyncOutcome, str | None]:
    # 2. Collect ALL existing Zotero attachments
    print(i18n.t("sync.collecting_attachments"))
    snapshot_dirty = False
    try:
        (
            all_attachments,
            existing_filenames,
            existing_filenames_aggressive,
        ) = collect_all_attachments(zot, stats, read_only=True)

        stats['zotero_unique_filenames'] = len(existing_filenames)

        if not existing_filenames:
            logging.warning("[ZOT] No filenames indexed. The library may be empty.")

        print(
            i18n.t(
                "sync.collecting_attachments_done",
                scanned=stats['zotero_attachments_scanned'],
                unique=stats['zotero_unique_filenames'],
            )
        )

    except Exception as e:
        logging.error(f"Error collecting Zotero attachments: {e}")
        raise SyncAbortError(
            f"Error collecting Zotero attachments: {e}",
            stage=i18n.t("sync.stage.collect_attachments_failed"),
            stage_key="stage.collect_attachments_failed",
        ) from e

    standalone_names_changed = normalize_standalone_attachment_names(
        zot,
        all_attachments,
        stats,
    )
    if standalone_names_changed:
        logging.info("[STANDALONE-NAME] Reloading attachments after standalone PDF normalization.")
        (
            all_attachments,
            existing_filenames,
            existing_filenames_aggressive,
        ) = collect_all_attachments(zot, stats, refresh=True, read_only=True)
        stats['zotero_unique_filenames'] = len(existing_filenames)
        snapshot_dirty = False

    pdf_title_cache = load_pdf_title_cache()
    desktop_recognition_changed = recognize_standalone_pdf_attachments(
        all_attachments,
        stats,
        zot=zot,
        pdf_title_cache=pdf_title_cache,
    )
    if desktop_recognition_changed:
        logging.info("[DESKTOP] Reloading attachments after local recognition of standalone PDFs.")
        (
            all_attachments,
            existing_filenames,
            existing_filenames_aggressive,
        ) = collect_all_attachments(zot, stats, refresh=True, read_only=True)
        stats['zotero_unique_filenames'] = len(existing_filenames)
        snapshot_dirty = False

    print(i18n.t("sync.collecting_bib"))
    try:
        bibliographic_items = collect_all_bibliographic_items(
            zot,
            stats,
            refresh=snapshot_dirty,
            read_only=True,
        )
        snapshot_dirty = False
        bibliographic_parent_index = _resolve_bibliographic_parent_index(
            zot,
            stats,
            bibliographic_items,
            read_only=True,
        )
        stats['zotero_bibliographic_indexed'] = len(bibliographic_parent_index)
        parent_items_by_key = build_item_by_key(bibliographic_items)
        print(
            i18n.t(
                "sync.collecting_bib_done",
                scanned=stats['zotero_bibliographic_scanned'],
                indexed=stats['zotero_bibliographic_indexed'],
            )
        )
    except Exception as e:
        logging.error(
            "[BIB] Error collecting bibliographic items: %s. Sync aborted to prevent creating unattached items that could become duplicates.",
            e,
        )
        raise SyncAbortError(
            "Could not collect bibliographic items.",
            stage=i18n.t("sync.stage.collect_bibliographic_failed"),
            stage_key="stage.collect_bibliographic_failed",
        ) from e

    missing_parent_keys = {
        att.get('data', {}).get('parentItem')
        for att in all_attachments
        if attachment_is_pdf(att)
        and att.get('data', {}).get('parentItem')
        and att.get('data', {}).get('parentItem') not in parent_items_by_key
    }
    if missing_parent_keys:
        try:
            cache = get_library_cache(zot)
            missing_parents = cache.bibliographic_items_by_keys(
                missing_parent_keys,
                read_only=False,
                include_untitled=True,
            )
            for pkey, candidate_parent in missing_parents.items():
                if pkey not in parent_items_by_key:
                    parent_items_by_key[pkey] = candidate_parent
        except Exception as exc:
            logging.debug("[TITULO-REPARO] Could not query untitled parents from cache: %s", exc)

    title_review_state, dismissed_title_keys, title_review_state_dirty = reconcile_title_review_dismissals(
        parent_items_by_key,
        load_title_review_state(),
    )
    if title_review_state_dirty:
        save_title_review_state(title_review_state)

    repaired_titles = repair_institutional_parent_titles(
        zot,
        all_attachments,
        parent_items_by_key,
        stats,
        apply=True,
        include_pdf_fallback=True,
        dismissed_parent_keys=dismissed_title_keys,
        pdf_title_cache=pdf_title_cache,
    )
    if repaired_titles:
        snapshot_dirty = True

    catalog_card_cache = load_catalog_card_cache()
    enriched_catalog_items = enrich_fallback_parents_from_catalog_card(
        zot,
        all_attachments,
        parent_items_by_key,
        stats,
        apply=True,
        dismissed_parent_keys=dismissed_title_keys,
        catalog_cache=catalog_card_cache,
    )
    if enriched_catalog_items:
        snapshot_dirty = True

    title_reviews = sync_title_review_tags(
        zot,
        all_attachments,
        parent_items_by_key,
        stats,
        repaired_parent_keys={entry["parent_key"] for entry in repaired_titles},
        apply=True,
    )
    if title_reviews and (stats.get('title_review_tags_applied', 0) or stats.get('title_review_tags_removed', 0)):
        snapshot_dirty = True

    canonical_names_changed = enforce_attachment_metadata_filenames(
        zot,
        all_attachments,
        parent_items_by_key,
        stats,
        dismissed_parent_keys=dismissed_title_keys,
    )
    if canonical_names_changed:
        logging.info("[CANONICAL-NAME] Reloading attachments after metadata-based normalization.")
        (
            all_attachments,
            existing_filenames,
            existing_filenames_aggressive,
        ) = collect_all_attachments(zot, stats, refresh=True, read_only=True)
        stats['zotero_unique_filenames'] = len(existing_filenames)
        snapshot_dirty = False

    collections = fetch_zotero_collections(zot, refresh=snapshot_dirty, read_only=True)
    if reconcile_collection_folder_renames(
        zot, collections, all_attachments, parent_items_by_key, TARGET_FOLDER, stats, drive_scan,
    ):
        snapshot_dirty = True
        collections = fetch_zotero_collections(zot, refresh=True, read_only=True)
    collection_by_key, collection_children, collection_path_to_key = build_collection_path_model(collections)
    if ensure_drive_content_collections(
        zot,
        TARGET_FOLDER,
        collection_by_key,
        collection_path_to_key,
        stats,
        drive_scan=drive_scan,
    ):
        snapshot_dirty = True
        collections = fetch_zotero_collections(zot, refresh=True, read_only=True)
        collection_by_key, collection_children, collection_path_to_key = build_collection_path_model(collections)
    ensure_unified_vault_collection_directories(collection_by_key, TARGET_FOLDER, stats)

    expected_path_index, expected_path_aggressive_index = build_expected_attachment_path_indexes(
        all_attachments,
        parent_items_by_key,
        collection_by_key,
    )

    attachment_items_by_key = build_item_by_key(all_attachments)


    key_to_path: dict[str, str] = {}
    hash_index: dict[str, list[dict]] | None = None
    unindexed_local_hashes: set[str] | None = None

    def ensure_local_hash_indexes() -> tuple[dict[str, list[dict]], set[str]]:
        nonlocal hash_index, unindexed_local_hashes
        if hash_index is None or unindexed_local_hashes is None:
            built_hash_index, built_key_to_path = build_local_storage_index(existing_filenames)
            key_to_path.update(built_key_to_path)
            hash_index = built_hash_index
            unindexed_local_hashes = build_unindexed_local_storage_hashes(key_to_path)
        return hash_index, unindexed_local_hashes
    drive_name_index_fast, drive_aggressive_index_fast, drive_path_index_fast, drive_path_aggressive_index_fast = build_drive_name_path_indexes(TARGET_FOLDER, drive_scan.paths())
    pass1_drive_scan_revision = drive_scan.revision
    latest_drive_indexes: tuple[dict, dict, dict, dict] = (
        drive_name_index_fast,
        drive_aggressive_index_fast,
        drive_path_index_fast,
        drive_path_aggressive_index_fast,
    )
    latest_drive_revision = pass1_drive_scan_revision
    ambiguous_drive_names = find_ambiguous_drive_names(drive_scan.paths(), TARGET_FOLDER)
    stats['ambiguous_drive_names'] = len(ambiguous_drive_names)
    for ambiguous_name in sorted(ambiguous_drive_names):
        logging.warning(
            "[CONFLICT] PDF '%s' exists in more than one drive folder; item collection will not be changed automatically.",
            ambiguous_name,
        )
    collection_move_evidence: dict[tuple[str, str], set] = {}
    before_collection_updates = stats['drive_authoritative_collection_updates']
    updated_standalone_attachments = reconcile_drive_collection_paths(
        zot,
        all_attachments,
        parent_items_by_key,
        collection_by_key,
        collection_path_to_key,
        drive_name_index_fast,
        drive_aggressive_index_fast,
        key_to_path,
        stats,
        ambiguous_drive_names,
        collection_move_evidence,
        mutate_items=False,
    )
    if isinstance(updated_standalone_attachments, dict) and updated_standalone_attachments:
        all_attachments = _apply_standalone_attachment_updates(
            all_attachments,
            attachment_items_by_key,
            updated_standalone_attachments,
        )
    if stats['drive_authoritative_collection_updates'] != before_collection_updates:
        snapshot_dirty = True
    post_pass1_mutated = False
    desktop_import_available = ensure_desktop_recognizer_available(stats)


    # 3. Processar arquivos da pasta montada no drive.
    #
    print(i18n.t("sync.checking_folder", folder=TARGET_FOLDER))
    if not os.path.isdir(TARGET_FOLDER):
        message = i18n.t("preflight.target_missing", folder=TARGET_FOLDER)
        logging.error(message)
        raise SyncAbortError(
            message,
            stage=i18n.t("preflight.stage_target_unavailable"),
            stage_key="stage.target_unavailable",
        )

    try:
        files_to_process = drive_scan.paths()

        if not files_to_process:
            print(i18n.t("sync.no_pdfs"))
            apply_run_events_to_stats(stats)
            return derive_sync_outcome(stats), None


        print(i18n.t("sync.found_pdfs", count=stats['folder_total_pdfs']))
        publish_sync_status(
            stats,
            "running",
            i18n.t("sync.stage.processing_pdfs"),
            phase="drive_scan",
            stage_key="stage.processing_pdfs",
            phase_progress=build_phase_progress(
                "determinate",
                completed=int(stats.get("processed", 0) or 0),
                total=int(stats.get("folder_total_pdfs", 0) or 0),
                label=i18n.t("sync.progress.pdfs_processed"),
                label_key="progress.pdfs_processed",
            ),
        )

        if not probe_pdf_content_read(files_to_process[0]):
            logging.error(
                "[PROBE] Sync aborted: failed to read content from the first PDF in the target folder. "
                "Check your storage provider, mount, or folder permissions before adding or comparing attachments.",
            )
            raise SyncAbortError(
                "Failed to read content from the first PDF in the target folder.",
                stage=i18n.t("sync.stage.probe_read_failed"),
                stage_key="stage.probe_read_failed",
            )

        # 4. Processar cada PDF da pasta WebDAV
        #
        # Ordem de verificação para cada arquivo:
        #
        # CASO 1 — Nome encontrado no Zotero, hash igual ao storage local
        #          → Já sincronizado. Ignora.
        #
        # CASO 2 — Nome encontrado no Zotero, hash diferente do storage local
        #          → Conteúdo do drive é tratado como versão mais recente para a cópia local.
        #
        # CASO 3 — Nome NÃO encontrado, hash encontrado no storage local
        #          → Mesmo conteúdo com nomes diferentes. Decide o nome canônico por mtime/dateModified.
        #
        # CASO 4 — Nome NÃO encontrado, hash NÃO encontrado
        #          → Arquivo novo. Adiciona ao Zotero e copia para storage local.
        #
        # CASO 5 — Nome encontrado mas não há cópia local (storage vazio para essa key)
        #          → Garante a cópia local sem re-adicionar ao Zotero.
        #
        # Nota de performance: hashes podem ser calculados em qualquer caso que precise
        # confirmar conteúdo, detectar atualização, reconciliar rename ou criar cópia local.
        # Em mounts FUSE/rclone isso pode ler o PDF inteiro pela rede; logs e timeout ajudam a diferenciar lentidão de travamento.

        total_files_to_process = len(files_to_process)
        try:
            resolved_local_copy_dir = str(Path(LOCAL_COPY_DIR).expanduser().resolve()) if LOCAL_COPY_DIR else ""
        except (OSError, ValueError, RuntimeError):
            resolved_local_copy_dir = ""

        updated_content_attachment_keys: list[str] = []
        updated_content_drive_info: dict[str, tuple[str, str]] = {}
        pending_caso3_attachment_renames: dict[str, dict] = {}
        pending_loop_collection_updates: dict[str, dict] = {}
        _tqdm = _require_tqdm()
        for index, file_path in enumerate(_tqdm(files_to_process, desc="Verificando arquivos locais"), start=1):
            stats['processed'] += 1
            file_name = os.path.basename(file_path)
            relative_drive_path = relpath_from_root(TARGET_FOLDER, file_path)
            drive_collection_key = infer_collection_key_from_relative_path(
                relative_drive_path,
                collection_path_to_key,
            )
            logging.info("[LOOP] Processing %d/%d: '%s'.", index, total_files_to_process, relative_drive_path)
            if should_publish_progress_update(index, total_files_to_process):
                stage_params = {"current": index, "total": total_files_to_process}
                publish_sync_status(
                    stats,
                    "running",
                    i18n.t("sync.stage.processing_pdf_progress", **stage_params),
                    phase="drive_scan",
                    stage_key="stage.processing_pdf_progress",
                    stage_params=stage_params,
                    phase_progress=build_phase_progress(
                        "determinate",
                        completed=index,
                        total=total_files_to_process,
                        label=i18n.t("sync.progress.pdfs_processed"),
                        label_key="progress.pdfs_processed",
                    ),
                )
            norm_local = normalize_filename(file_name)
            norm_local_aggressive = normalize_aggressive(file_name)
            norm_rel = normalize_relative_path_key(relative_drive_path)
            norm_rel_aggressive = normalize_relative_path_aggressive_key(relative_drive_path)

            nome_info = (
                expected_path_index.get(norm_rel)
                or expected_path_aggressive_index.get(norm_rel_aggressive)
                or existing_filenames.get(norm_local)
                or existing_filenames_aggressive.get(norm_local_aggressive)
            )
            nome_encontrado = nome_info is not None and nome_info.get('key') != '__pending__'

            if nome_encontrado:
                zotero_key = nome_info['key']
                attachment_item = attachment_items_by_key.get(zotero_key)
                attachment_parent_key = (attachment_item or {}).get('data', {}).get('parentItem')
                target_item_key = attachment_parent_key or zotero_key
                if drive_collection_key and normalize_aggressive(file_name) not in ambiguous_drive_names:
                    target_item = (
                        parent_items_by_key.get(attachment_parent_key)
                        if attachment_parent_key else attachment_item
                    )
                    _queue_loop_collection_update(
                        pending_loop_collection_updates,
                        zot,
                        target_item_key,
                        drive_collection_key,
                        collection_by_key,
                        item=target_item,
                        is_parent=bool(attachment_parent_key),
                        marks_post_pass1_mutated=True,
                    )
                staged_collection_key = (
                    (pending_loop_collection_updates.get(target_item_key) or {}).get("drive_collection_key")
                )
                expected_filename = os.path.basename(get_filename_from_item(attachment_item)) if attachment_item else file_name
                if staged_collection_key and staged_collection_key in collection_by_key:
                    rel_dir = collection_by_key[staged_collection_key]["relative_path"]
                    resolved_filename = expected_filename or file_name
                    desired_location = {
                        "collection_key": staged_collection_key,
                        "relative_path": f"{rel_dir}/{resolved_filename}" if rel_dir else resolved_filename,
                    }
                else:
                    desired_location = attachment_target_location(
                        attachment_item or {'data': {'key': zotero_key}},
                        expected_filename or file_name,
                        parent_items_by_key,
                        collection_by_key,
                        preferred_collection_key=drive_collection_key,
                    )
                desired_relpath = nome_info.get('relative_path') or desired_location['relative_path']
                local_file = key_to_path.get(zotero_key)
                local_stat: os.stat_result | None = None
                if local_file:
                    try:
                        cached_stat = os.stat(local_file)
                        if stat.S_ISREG(cached_stat.st_mode):
                            local_stat = cached_stat
                        else:
                            local_file = None
                    except OSError:
                        local_file = None
                if not local_file:
                    direct_path, direct_stat = _resolve_direct_local_pdf(
                        resolved_local_copy_dir,
                        zotero_key,
                        expected_filename or file_name,
                    )
                    if direct_path and direct_stat is not None:
                        local_file = direct_path
                        local_stat = direct_stat
                        key_to_path[zotero_key] = local_file
                    else:
                        confined_local_dir = resolve_local_storage_key_dir(zotero_key)
                        local_file = get_latest_pdf_path(confined_local_dir) if confined_local_dir else None
                        if local_file:
                            try:
                                fallback_stat = os.stat(local_file)
                                if stat.S_ISREG(fallback_stat.st_mode):
                                    local_stat = fallback_stat
                                    key_to_path[zotero_key] = local_file
                                else:
                                    local_file = None
                                    key_to_path.pop(zotero_key, None)
                            except OSError:
                                local_file = None
                                key_to_path.pop(zotero_key, None)
                        else:
                            key_to_path.pop(zotero_key, None)

                if local_file:
                    # Temos cópia local — compara hash para detectar atualização de conteúdo
                    local_hash = compute_sha256(local_file, stat_result=local_stat)
                    webdav_hash = compute_sha256(file_path, stat_result=drive_scan.stat_for(file_path))

                    if not local_hash or not webdav_hash:
                        stats['recoverable_hash_skips'] += 1
                        logging.warning(
                            "[HASH] Recoverable failure comparing hashes for '%s' (local_hash=%s, webdav_hash=%s). File skipped.",
                            file_name,
                            "ok" if local_hash else "falhou",
                            "ok" if webdav_hash else "falhou",
                        )
                        continue

                    if local_hash and webdav_hash and local_hash == webdav_hash:
                        # CASO 1: nome ok, conteúdo igual → já sincronizado
                        file_path = _relocate_drive_file_if_needed(
                            file_path,
                            relative_drive_path,
                            desired_relpath,
                            webdav_hash,
                            stats,
                            zotero_key,
                            drive_scan=drive_scan,
                        )
                        logging.info("[CASE 1] '%s' already synced (key=%s).", relative_drive_path, zotero_key)
                        stats['skipped'] += 1
                        stats['hash_matches'] += 1
                        continue

                    elif local_hash and webdav_hash and local_hash != webdav_hash:
                        # CASO 2: nome ok, conteúdo diferente → WebDAV tem versão mais nova
                        logging.info("[CASE 2] '%s' updated on WebDAV. Updating local storage (key=%s).", relative_drive_path, zotero_key)
                        try:
                            shutil.copy2(file_path, local_file)
                            set_cached_hash(local_file, webdav_hash, HASH_CACHE)
                            if hash_index is not None:
                                register_local_hash(hash_index, key_to_path, zotero_key, local_file, nome_info)
                            else:
                                key_to_path[zotero_key] = local_file
                            stats['local_copies'] += 1
                            stats['updated_content'] += 1
                            post_pass1_mutated = True
                            updated_content_attachment_keys.append(zotero_key)
                            logging.info("[CASE 2] Local storage updated: '%s'.", local_file)
                        except Exception as exc:
                            logging.warning("[CASE 2] Failed to update local storage for '%s': %s", file_name, exc)
                            stats['errors'] += 1
                        file_path = _relocate_drive_file_if_needed(
                            file_path,
                            relative_drive_path,
                            desired_relpath,
                            webdav_hash,
                            stats,
                            zotero_key,
                            drive_scan=drive_scan,
                        )
                        if zotero_key in updated_content_attachment_keys:
                            updated_content_drive_info[zotero_key] = (file_path, webdav_hash)
                        stats['skipped'] += 1
                        continue

                else:
                    # CASO 5: nome encontrado no Zotero mas sem cópia local
                    logging.info("[CASE 5] '%s' exists in Zotero without a local copy. Copying (key=%s).", relative_drive_path, zotero_key)
                    webdav_hash = compute_sha256(file_path, stat_result=drive_scan.stat_for(file_path))
                    if not webdav_hash:
                        stats['recoverable_hash_skips'] += 1
                        logging.warning(
                            "[HASH] Recoverable failure computing hash of '%s' to recreate local copy. File skipped.",
                            file_name,
                        )
                        continue
                    copy_outcome = copy_to_local_storage(file_path, zotero_key, webdav_hash)
                    if copy_outcome == "copied":
                        stats['local_copies'] += 1
                        post_pass1_mutated = True
                        local_dir = resolve_local_storage_key_dir(zotero_key)
                        new_local = get_latest_pdf_path(local_dir) if local_dir else None
                        if new_local:
                            if hash_index is not None:
                                register_local_hash(hash_index, key_to_path, zotero_key, new_local, nome_info)
                            else:
                                key_to_path[zotero_key] = new_local
                    file_path = _relocate_drive_file_if_needed(
                        file_path,
                        relative_drive_path,
                        desired_relpath,
                        webdav_hash,
                        stats,
                        zotero_key,
                        drive_scan=drive_scan,
                    )
                    stats['skipped'] += 1
                    continue

            # Nome não encontrado — calcula hash para casos 3 e 4
            file_hash = compute_sha256(file_path, stat_result=drive_scan.stat_for(file_path))
            if not file_hash:
                stats['recoverable_hash_skips'] += 1
                logging.warning("[HASH] Recoverable failure computing hash of '%s'. File skipped.", file_name)
                continue

            if DEBUG_DETAILED:
                logging.debug(
                    "[LOCAL] file='%s' | norm='%s' | norm_agg='%s' | hash=%s",
                    file_name, norm_local, norm_local_aggressive, file_hash,
                )
            local_hash_index, local_unindexed_hashes = ensure_local_hash_indexes()
            hash_matches = local_hash_index.get(file_hash, [])
            if not hash_matches and file_hash in local_unindexed_hashes:
                logging.info(
                    "[CASE 4] '%s' was already imported into local storage and is awaiting API sync. Skipping to avoid creating a duplicate copy.",
                    relative_drive_path,
                )
                stats['skipped'] += 1
                continue

            if hash_matches:
                # CASO 3: hash encontrado, nome diferente → reconciliar nomes pelo mtime
                entry = choose_hash_match_entry(
                    hash_matches,
                    file_name,
                    attachment_items_by_key,
                    parent_items_by_key,
                )
                canonical_key = entry['key']
                canonical_path = entry.get('path')
                webdav_name = file_name
                webdav_mtime = os.path.getmtime(file_path)

                if canonical_path and os.path.exists(canonical_path):
                    entry_info = entry.get('info', {}) or {}
                    zotero_name = entry_info.get('original') or os.path.basename(canonical_path)
                    local_copy_name = os.path.basename(canonical_path)
                    canonical_name = zotero_name
                    local_copy_mtime = os.path.getmtime(canonical_path)
                    zotero_date_modified = parse_zotero_date(entry_info.get('dateModified', ''))
                    zotero_mtime = zotero_date_modified.timestamp() if zotero_date_modified else local_copy_mtime

                    logging.info(
                        "[CASE 3] Same content, different names: drive='%s' | zotero='%s' | local_copy='%s' (key=%s).",
                        webdav_name, zotero_name, local_copy_name, canonical_key,
                    )
                    logging.info(
                        "[CASE 3] Timestamps: drive=%.6f | zotero=%.6f | local_copy=%.6f.",
                        webdav_mtime,
                        zotero_mtime,
                        local_copy_mtime,
                    )

                    metadata_canonical_applied = False
                    attachment_item = _shallow_copy_attachment_item(
                        attachment_items_by_key.get(canonical_key)
                    )
                    attachment_parent_key = (
                        (attachment_item or {}).get('data', {}).get('parentItem')
                    )
                    attachment_parent_item = parent_items_by_key.get(attachment_parent_key)
                    metadata_name = canonical_parent_pdf_filename(attachment_parent_item)
                    if metadata_name and should_skip_institutional_rename(attachment_parent_item, file_name):
                        metadata_name = None
                    if metadata_name:
                        if local_copy_name != metadata_name or zotero_name != metadata_name:
                            _queue_caso3_attachment_rename(
                                pending_caso3_attachment_renames,
                                canonical_key,
                                canonical_path,
                                metadata_name,
                                entry,
                                item=attachment_item,
                                count_canonical_name=(zotero_name != metadata_name),
                            )
                        file_path, file_name = _canonicalize_caso3_drive_file(
                            file_path,
                            file_name,
                            metadata_name,
                            file_hash,
                            stats,
                            "[CASE 3] Drive updated to metadata canonical name: '%s'.",
                            drive_scan=drive_scan,
                        )
                        canonical_name = metadata_name
                        metadata_canonical_applied = True

                    copy_preferred_name = None if metadata_canonical_applied else choose_non_copy_canonical_name(webdav_name, zotero_name)
                    if metadata_canonical_applied:
                        pass
                    elif copy_preferred_name == zotero_name:
                        if local_copy_name != zotero_name:
                            _queue_caso3_attachment_rename(
                                pending_caso3_attachment_renames,
                                canonical_key,
                                canonical_path,
                                zotero_name,
                                entry,
                                item=attachment_item,
                            )
                        file_path, file_name = _canonicalize_caso3_drive_file(
                            file_path,
                            file_name,
                            zotero_name,
                            file_hash,
                            stats,
                            "[CASE 3] Drive copy name consolidated to Zotero canonical name: '%s'.",
                            drive_scan=drive_scan,
                        )
                        canonical_name = zotero_name
                    elif copy_preferred_name == webdav_name:
                        _queue_caso3_attachment_rename(
                            pending_caso3_attachment_renames,
                            canonical_key,
                            canonical_path,
                            webdav_name,
                            entry,
                            item=attachment_item,
                            entry_info=entry_info,
                            update_entry_info=True,
                            log_message="[CASE 3] Zotero updated to non-copy drive name: '%s'.",
                            fallback_parent_key=attachment_parent_key,
                            fallback_parent_item=attachment_parent_item,
                            fallback_webdav_name=webdav_name,
                        )
                        canonical_name = webdav_name
                    elif webdav_mtime > zotero_mtime:
                        _queue_caso3_attachment_rename(
                            pending_caso3_attachment_renames,
                            canonical_key,
                            canonical_path,
                            webdav_name,
                            entry,
                            item=attachment_item,
                            entry_info=entry_info,
                            update_entry_info=True,
                            log_message="[CASE 3] Zotero updated to newer drive name: '%s'.",
                            fallback_parent_key=attachment_parent_key,
                            fallback_parent_item=attachment_parent_item,
                            fallback_webdav_name=webdav_name,
                        )

                        canonical_drive_path = os.path.join(os.path.dirname(file_path), zotero_name)
                        if canonical_drive_path != file_path and os.path.exists(canonical_drive_path):
                            if delete_redundant_webdav_duplicate(canonical_drive_path, file_path, canonical_hash=file_hash):
                                stats['pruned_drive_duplicates'] += 1
                                drive_scan.invalidate()
                    elif zotero_mtime > webdav_mtime:
                        if local_copy_name != zotero_name:
                            _queue_caso3_attachment_rename(
                                pending_caso3_attachment_renames,
                                canonical_key,
                                canonical_path,
                                zotero_name,
                                entry,
                                item=attachment_item,
                            )
                        file_path, file_name = _canonicalize_caso3_drive_file(
                            file_path,
                            file_name,
                            zotero_name,
                            file_hash,
                            stats,
                            "[CASE 3] Drive updated to newer Zotero name: '%s'.",
                            drive_scan=drive_scan,
                        )
                    else:
                        stats['mtime_ties'] += 1
                        tie_conflicts.append({
                            'key': canonical_key,
                            'drive_name': webdav_name,
                            'zotero_name': zotero_name,
                        })
                        logging.warning(
                            "[CASE 3] mtime tie between drive and Zotero for key=%s. Keeping current names for manual review.",
                            canonical_key,
                        )
                else:
                    canonical_name = webdav_name

                norm_local = normalize_filename(file_name)
                norm_local_aggressive = normalize_aggressive(file_name)
                info = {
                    'original': canonical_name,
                    'key': canonical_key,
                    'dateModified': (entry.get('info') or {}).get('dateModified'),
                }
                existing_filenames[norm_local] = info
                existing_filenames_aggressive[norm_local_aggressive] = info
                stats['skipped'] += 1
                stats['hash_matches'] += 1
                continue

            # CASO 4: nome e hash não encontrados → arquivo novo
            # Registra como pendente antes de chamar a API para evitar duplicatas
            # caso o mesmo arquivo apareça duas vezes no loop.
            existing_filenames[norm_local] = {'original': file_name, 'key': '__pending__'}
            existing_filenames_aggressive[norm_local_aggressive] = {'original': file_name, 'key': '__pending__'}

            parent_match, parent_candidates = select_parent_for_new_attachment(
                file_name,
                bibliographic_parent_index,
            )
            parent_key = parent_match['key'] if parent_match else None
            if parent_candidates and not parent_match:
                existing_filenames.pop(norm_local, None)
                existing_filenames_aggressive.pop(norm_local_aggressive, None)
                stats['blocked_duplicate_risk'] += 1
                candidate_summary = "; ".join(
                    f"{candidate['key']} score={candidate['score']:.2f} title='{candidate['title'][:90]}'"
                    for candidate in parent_candidates[:5]
                )
                for candidate in parent_candidates[:5]:
                    record_current_review_duplicate(stats, candidate['key'])
                    if add_review_tag_to_item(
                        zot,
                        candidate['key'],
                        f"candidato ambíguo para anexo bloqueado: {file_name}",
                        item=copy.deepcopy(candidate.get('item')),
                    ):
                        stats['review_tags_applied'] += 1
                        snapshot_dirty = True
                logging.warning(
                    "[DUP-RISK] '%s' appears to belong to more than one existing bibliographic item. Upload blocked to avoid creating a new duplicate. Candidates: %s",
                    file_name,
                    candidate_summary,
                )
                continue

            if is_copy_variant_filename(file_name) and not parent_key:
                existing_filenames.pop(norm_local, None)
                existing_filenames_aggressive.pop(norm_local_aggressive, None)
                stats['blocked_duplicate_risk'] += 1
                logging.warning(
                    "[DUP-RISK] '%s' has a copy marker and no unique bibliographic parent. Top-level upload blocked to prevent persistent duplicates in Zotero and drive.",
                    file_name,
                )
                continue



            try:
                if parent_key:
                    logging.info(
                        "[CASE 4] Attaching '%s' to existing bibliographic item key=%s score=%.2f title='%s' via Zotero Desktop/WebDAV.",
                        file_name,
                        parent_key,
                        parent_match['score'],
                        parent_match['title'],
                    )
                else:
                    logging.info("[CASE 4] Importing '%s' via Zotero Desktop/WebDAV...", file_name)

                if not desktop_import_available:
                    existing_filenames.pop(norm_local, None)
                    existing_filenames_aggressive.pop(norm_local_aggressive, None)
                    stats.setdefault('pending_desktop_imports', []).append(file_name)
                    logging.error(
                        "[DESKTOP] Import blocked for '%s': Zotero Desktop/local endpoint unavailable. Sync will not fall back to API upload because that would consume Zotero storage quota.",
                        file_name,
                    )
                    continue

                desktop_result = import_attachment_via_desktop(
                    file_path,
                    drive_collection_key,
                    parent_key=parent_key,
                    auto_recognize=not parent_key and _HEADLESS_ZOTERO_PROC is None,
                )
                if not desktop_result:
                    existing_filenames.pop(norm_local, None)
                    existing_filenames_aggressive.pop(norm_local_aggressive, None)
                    record_sync_error(
                        stats,
                        f"Falha ao importar '{file_name}' via Zotero Desktop/WebDAV.",
                    )
                    log_event("ZSW-DESK-001", "Failed to import '%s' via Zotero Desktop/WebDAV.", file_name,
                              subject=file_name, in_stats=True)
                    continue

                new_key = desktop_result.get("attachmentKey")
                if not new_key:
                    existing_filenames.pop(norm_local, None)
                    existing_filenames_aggressive.pop(norm_local_aggressive, None)
                    record_sync_error(
                        stats,
                        f"A importação de '{file_name}' não retornou uma chave Zotero.",
                    )
                    logging.error("[ERROR] Key not returned by desktop import for '%s'. Response: %s", file_name, desktop_result)
                    continue

                stats['added'] += 1
                snapshot_dirty = True
                post_pass1_mutated = True
                if parent_key:
                    stats['attached_to_existing_parent'] += 1

                final_name = desktop_result.get("attachmentFilename") or file_name
                final_parent_key = desktop_result.get("parentKey") or parent_key or ""
                if not parent_key and final_parent_key:
                    restored, restored_name = reconcile_post_recognition_institutional_title(
                        zot,
                        new_key,
                        final_parent_key,
                        file_name,
                        str(desktop_result.get("parentTitle") or ""),
                    )
                    if restored:
                        final_name = restored_name
                info = {
                    'original': final_name,
                    'key': new_key,
                    'dateModified': None,
                    'relative_path': relative_drive_path,
                    'collection_key': drive_collection_key,
                }

                if final_name != file_name:
                    new_drive_path = enforce_drive_canonical_name(file_path, final_name, file_hash, stats)
                    if new_drive_path != file_path:
                        existing_filenames.pop(norm_local, None)
                        existing_filenames_aggressive.pop(norm_local_aggressive, None)
                        file_path = new_drive_path
                        file_name = os.path.basename(file_path)
                        norm_local = normalize_filename(file_name)
                        norm_local_aggressive = normalize_aggressive(file_name)
                        drive_scan.invalidate()
                    info['original'] = file_name

                existing_filenames[norm_local] = info
                existing_filenames_aggressive[norm_local_aggressive] = info
                new_key_dir = resolve_local_storage_key_dir(new_key)
                local_path = get_latest_pdf_path(new_key_dir) if new_key_dir else None
                if local_path and os.path.exists(local_path):
                    register_local_hash(hash_index, key_to_path, new_key, local_path, info)

                if parent_key and drive_collection_key and final_parent_key == parent_key and normalize_aggressive(file_name) not in ambiguous_drive_names:
                    _queue_loop_collection_update(
                        pending_loop_collection_updates,
                        zot,
                        parent_key,
                        drive_collection_key,
                        collection_by_key,
                        item=parent_items_by_key.get(parent_key),
                        is_parent=True,
                        marks_post_pass1_mutated=False,
                    )

                if final_parent_key and not parent_key:
                    logging.info(
                        "[CASE 4] '%s' imported via Zotero Desktop with parent=%s (attachment=%s).",
                        file_name,
                        final_parent_key,
                        new_key,
                    )
                elif parent_key:
                    logging.info(
                        "[CASE 4] '%s' attached to existing item parent=%s via desktop (attachment=%s).",
                        file_name,
                        parent_key,
                        new_key,
                    )
                else:
                    logging.info("[CASE 4] '%s' imported as top-level via desktop (attachment=%s).", file_name, new_key)

            except Exception as e:
                existing_filenames.pop(norm_local, None)
                existing_filenames_aggressive.pop(norm_local_aggressive, None)
                record_sync_error(
                    stats,
                    f"Exceção ao importar '{file_name}' via Zotero Desktop.",
                )
                logging.error("[ERROR] Exception importing '%s' via Zotero Desktop: %s", file_name, e)



        if pending_caso3_attachment_renames:
            all_attachments, caso3_snapshot_dirty, caso3_post_pass1_mutated = _flush_caso3_attachment_renames(
                zot,
                pending_caso3_attachment_renames,
                key_to_path,
                stats,
                all_attachments,
                attachment_items_by_key,
                parent_items_by_key,
                pending_loop_collection_updates=pending_loop_collection_updates,
                collection_by_key=collection_by_key,
            )
            if caso3_snapshot_dirty:
                snapshot_dirty = True
            if caso3_post_pass1_mutated:
                post_pass1_mutated = True

        if pending_loop_collection_updates:
            all_attachments, loop_collections_updated, loop_matched_collections_updated = _flush_loop_collection_updates(
                zot,
                pending_loop_collection_updates,
                collection_by_key,
                parent_items_by_key,
                all_attachments,
                attachment_items_by_key,
            )
            if loop_collections_updated:
                snapshot_dirty = True
            if loop_matched_collections_updated:
                post_pass1_mutated = True

        if updated_content_attachment_keys:
            updated_meta_changed = re_evaluate_updated_content_metadata(
                zot,
                updated_content_attachment_keys,
                all_attachments,
                parent_items_by_key,
                stats,
                dismissed_parent_keys=dismissed_title_keys,
                drive_info_by_att_key=updated_content_drive_info,
                drive_scan=drive_scan,
                pdf_title_cache=pdf_title_cache,
            )
            if updated_meta_changed:
                post_pass1_mutated = True
                (
                    all_attachments,
                    existing_filenames,
                    existing_filenames_aggressive,
                ) = collect_all_attachments(zot, stats, refresh=True, read_only=True)
                stats['zotero_unique_filenames'] = len(existing_filenames)
                bibliographic_items = collect_all_bibliographic_items(
                    zot,
                    stats,
                    refresh=False,
                    read_only=True,
                )
                parent_items_by_key = build_item_by_key(bibliographic_items)
                expected_path_index, expected_path_aggressive_index = build_expected_attachment_path_indexes(
                    all_attachments,
                    parent_items_by_key,
                    collection_by_key,
                )
                snapshot_dirty = False

        publish_sync_status(
            stats,
            "running",
            i18n.t("sync.stage.ocr_audit"),
            phase="ocr_audit",
            stage_key="stage.ocr_audit",
            phase_progress=build_phase_progress(
                "indeterminate",
                label=i18n.t("sync.progress.ocr_audit"),
                label_key="progress.ocr_audit",
            ),
        )
        no_ocr_entries = sync_no_ocr_tags(
            zot,
            all_attachments,
            parent_items_by_key,
            stats,
            apply=True,
            key_to_path=key_to_path,
        )
        if stats.get('no_ocr_tags_applied', 0) or stats.get('no_ocr_tags_removed', 0):
            snapshot_dirty = True

        publish_sync_status(
            stats,
            "running",
            i18n.t("sync.stage.bibliographic_cleanup"),
            phase="bibliographic_cleanup",
            stage_key="stage.bibliographic_cleanup",
            phase_progress=build_phase_progress(
                "indeterminate",
                label=i18n.t("sync.progress.bibliographic_cleanup"),
                label_key="progress.bibliographic_cleanup",
            ),
        )
        before_cleanup_review_tags = stats['review_tags_applied']
        before_cleanup_merges = stats['merged_duplicate_metadata']
        cleanup_changed = run_safe_bibliographic_duplicate_cleanup(
            zot,
            stats,
            key_to_path,
            refresh=snapshot_dirty,
        )
        snapshot_dirty = (
            cleanup_changed
            or stats['review_tags_applied'] != before_cleanup_review_tags
            or stats['merged_duplicate_metadata'] != before_cleanup_merges
        )
        if cleanup_changed:
            post_pass1_mutated = True
            logging.info("[DUP-BIB] Library modified by automatic cleanup. Reloading attachments before Zotero -> drive.")
            (
                all_attachments,
                existing_filenames,
                existing_filenames_aggressive,
            ) = collect_all_attachments(zot, stats, refresh=True, read_only=True)
            stats['zotero_unique_filenames'] = len(existing_filenames)
            snapshot_dirty = False
            expected_path_index, expected_path_aggressive_index = build_expected_attachment_path_indexes(
                all_attachments,
                parent_items_by_key,
                collection_by_key,
            )
        publish_sync_status(
            stats,
            "running",
            i18n.t("sync.stage.stale_review_tags"),
            phase="stale_review_tags",
            stage_key="stage.stale_review_tags",
            phase_progress=build_phase_progress(
                "indeterminate",
                label=i18n.t("sync.progress.stale_review_tags"),
                label_key="progress.stale_review_tags",
            ),
        )
        try:
            refreshed_bibliographic_items = collect_all_bibliographic_items(
                zot,
                stats,
                refresh=snapshot_dirty,
                read_only=True,
            )
            snapshot_dirty = False
            before_tags_removed = stats['review_tags_removed']
            clear_stale_review_duplicate_tags(
                zot,
                refreshed_bibliographic_items,
                stats,
                mutate_items=False,
            )
            if stats['review_tags_removed'] != before_tags_removed:
                snapshot_dirty = True
        except Exception as exc:
            stats['errors'] += 1
            logging.warning("[TAG] Failed to clean up stale review tags: %s", exc)

        logging.info("[ZOT->DRIVE] Starting Zotero -> drive reconciliation for missing attachments.")
        publish_sync_status(
            stats,
            "running",
            i18n.t("sync.stage.materialize_zotero_to_drive"),
            phase="materialize_zotero_to_drive",
            stage_key="stage.materialize_zotero_to_drive",
            phase_progress=build_phase_progress(
                "indeterminate",
                label=i18n.t("sync.progress.materialize_zotero_to_drive"),
                label_key="progress.materialize_zotero_to_drive",
            ),
        )
        drive_paths = drive_scan.paths()
        if drive_scan.revision == pass1_drive_scan_revision:
            drive_name_index = drive_name_index_fast
            drive_aggressive_index = drive_aggressive_index_fast
            drive_path_index = drive_path_index_fast
            drive_path_aggressive_index = drive_path_aggressive_index_fast
        else:
            post_pass1_mutated = True
            (
                drive_name_index,
                drive_aggressive_index,
                drive_path_index,
                drive_path_aggressive_index,
            ) = build_drive_name_path_indexes(TARGET_FOLDER, drive_paths)
            latest_drive_indexes = (
                drive_name_index,
                drive_aggressive_index,
                drive_path_index,
                drive_path_aggressive_index,
            )
            latest_drive_revision = drive_scan.revision
            ambiguous_drive_names = find_ambiguous_drive_names(drive_paths, TARGET_FOLDER)
            stats['ambiguous_drive_names'] = len(ambiguous_drive_names)
        drive_hash_index_cache: dict | None = None

        def _get_lazy_drive_hash_index() -> dict:
            nonlocal drive_hash_index_cache
            if drive_hash_index_cache is None:
                drive_hash_index_cache = build_drive_hash_index(
                    TARGET_FOLDER,
                    drive_paths,
                    stats,
                    stat_lookup=drive_scan.stat_for,
                )
            return drive_hash_index_cache

        all_attachments, drive_deletes_applied, blocked_drive_delete_keys = reconcile_drive_deleted_pdfs(
            zot,
            all_attachments,
            parent_items_by_key,
            drive_name_index,
            drive_aggressive_index,
            drive_path_index,
            drive_path_aggressive_index,
            _get_lazy_drive_hash_index,
            stats,
            allow_bulk_delete=allow_bulk_drive_delete,
        )
        if drive_deletes_applied:
            snapshot_dirty = True
            post_pass1_mutated = True

        before_materialize_stats = (
            stats.get('downloaded_zotero', 0),
            stats.get('local_copies', 0),
            stats.get('materialized_drive', 0),
            stats.get('canonical_attachment_names', 0),
            stats.get('renamed_local', 0),
            stats.get('renamed_webdav', 0),
            stats.get('pruned_drive_duplicates', 0),
        )
        attachments_for_materialization = (
            [
                att for att in all_attachments
                if (att.get("key") or (att.get("data") or {}).get("key")) not in blocked_drive_delete_keys
            ]
            if blocked_drive_delete_keys
            else all_attachments
        )
        materialize_zotero_attachments_to_drive(
            zot,
            attachments_for_materialization,
            parent_items_by_key,
            collection_by_key,
            drive_name_index,
            drive_aggressive_index,
            drive_path_index,
            drive_path_aggressive_index,
            _get_lazy_drive_hash_index,
            key_to_path,
            stats,
            tie_conflicts,
        )
        after_materialize_stats = (
            stats.get('downloaded_zotero', 0),
            stats.get('local_copies', 0),
            stats.get('materialized_drive', 0),
            stats.get('canonical_attachment_names', 0),
            stats.get('renamed_local', 0),
            stats.get('renamed_webdav', 0),
            stats.get('pruned_drive_duplicates', 0),
        )
        if (
            after_materialize_stats[3] != before_materialize_stats[3]
            or after_materialize_stats[4] != before_materialize_stats[4]
        ):
            snapshot_dirty = True
        if after_materialize_stats != before_materialize_stats:
            post_pass1_mutated = True
        if post_pass1_mutated:
            publish_sync_status(
                stats,
                "running",
                i18n.t("sync.stage.reconcile_collections"),
                phase="reconcile_collections",
                stage_key="stage.reconcile_collections",
                phase_progress=build_phase_progress(
                    "indeterminate",
                    label=i18n.t("sync.progress.reconcile_collections"),
                    label_key="progress.reconcile_collections",
                ),
            )
            before_post_collection_updates = stats['drive_authoritative_collection_updates']
            updated_standalone_attachments = reconcile_drive_collection_paths(
                zot,
                all_attachments,
                parent_items_by_key,
                collection_by_key,
                collection_path_to_key,
                drive_name_index,
                drive_aggressive_index,
                key_to_path,
                stats,
                ambiguous_drive_names,
                collection_move_evidence,
                mutate_items=False,
            )
            if isinstance(updated_standalone_attachments, dict) and updated_standalone_attachments:
                all_attachments = _apply_standalone_attachment_updates(
                    all_attachments,
                    attachment_items_by_key,
                    updated_standalone_attachments,
                )
            if stats['drive_authoritative_collection_updates'] != before_post_collection_updates:
                snapshot_dirty = True
        publish_sync_status(
            stats,
            "running",
            i18n.t("sync.stage.prune_collections"),
            phase="prune_collections",
            stage_key="stage.prune_collections",
            phase_progress=build_phase_progress(
                "indeterminate",
                label=i18n.t("sync.progress.prune_collections"),
                label_key="progress.prune_collections",
            ),
        )
        collections = fetch_zotero_collections(zot, refresh=snapshot_dirty, read_only=True)
        if prune_superseded_collections(
            zot, collections, TARGET_FOLDER, collection_move_evidence, stats,
        ):
            snapshot_dirty = True
            collections = fetch_zotero_collections(zot, refresh=True, read_only=True)
            collection_by_key, collection_children, collection_path_to_key = build_collection_path_model(collections)
    except SyncAbortError:
        raise
    except Exception as e:
        logging.error(f"Error processing folder files: {e}")
        raise SyncAbortError(
            f"Error processing folder files: {e}",
            stage=i18n.t("sync.stage.process_folder_failed"),
            stage_key="stage.process_folder_failed",
        ) from e
    if web_cache_enabled():
        try:
            publish_sync_status(
                stats,
                "running",
                i18n.t("sync.stage.web_cache"),
                phase="web_cache",
                stage_key="stage.web_cache",
                phase_progress=build_phase_progress(
                    "indeterminate",
                    label=i18n.t("sync.progress.web_cache"),
                    label_key="progress.web_cache",
                ),
            )
            cache_attachments, _, _ = collect_all_attachments(
                zot,
                stats,
                refresh=snapshot_dirty,
                read_only=True,
                include_indexes=False,
            )
            snapshot_dirty = False
            cache_parents = build_item_by_key(
                collect_all_bibliographic_items(
                    zot,
                    stats,
                    refresh=False,
                    read_only=True,
                )
            )
            reconcile_zotero_web_cache(
                cache_attachments,
                cache_parents,
                stats,
            )
        except Exception as exc:
            stats["web_cache_errors"] += 1
            logging.error("[WEB-CACHE] Reconciliation interrupted: %s", exc)

    write_folder_ledger_if_clean(TARGET_FOLDER, collection_by_key, stats)
    final_drive_paths = drive_scan.paths()
    final_drive_indexes = (
        latest_drive_indexes
        if drive_scan.revision == latest_drive_revision
        else None
    )
    write_synced_pdf_ledger_if_clean(
        TARGET_FOLDER,
        all_attachments,
        parent_items_by_key,
        collection_by_key,
        final_drive_paths,
        key_to_path,
        stats,
        drive_indexes=final_drive_indexes,
        stat_lookup=drive_scan.stat_for,
    )
    if shutil.which("pdftotext"):
        publish_sync_status(
            stats,
            "running",
            i18n.t("sync.stage.ocr_shortcuts"),
            phase="ocr_shortcuts",
            stage_key="stage.ocr_shortcuts",
            phase_progress=build_phase_progress(
                "indeterminate",
                label=i18n.t("sync.progress.ocr_shortcuts"),
                label_key="progress.ocr_shortcuts",
            ),
        )
        sync_drive_no_ocr_shortcut_folder(
            TARGET_FOLDER,
            no_ocr_entries,
            all_attachments,
            parent_items_by_key,
            collection_by_key,
            final_drive_paths,
            stats,
            drive_indexes=final_drive_indexes,
        )

    # 5. Relatório final
    total_verificados = stats['processed'] or stats['folder_checked_pdfs']
    pct_adicionados = ((stats['added'] / total_verificados) * 100) if total_verificados > 0 else 0
    pct_ignorados = ((stats['skipped'] / total_verificados) * 100) if total_verificados > 0 else 0
    # Os eventos com código entram na contagem antes do relatório, da notificação e do código de saída.
    apply_run_events_to_stats(stats)
    pct_erros = ((stats['errors'] / total_verificados) * 100) if total_verificados > 0 else 0

    tie_summary = ""
    if tie_conflicts:
        tie_lines = ["", i18n.t("sync.summary.tie_conflicts", count=len(tie_conflicts))]
        for conflict in tie_conflicts:
            tie_lines.append(
                f"- key={conflict['key']} | drive='{conflict['drive_name']}' | zotero='{conflict['zotero_name']}'"
            )
        tie_summary = "\n".join(tie_lines)

    title_review_summary = ""
    title_review_items = stats.get('title_review_items') or []
    if title_review_items:
        tr_lines = [
            "",
            i18n.t("sync.summary.title_review_header", count=len(title_review_items), tag=REVIEW_TITLE_TAG),
        ]
        for entry in title_review_items:
            tr_lines.append(
                i18n.t(
                    "sync.summary.title_review_item",
                    parent_key=entry['parent_key'],
                    reason=entry['reason'],
                    title=entry['title'],
                    attachment_name=entry['attachment_name'],
                )
            )
        title_review_summary = "\n".join(tr_lines)

    events_summary = render_run_events_summary()
    empty_collections_removed = (
        stats['folder_sync_collection_deletes']
        + stats['merged_drive_renamed_collections']
        + stats['deleted_empty_duplicate_collections']
    )
    summary = "\n".join([
        "",
        "╔════════════════════════════════════════════════════════╗",
        f"║           {i18n.t('sync.summary.title'):<44} ║",
        "╚════════════════════════════════════════════════════════╝",
        "",
        i18n.t("sync.summary.folder", folder=TARGET_FOLDER),
        i18n.t("sync.summary.local_copy", folder=LOCAL_COPY_DIR),
        "",
        f"┌─── {i18n.t('sync.summary.section_collect')} ──────────────────────────────┐",
        f"│ {i18n.t('sync.summary.attachments_scanned')} {stats['zotero_attachments_scanned']}",
        f"│ {i18n.t('sync.summary.unique_filenames')} {stats['zotero_unique_filenames']}",
        f"│ {i18n.t('sync.summary.bib_scanned')} {stats['zotero_bibliographic_scanned']}",
        f"│ {i18n.t('sync.summary.bib_indexed')} {stats['zotero_bibliographic_indexed']}",
        "└──────────────────────────────────────────────────────┘",
        "",
        f"┌─── {i18n.t('sync.summary.section_results')} ───────────────────────┐",
        f"│ {i18n.t('sync.summary.total_pdfs')} {stats['folder_total_pdfs']}",
        f"│ {i18n.t('sync.summary.processed')} {total_verificados}",
        "│ ──────────────────────────────────────────────────── │",
        f"│ {i18n.t('sync.summary.added')} {stats['added']} ({pct_adicionados:.1f}%)",
        f"│ {i18n.t('sync.summary.attached_existing')} {stats['attached_to_existing_parent']}",
        f"│ {i18n.t('sync.summary.existing')} {stats['skipped']} ({pct_ignorados:.1f}%)",
        f"│ {i18n.t('sync.summary.local_copies')} {stats['local_copies']}",
        f"│ {i18n.t('sync.summary.errors')} {stats['errors']} ({pct_erros:.1f}%)",
        f"│ {i18n.t('sync.summary.recoverable_hash_skips')} {stats['recoverable_hash_skips']}",
        f"│ {i18n.t('sync.summary.hash_matches')} {stats['hash_matches']}",
        f"│ {i18n.t('sync.summary.updated_content')} {stats['updated_content']}",
        f"│ {i18n.t('sync.summary.renamed_webdav')} {stats['renamed_webdav']}",
        f"│ {i18n.t('sync.summary.renamed_local')} {stats['renamed_local']}",
        f"│ {i18n.t('sync.summary.canonical_names')} {stats['canonical_attachment_names']}",
        f"│ {i18n.t('sync.summary.normalized_standalone')} {stats['normalized_standalone_attachments']}",
        f"│ {i18n.t('sync.summary.preprocessed_copies')} {stats['preprocessed_drive_copy_variants']}",
        f"│ {i18n.t('sync.summary.blocked_copies')} {stats['blocked_drive_copy_variants']}",
        f"│ {i18n.t('sync.summary.desktop_recognition')} {stats['desktop_recognition_processed']}/{stats['desktop_recognition_requested']}",
        f"│ {i18n.t('sync.summary.fallback_parents')} {stats['desktop_parent_fallbacks']}",
        f"│ {i18n.t('sync.summary.vault_collection_dirs')} {stats['created_unified_vault_collection_dirs']}",
        f"│ {i18n.t('sync.summary.collections_from_drive')} {stats['created_zotero_collections_from_drive']}",
        f"│ {i18n.t('sync.summary.moved_to_collection')} {stats['moved_drive_files_to_collection']}",
        f"│ {i18n.t('sync.summary.collections_aligned')} {stats['drive_authoritative_collection_updates']}",
        f"│ {i18n.t('sync.summary.drive_renames')} {stats['folder_sync_drive_renames']}",
        f"│ {i18n.t('sync.summary.collection_renames')} {stats['folder_sync_collection_renames']}",
        f"│ {i18n.t('sync.summary.empty_collections_removed')} {empty_collections_removed}",
        f"│ {i18n.t('sync.summary.folder_conflicts')} {stats['folder_sync_conflicts']}",
        f"│ {i18n.t('sync.summary.pruned_duplicates')} {stats['pruned_drive_duplicates']}",
        f"│ {i18n.t('sync.summary.downloaded_zotero')} {stats['downloaded_zotero']}",
        f"│ {i18n.t('sync.summary.materialized_drive')} {stats['materialized_drive']}",
        f"│ {i18n.t('sync.summary.review_tags')} +{stats['review_tags_applied']} -{stats['review_tags_removed']}",
        f"│ {i18n.t('sync.summary.titles_manual_review')} {stats['title_review_needed']}",
        f"│ {i18n.t('sync.summary.title_review_tags')} +{stats['title_review_tags_applied']} -{stats['title_review_tags_removed']}",
        f"│ {i18n.t('sync.summary.no_ocr_pdfs')} {stats['no_ocr_pdfs']}",
        f"│ {i18n.t('sync.summary.no_ocr_tags')} +{stats['no_ocr_tags_applied']} -{stats['no_ocr_tags_removed']}",
        f"│ {i18n.t('sync.summary.no_ocr_shortcuts')} {stats['no_ocr_shortcuts_total']} (+{stats['no_ocr_shortcuts_created']} -{stats['no_ocr_shortcuts_removed']} err={stats['no_ocr_shortcuts_errors']})",
        f"│ {i18n.t('sync.summary.drive_deleted_trashed')} {stats['drive_deleted_trashed_zotero']}",
        f"│ {i18n.t('sync.summary.drive_deleted_blocked')} {stats['drive_deleted_blocked_safety_cap']}",
        f"│ {i18n.t('sync.summary.blocked_dup_risk')} {stats['blocked_duplicate_risk']}",
        f"│ {i18n.t('sync.summary.bib_dup_groups')} {stats['bibliographic_duplicate_groups']}",
        f"│ {i18n.t('sync.summary.auto_removed_dups')} {stats['auto_removed_bibliographic_duplicates']}",
        f"│ {i18n.t('sync.summary.merged_metadata')} {stats['merged_duplicate_metadata']}",
        f"│ {i18n.t('sync.summary.cleanup_skipped')} {stats['auto_duplicate_cleanup_skipped']}",
        f"│ {i18n.t('sync.summary.web_cache_selected')} {stats['web_cache_selected']}",
        f"│ {i18n.t('sync.summary.web_cache_bytes')} {stats['web_cache_selected_bytes']}",
        f"│ {i18n.t('sync.summary.web_cache_uploaded')} {stats['web_cache_uploaded']}",
        f"│ {i18n.t('sync.summary.web_cache_removed')} {stats['web_cache_removed']}",
        f"│ {i18n.t('sync.summary.web_cache_unavailable')} {stats['web_cache_skipped_unavailable']}",
        f"│ {i18n.t('sync.summary.web_cache_errors')} {stats['web_cache_errors']}",
        "└──────────────────────────────────────────────────────┘",
        f"{tie_summary}{title_review_summary}{events_summary}",
        "",
        i18n.t("sync.summary.done"),
        "",
    ])
    print(summary)
    return derive_sync_outcome(stats), summary


def is_zotero_desktop_process(cmdline: str) -> bool:
    """Retorna se a linha de comando pertence ao processo principal da janela Zotero."""
    normalized = cmdline.casefold()
    if "zotero" not in normalized or "zotero_sync" in normalized:
        return False
    if any(marker in normalized for marker in (
        "--headless",
        "-headless",
        "-contentproc",
        "-gpu-process",
        "-utility",
    )):
        return False
    return "zotero-bin" in normalized


def is_zotero_running() -> bool:
    """Detecta a janela principal do Zotero, ignorando serviços headless e filhos."""
    try:
        for pid in filter(str.isdigit, os.listdir("/proc")):
            try:
                cmdline = Path(f"/proc/{pid}/cmdline").read_bytes().replace(b"\0", b" ").decode("utf-8", "ignore")
            except OSError:
                continue
            if is_zotero_desktop_process(cmdline):
                return True
    except OSError:
        return False
    return False

def run_open_zotero_sync_loop(interval_seconds: int) -> None:
    """Sincroniza repetidamente enquanto o Zotero Desktop permanece aberto.

    Se outro sync (por exemplo o do timer) detém o lock, o ciclo é adiado e o laço segue: o
    watcher não pode morrer por causa de uma colisão. As notificações do primeiro ciclo só são
    consumidas quando um sync de fato rodou.
    """
    first = True
    while is_zotero_running():
        try:
            run_sync_mode(
                notification_policy={
                    "announce_start": first,
                    "progress": first,
                    "completion": first,
                }
            )
        except SyncLockBusy:
            logging.info("[WATCHER] Another sync is in progress; cycle delayed by %ds.", interval_seconds)
        except SystemExit as exc:
            # Um sync que termina com erros sai com código 1; isso não pode matar o watcher.
            log_event(
                "ZSW-SYS-003",
                "Sync exited with code %s; watcher will continue and retry in %ds.",
                exc.code, interval_seconds,
            )
        else:
            first = False
        if not is_zotero_running():
            return
        time.sleep(interval_seconds)


OPERATIONAL_CLI_COMMANDS = frozenset({
    None,
    'sync',
    'diagnose',
    'diagnostico',
    'remove-duplicates',
    'remove-duplicatas',
    'duplicates-report',
    'duplicatas-relatorio',
    'library-health',
    'biblioteca-relatorio',
    'setup-autostart',
    'obsidian-verify',
    'obsidian-export',
    'obsidian-apply',
    'obsidian-mirror',
    'obsidian-setup',
    'recover-orphans',
    'repair-titles',
    'reparar-titulos',
    'bootstrap',
    'watch-zotero',
})


def main(argv: list[str] | None = None) -> int:
    previous_lang = i18n.get_explicit_lang()
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    pre_lang = i18n.extract_lang_from_argv(raw_argv)
    if pre_lang is not None:
        i18n.set_lang(pre_lang)

    try:
        parser = build_cli_parser()
        args = parser.parse_args(argv)
        if getattr(args, 'lang', None):
            i18n.set_lang(args.lang)

        if args.command in OPERATIONAL_CLI_COMMANDS:
            configure_runtime_logging(enable_file_log=True)

        if args.command in (None, 'sync'):
            run_sync_mode(
                allow_bulk_drive_delete=bool(getattr(args, 'confirm_bulk_drive_delete', False))
            )
            return 0
        if args.command in ('diagnose', 'diagnostico'):
            run_diagnostic_mode()
            return
        if args.command == 'plugin-ping':
            return run_plugin_ping_mode()
        if args.command in ('remove-duplicates', 'remove-duplicatas'):
            if args.executar:
                logging.warning(i18n.t('cli.warning.executar_deprecated'))
            execute = bool(args.apply or args.executar)
            return run_duplicate_cleanup_mode(execute=execute)
        if args.command in ('duplicates-report', 'duplicatas-relatorio'):
            run_duplicates_report_mode()
            return 0
        if args.command in ('library-health', 'biblioteca-relatorio'):
            run_library_health_mode()
            return 0
        if args.command in ('explain', 'explicar'):
            run_explain_mode(args.code)
            return 0
        if args.command in ('events', 'eventos'):
            run_events_mode(args.code, args.run, args.days, args.limit)
            return 0
        if args.command == 'setup-autostart':
            rc = run_setup_autostart_mode(dry_run=args.dry_run)
            if rc:
                raise SystemExit(rc)
            return 0
        if args.command == 'build-xpi':
            return run_build_xpi_mode()
        if args.command == 'obsidian-verify':
            run_obsidian_verify_mode(args)
            return
        if args.command == 'obsidian-export':
            run_obsidian_export_mode(args)
            return
        if args.command == 'obsidian-apply':
            run_obsidian_apply_mode(args)
            return
        if args.command == 'obsidian-mirror':
            run_obsidian_mirror_mode(args)
            return
        if args.command == 'obsidian-setup':
            run_obsidian_setup_mode(args)
            return
        if args.command == 'recover-orphans':
            run_recover_orphans_mode(dry_run=resolve_cli_dry_run(args))
            return
        if args.command in ('repair-titles', 'reparar-titulos'):
            return run_repair_titles_mode(dry_run=resolve_cli_dry_run(args))
        if args.command == 'bootstrap':
            return run_bootstrap(reconfigure=getattr(args, 'reconfigure', False))
        if args.command == 'watch-zotero':
            run_zotero_open_watch()
            return
        parser.error(i18n.t('cli.unsupported_command', command=args.command))
    finally:
        i18n.set_lang(previous_lang)


def run_repair_titles_mode(dry_run: bool = True) -> int:
    """Detecta e repara retroativamente títulos institucionais/colofões, vazios ou iguais ao autor na biblioteca Zotero."""
    load_config()
    try:
        check_environment_requirements(require_target=False)
    except RuntimeError as exc:
        print(f"❌ {exc}")
        return 1

    zot = connect_zotero_client(require_target=False)
    stats: dict = {}
    all_attachments, _, _ = collect_all_attachments(zot, stats, read_only=True, include_indexes=False)
    bibliographic_items = collect_all_bibliographic_items(
        zot,
        stats,
        read_only=True,
        include_untitled=True,
    )
    parent_items_by_key = build_item_by_key(bibliographic_items)

    _, dismissed_title_keys, _ = reconcile_title_review_dismissals(
        parent_items_by_key,
        load_title_review_state(),
    )
    pdf_title_cache = load_pdf_title_cache()
    planned = repair_institutional_parent_titles(
        zot,
        all_attachments,
        parent_items_by_key,
        stats,
        apply=not dry_run,
        include_pdf_fallback=True,
        dismissed_parent_keys=dismissed_title_keys,
        pdf_title_cache=pdf_title_cache,
    )
    catalog_card_cache = load_catalog_card_cache()
    catalog_enrichments = enrich_fallback_parents_from_catalog_card(
        zot,
        all_attachments,
        parent_items_by_key,
        stats,
        apply=not dry_run,
        dismissed_parent_keys=dismissed_title_keys,
        catalog_cache=catalog_card_cache,
    )
    manual_reviews = sync_title_review_tags(
        zot,
        all_attachments,
        parent_items_by_key,
        stats,
        repaired_parent_keys={entry["parent_key"] for entry in planned} | {entry["parent_key"] for entry in catalog_enrichments},
        apply=not dry_run,
    )

    write_failures = list(stats.get("repair_write_failure_items") or [])
    write_failure_count = max(int(stats.get("repair_write_failures", 0) or 0), len(write_failures))
    has_write_failures = (not dry_run) and (write_failure_count > 0)

    if not planned and not catalog_enrichments and not manual_reviews and not has_write_failures:
        print(i18n.t("repair.none_found"))
        return 0

    mode_label = i18n.t("repair.mode_dry_run") if dry_run else i18n.t("repair.mode_apply")
    if planned:
        print(i18n.tn("repair.planned_header_one", "repair.planned_header_many", len(planned), mode=mode_label))
        for entry in planned:
            print(
                f"  - {entry['parent_key']} ({entry['source']}): "
                f"'{entry['old_title']}' -> '{entry['new_title']}'"
            )
    if catalog_enrichments:
        print(
            i18n.tn(
                "repair.catalog_header_one",
                "repair.catalog_header_many",
                len(catalog_enrichments),
                mode=mode_label,
            )
        )
        for entry in catalog_enrichments:
            meta = entry.get("metadata") or {}
            details = []
            if meta.get("creators"):
                details.append("creators=" + str(len(meta["creators"])))
            for f in ("publisher", "university", "place", "date", "ISBN", "ISSN", "issue", "edition", "numPages", "pages"):
                if meta.get(f):
                    details.append(f"{f}={meta[f]}")
            detail_str = ", ".join(details)
            print(
                f"  - {entry['parent_key']} ({entry['source']} -> {entry['itemType']}): "
                f"'{entry['old_title']}' -> '{entry['new_title']}' [{detail_str}]"
            )
    if manual_reviews:
        print(
            i18n.tn(
                "repair.manual_header_one",
                "repair.manual_header_many",
                len(manual_reviews),
                mode=mode_label,
                tag=REVIEW_TITLE_TAG,
            )
        )
        for entry in manual_reviews:
            print(
                i18n.t(
                    "repair.manual_item",
                    parent_key=entry['parent_key'],
                    reason=entry['reason'],
                    title=entry['title'],
                    attachment_name=entry['attachment_name'],
                )
            )
    if has_write_failures:
        print(
            i18n.tn(
                "repair.failed_header_one",
                "repair.failed_header_many",
                write_failure_count,
                mode=mode_label,
            )
        )
        for failure in write_failures:
            print(
                i18n.t(
                    "repair.failed_item",
                    item_key=failure.get("item_key", "?"),
                    stage=_localize_repair_failure_stage(str(failure.get("stage") or "")),
                    error=failure.get("error", ""),
                )
            )
        succeeded_writes = (
            len(planned)
            + len(catalog_enrichments)
            + int(stats.get("title_review_tags_applied", 0) or 0)
            + int(stats.get("title_review_tags_removed", 0) or 0)
        )
        if succeeded_writes > 0:
            print(
                i18n.t(
                    "repair.partial_failure_done",
                    succeeded_part=i18n.tn(
                        "repair.partial_failure_succeeded_one",
                        "repair.partial_failure_succeeded_many",
                        succeeded_writes,
                    ),
                    failed_part=i18n.tn(
                        "repair.partial_failure_failed_one",
                        "repair.partial_failure_failed_many",
                        write_failure_count,
                    ),
                )
            )
        else:
            print(
                i18n.tn(
                    "repair.all_failed_done_one",
                    "repair.all_failed_done_many",
                    write_failure_count,
                )
            )
        print(i18n.t("repair.recovery_hint"))
        return 1
    if dry_run:
        print(i18n.t("repair.dry_run_done"))
    else:
        print(i18n.t("repair.applied_done"))
    return 0


def run_zotero_open_watch() -> None:
    """Serviço residente que dispara o sync assim que o Zotero é aberto."""
    logging.info("[WATCHER] Zotero launch watcher started.")
    poll_seconds = get_env_int("ZOTERO_OPEN_WATCH_POLL_SECONDS", 5)
    was_running = False
    
    while True:
        is_running = is_zotero_running()
        
        if is_running and not was_running:
            logging.info("[WATCHER] Zotero launch detected. Starting sync loop.")
            try:
                run_open_zotero_sync_loop(
                    get_env_int("ZOTERO_SYNC_INTERVAL_SECONDS", 300)
                )
            except Exception as exc:
                logging.error("[WATCHER] Sync loop failed: %s", exc, exc_info=True)
        was_running = is_running
        time.sleep(poll_seconds)


if __name__ == "__main__":
    try:
        rc = main()
        if isinstance(rc, int) and rc != 0:
            sys.exit(rc)
    except SystemExit:
        raise
    except Exception as exc:
        logging.error("Unhandled fatal error: %s", exc, exc_info=True)
        sys.exit(2)
