"""
Offline Cache Module (v3.0)
Stores CTFd challenge data locally in a SQLite database for offline access
with explicit transaction boundaries, filesystem safety checks, event identity
tracking, freshness/team-state semantics, and finite resource limits.
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import sqlite3
import stat
import tempfile
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, List, Optional, Set, Tuple

from ctfshitcli.exceptions import (
    CacheCorruptError as CacheCorruptError,
)
from ctfshitcli.exceptions import (
    CacheIdentityMismatchError as CacheIdentityMismatchError,
)
from ctfshitcli.exceptions import (
    CacheLockedError as CacheLockedError,
)
from ctfshitcli.exceptions import (
    CacheResourceLimitError as CacheResourceLimitError,
)
from ctfshitcli.exceptions import (
    CacheValidationError as CacheValidationError,
)
from ctfshitcli.exceptions import (
    OfflineCacheError as OfflineCacheError,
)
from ctfshitcli.security import parse_http_origin

logger = logging.getLogger(__name__)

CACHE_DB_FILENAME = "ctf_cache.db"
CACHE_SCHEMA_VERSION = "1"
_REQUIRED_CHALLENGE_COLUMNS = frozenset(
    {
        "id",
        "name",
        "category",
        "value",
        "description",
        "files_json",
        "solved_by_me",
        "solved_by_team",
        "synced_at",
    }
)

_CREATE_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS challenges (
    id             INTEGER PRIMARY KEY,
    name           TEXT    NOT NULL,
    category       TEXT    NOT NULL DEFAULT '',
    value          INTEGER NOT NULL DEFAULT 0,
    description    TEXT,
    files_json     TEXT    NOT NULL DEFAULT '[]',
    solved_by_me   INTEGER NOT NULL DEFAULT 0,
    solved_by_team INTEGER NOT NULL DEFAULT 0,
    synced_at      TEXT    NOT NULL
);
"""

_CREATE_META_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS cache_meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""

_UPSERT_SQL = """
INSERT INTO challenges
    (id, name, category, value, description, files_json,
     solved_by_me, solved_by_team, synced_at)
VALUES
    (?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(id) DO UPDATE SET
    name           = excluded.name,
    category       = excluded.category,
    value          = excluded.value,
    description    = excluded.description,
    files_json     = excluded.files_json,
    solved_by_me   = excluded.solved_by_me,
    solved_by_team = excluded.solved_by_team,
    synced_at      = excluded.synced_at;
"""

_UPSERT_PRESERVE_TEAM_SQL = """
INSERT INTO challenges
    (id, name, category, value, description, files_json,
     solved_by_me, solved_by_team, synced_at)
VALUES
    (?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(id) DO UPDATE SET
    name           = excluded.name,
    category       = excluded.category,
    value          = excluded.value,
    description    = excluded.description,
    files_json     = excluded.files_json,
    solved_by_me   = excluded.solved_by_me,
    synced_at      = excluded.synced_at;
"""


# OfflineCacheError and subclasses are re-exported from ctfshitcli.exceptions


@dataclass(frozen=True)
class CacheLimits:
    """Finite resource boundaries enforced by OfflineCache."""

    max_challenges_per_sync: int = 5_000
    max_cached_challenges: int = 10_000
    max_name_bytes: int = 4 * 1024
    max_category_bytes: int = 1 * 1024
    max_description_bytes: int = 256 * 1024
    max_files_per_challenge: int = 200
    max_file_entry_bytes: int = 4 * 1024
    max_files_json_bytes: int = 64 * 1024
    max_sync_aggregate_bytes: int = 20 * 1024 * 1024
    max_result_rows: int = 5_000
    max_result_bytes: int = 20 * 1024 * 1024
    max_db_storage_bytes: int = 64 * 1024 * 1024
    busy_timeout_ms: int = 5_000
    max_query_steps: int = 1_000_000
    stale_after_seconds: int = 3_600

    def __post_init__(self) -> None:
        for name in (
            "max_challenges_per_sync",
            "max_cached_challenges",
            "max_name_bytes",
            "max_category_bytes",
            "max_description_bytes",
            "max_files_per_challenge",
            "max_file_entry_bytes",
            "max_files_json_bytes",
            "max_sync_aggregate_bytes",
            "max_result_rows",
            "max_result_bytes",
            "max_db_storage_bytes",
            "busy_timeout_ms",
            "max_query_steps",
            "stale_after_seconds",
        ):
            val = getattr(self, name)
            if isinstance(val, bool) or not isinstance(val, int) or val <= 0:
                raise ValueError(f"{name} must be a positive integer, got {val!r}")


@dataclass(frozen=True)
class CacheMetadata:
    """Normalized metadata describing cache provenance, freshness, and team-solve state."""

    event_origin: Optional[str]
    event_name: Optional[str]
    last_sync_at: Optional[str]
    snapshot_mode: str  # "full" | "upsert" | "legacy"
    team_state: str     # "available" | "unavailable" | "retained_stale" | "legacy"
    team_synced_at: Optional[str]
    is_legacy: bool
    is_stale: bool
    row_count: int
    schema_version: Optional[str] = None


@dataclass(frozen=True)
class CacheInspection:
    """Non-destructive inspection result for an offline cache."""

    status: str  # "ok" | "missing" | "empty" | "corrupt" | "invalid_schema" | "locked" | "oversized" | "identity_mismatch" | "unsafe_path"
    error: Optional[str]
    metadata: Optional[CacheMetadata]


def canonical_event_origin(ctf_url: str) -> str:
    """Compute canonical non-secret event origin `scheme://host:port`."""
    origin = parse_http_origin(ctf_url)
    return f"{origin.scheme}://{origin.host}:{origin.port}"


def _is_locked_error(exc: BaseException) -> bool:
    msg = str(exc).lower()
    return "locked" in msg or "busy" in msg


def _is_corrupt_error(exc: BaseException) -> bool:
    msg = str(exc).lower()
    return any(
        tok in msg
        for tok in (
            "not a database",
            "malformed",
            "corrupt",
            "file is encrypted",
            "disk image",
            "could not decode to utf-8",
        )
    )


def _sidecar_paths(db_path: Path) -> Tuple[Path, ...]:
    base = str(db_path)
    return (
        db_path,
        Path(f"{base}-wal"),
        Path(f"{base}-shm"),
        Path(f"{base}-journal"),
    )


def _measure_cache_storage_bytes(db_path: Path) -> int:
    """Return total on-disk bytes across the SQLite DB and any active sidecar files."""
    total = 0
    for target in _sidecar_paths(db_path):
        try:
            st = os.lstat(target)
        except FileNotFoundError:
            continue
        if stat.S_ISREG(st.st_mode):
            total += st.st_size
    return total


def _validate_cache_paths(db_path: Path, max_storage_bytes: int) -> None:
    """Validate regular-file, non-symlink/hardlink, ownership, and storage size for DB & sidecars."""
    parent = db_path.parent
    if os.path.lexists(parent):
        st_parent = os.lstat(parent)
        if stat.S_ISLNK(st_parent.st_mode) or not stat.S_ISDIR(st_parent.st_mode):
            raise CacheValidationError(f"Unsafe cache parent directory: {parent}", reason="unsafe_path")

    euid = os.geteuid() if hasattr(os, "geteuid") else None
    total_bytes = 0

    for target in _sidecar_paths(db_path):
        if not os.path.lexists(target):
            continue
        st = os.lstat(target)
        if stat.S_ISLNK(st.st_mode):
            raise CacheValidationError(f"Refusing symlink cache file: {target}", reason="unsafe_path")
        if not stat.S_ISREG(st.st_mode):
            raise CacheValidationError(f"Refusing non-regular cache file: {target}", reason="unsafe_path")
        if st.st_nlink > 1:
            raise CacheValidationError(f"Refusing hardlinked cache file: {target}", reason="unsafe_path")
        if euid is not None and st.st_uid != euid:
            raise CacheValidationError(f"Refusing unowned cache file: {target}", reason="unsafe_path")
        total_bytes += st.st_size
        if total_bytes > max_storage_bytes:
            raise CacheResourceLimitError(
                f"Cache database storage ({total_bytes} bytes) exceeds limit ({max_storage_bytes} bytes)."
            )


def _parse_iso_timestamp(value: Any) -> Optional[datetime]:
    if not isinstance(value, str) or not value.strip():
        return None
    raw = value.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(raw)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def _validate_positive_int(value: Any, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise CacheValidationError(f"{field_name} must be a positive integer, got {value!r}", reason="invalid_data")
    return value


def _validate_non_negative_int(value: Any, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise CacheValidationError(f"{field_name} must be a non-negative integer, got {value!r}", reason="invalid_data")
    return value


def _validate_text_field_len(
    value: Any,
    field_name: str,
    max_bytes: int,
    *,
    allow_none: bool = False,
) -> Tuple[str, int]:
    if value is None:
        if allow_none:
            return "", 0
        raise CacheValidationError(f"{field_name} must be a string, got None", reason="invalid_data")
    if not isinstance(value, str):
        raise CacheValidationError(
            f"{field_name} must be a string, got {type(value).__name__}",
            reason="invalid_data",
        )
    if value.isascii():
        encoded_len = len(value)
    else:
        try:
            encoded_len = len(value.encode("utf-8"))
        except UnicodeEncodeError as exc:
            raise CacheValidationError(
                f"{field_name} contains invalid Unicode.",
                reason="invalid_data",
            ) from exc
    if encoded_len > max_bytes:
        raise CacheResourceLimitError(
            f"Challenge field '{field_name}' exceeds limit ({encoded_len} > {max_bytes} bytes)."
        )
    return value, encoded_len


def _validate_text_field(value: Any, field_name: str, max_bytes: int, *, allow_none: bool = False) -> str:
    text, _ = _validate_text_field_len(value, field_name, max_bytes, allow_none=allow_none)
    return text


class OfflineCache:
    """
    SQLite-backed offline cache for CTFd challenge data.

    Uses explicit transactions (`isolation_level=None`, `BEGIN IMMEDIATE` / `COMMIT` / `ROLLBACK`),
    read-only SQLite URI mode for offline reads, and bounded input/output budgets.
    """

    def __init__(
        self,
        workspace_root: Path,
        *,
        read_only: bool = False,
        limits: Optional[CacheLimits] = None,
        expected_origin: Optional[str] = None,
    ):
        self.workspace_root = Path(workspace_root)
        self.db_path = self.workspace_root / CACHE_DB_FILENAME
        self.read_only = read_only
        self.limits = limits or CacheLimits()
        self.expected_origin = expected_origin
        self._conn: Optional[sqlite3.Connection] = None
        self._temp_snapshot_dir: Optional[Any] = None
        self._snapshot_stat: Optional[Tuple[int, int, int, int]] = None

    # ── Context Manager ───────────────────────────────────────────────────────

    def __enter__(self) -> "OfflineCache":
        self.open()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()

    # ── Lifecycle ─────────────────────────────────────────────────────────────

    def open(self) -> None:
        """Open the SQLite database safely, validating paths, schema, and event identity."""
        if self._conn is not None:
            return

        existed_before = os.path.lexists(self.db_path)
        _validate_cache_paths(self.db_path, self.limits.max_db_storage_bytes)

        if self.read_only and not existed_before:
            raise FileNotFoundError(f"Offline cache database not found: {self.db_path}")

        created_by_us = False
        created_inode: Optional[Tuple[int, int]] = None
        schema_committed = False
        conn: Optional[sqlite3.Connection] = None
        try:
            if self.read_only:
                conn = self._try_open_wal_snapshot_ro()
                if conn is not None:
                    conn.row_factory = sqlite3.Row
                    conn.execute(f"PRAGMA busy_timeout = {self.limits.busy_timeout_ms};")
                    conn.execute("PRAGMA query_only = ON;")
                    self._validate_existing_schema(conn)
                else:
                    uri = f"{self.db_path.resolve().as_uri()}?mode=ro"
                    conn = sqlite3.connect(uri, uri=True, isolation_level=None)
                    conn.row_factory = sqlite3.Row
                    conn.execute(f"PRAGMA busy_timeout = {self.limits.busy_timeout_ms};")
                    try:
                        conn.execute("PRAGMA query_only = ON;")
                        self._validate_existing_schema(conn)
                    except sqlite3.OperationalError as ro_exc:
                        ro_msg = str(ro_exc).lower()
                        if "readonly" not in ro_msg and "unable to open" not in ro_msg:
                            raise
                        try:
                            conn.close()
                        except sqlite3.Error:
                            pass
                        conn = None
                        wal_path = Path(f"{self.db_path}-wal")
                        journal_path = Path(f"{self.db_path}-journal")
                        if (os.path.lexists(wal_path) and os.lstat(wal_path).st_size > 0) or (
                            os.path.lexists(journal_path) and os.lstat(journal_path).st_size > 0
                        ):
                            raise CacheLockedError(
                                "Offline cache has uncheckpointed WAL or rollback journal data in a "
                                "read-only directory and cannot be safely opened without write permission."
                            ) from ro_exc
                        immutable_uri = f"{self.db_path.resolve().as_uri()}?mode=ro&immutable=1"
                        conn = sqlite3.connect(immutable_uri, uri=True, isolation_level=None)
                        conn.row_factory = sqlite3.Row
                        conn.execute(f"PRAGMA busy_timeout = {self.limits.busy_timeout_ms};")
                        conn.execute("PRAGMA query_only = ON;")
                        self._validate_existing_schema(conn)
            else:
                if not existed_before:
                    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
                    try:
                        fd = os.open(
                            self.db_path,
                            os.O_CREAT | os.O_EXCL | os.O_WRONLY | o_nofollow,
                            0o600,
                        )
                    except FileExistsError:
                        existed_before = True
                    else:
                        try:
                            st_created = os.fstat(fd)
                            created_inode = (st_created.st_dev, st_created.st_ino)
                            created_by_us = True
                        finally:
                            os.close(fd)
                conn = sqlite3.connect(self.db_path, isolation_level=None)
                if created_by_us and os.name == "posix":
                    try:
                        os.chmod(self.db_path, 0o600)
                    except OSError:
                        pass

                conn.row_factory = sqlite3.Row
                conn.execute(f"PRAGMA busy_timeout = {self.limits.busy_timeout_ms};")
                conn.execute("PRAGMA journal_mode=WAL;")
                if existed_before:
                    self._validate_existing_schema(conn)
                conn.execute("BEGIN IMMEDIATE;")
                try:
                    conn.execute(_CREATE_TABLE_SQL)
                    conn.execute(_CREATE_META_TABLE_SQL)
                    conn.execute("COMMIT;")
                    schema_committed = True
                except Exception:
                    if conn.in_transaction:
                        conn.execute("ROLLBACK;")
                    raise

            self._conn = conn
            if self.expected_origin:
                self._verify_origin_in_snapshot(self._read_meta_dict(conn))

            logger.debug("Offline cache opened (%s): %s", "ro" if self.read_only else "rw", self.db_path)
        except Exception as exc:
            if conn is not None:
                try:
                    if conn.in_transaction:
                        conn.execute("ROLLBACK;")
                except sqlite3.Error:
                    pass
                try:
                    conn.close()
                except sqlite3.Error:
                    pass
            self._conn = None
            if created_by_us and not schema_committed and created_inode is not None:
                try:
                    st_now = os.lstat(self.db_path)
                    if (
                        stat.S_ISREG(st_now.st_mode)
                        and (st_now.st_dev, st_now.st_ino) == created_inode
                        and st_now.st_size == 0
                    ):
                        self.db_path.unlink()
                except OSError:
                    pass
            if self._temp_snapshot_dir is not None:
                try:
                    self._temp_snapshot_dir.cleanup()
                except OSError:
                    pass
                finally:
                    self._temp_snapshot_dir = None
            if isinstance(exc, OfflineCacheError):
                raise
            if isinstance(exc, sqlite3.OperationalError) and _is_locked_error(exc):
                raise CacheLockedError(f"Offline cache is locked: {exc}") from exc
            if isinstance(exc, sqlite3.DatabaseError) and _is_corrupt_error(exc):
                raise CacheCorruptError(f"Offline cache database is corrupt: {exc}") from exc
            raise

    def _try_open_wal_snapshot_ro(self) -> Optional[sqlite3.Connection]:
        """Avoid creating -wal/-shm sidecars in writable workspaces when DB is WAL-headered with no active sidecars."""
        sidecars = (
            Path(f"{self.db_path}-wal"),
            Path(f"{self.db_path}-shm"),
            Path(f"{self.db_path}-journal"),
        )
        if any(os.path.lexists(p) for p in sidecars):
            return None
        o_nofollow = getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(self.db_path, os.O_RDONLY | o_nofollow)
        except OSError:
            return None
        temp_dir: Optional[Any] = None
        locked = False
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_size < 20 or st.st_size > self.limits.max_db_storage_bytes:
                return None
            header = os.pread(fd, 20, 0) if hasattr(os, "pread") else os.read(fd, 20)
            if len(header) < 20 or header[18:20] != b"\x02\x02":
                return None
            try:
                import fcntl

                fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
                locked = True
            except ImportError:
                pass
            except OSError:
                return None
            if any(os.path.lexists(p) for p in sidecars):
                return None
            os.lseek(fd, 0, os.SEEK_SET)
            temp_dir = tempfile.TemporaryDirectory(prefix="ctf_cache_ro_")
            os.chmod(temp_dir.name, 0o700)
            snap_path = Path(temp_dir.name) / CACHE_DB_FILENAME
            dst_fd = os.open(snap_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            try:
                dst_f = os.fdopen(dst_fd, "wb")
            except Exception:
                os.close(dst_fd)
                raise
            with dst_f, os.fdopen(os.dup(fd), "rb") as src_f:
                shutil.copyfileobj(src_f, dst_f, 65536)
            st_after = os.fstat(fd)
            if any(os.path.lexists(p) for p in sidecars) or (
                st_after.st_dev,
                st_after.st_ino,
                st_after.st_size,
                st_after.st_mtime_ns,
            ) != (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns):
                return None
            snap_uri = f"{snap_path.resolve().as_uri()}?mode=ro&immutable=1"
            conn = sqlite3.connect(snap_uri, uri=True, isolation_level=None)
            self._temp_snapshot_dir = temp_dir
            self._snapshot_stat = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns)
            temp_dir = None
            return conn
        except Exception:
            return None
        finally:
            if temp_dir is not None:
                try:
                    temp_dir.cleanup()
                except OSError:
                    pass
            if locked:
                try:
                    import fcntl

                    fcntl.flock(fd, fcntl.LOCK_UN)
                except OSError:
                    pass
            try:
                os.close(fd)
            except OSError:
                pass

    def close(self) -> None:
        """Roll back any uncommitted transaction and close the database connection."""
        try:
            if self._conn is not None:
                try:
                    if self._conn.in_transaction:
                        self._conn.execute("ROLLBACK;")
                except sqlite3.Error:
                    pass
                finally:
                    try:
                        self._conn.close()
                    finally:
                        self._conn = None
                logger.debug("Offline cache closed")
        finally:
            self._snapshot_stat = None
            if self._temp_snapshot_dir is not None:
                try:
                    self._temp_snapshot_dir.cleanup()
                except OSError:
                    pass
                finally:
                    self._temp_snapshot_dir = None

    def _refresh_snapshot_if_stale(self) -> None:
        """Reload a read-only WAL snapshot if the underlying DB file or sidecars changed."""
        if self._temp_snapshot_dir is None or self._snapshot_stat is None:
            return
        sidecars = (
            Path(f"{self.db_path}-wal"),
            Path(f"{self.db_path}-shm"),
            Path(f"{self.db_path}-journal"),
        )
        try:
            st_now = os.lstat(self.db_path)
            cur_stat = (st_now.st_dev, st_now.st_ino, st_now.st_size, st_now.st_mtime_ns)
        except OSError:
            cur_stat = None
        if cur_stat == self._snapshot_stat and not any(os.path.lexists(p) for p in sidecars):
            return
        old_conn = self._conn
        self._conn = None
        if old_conn is not None:
            try:
                old_conn.close()
            except sqlite3.Error:
                pass
        if self._temp_snapshot_dir is not None:
            try:
                self._temp_snapshot_dir.cleanup()
            except OSError:
                pass
            finally:
                self._temp_snapshot_dir = None
        self._snapshot_stat = None
        self.open()

    def _require_open(self) -> sqlite3.Connection:
        if self._conn is None:
            raise RuntimeError("Cache is not open. Use as context manager.")
        self._refresh_snapshot_if_stale()
        assert self._conn is not None
        return self._conn

    def _validate_existing_schema(self, conn: sqlite3.Connection) -> None:
        tables = {
            row["name"]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table';"
            ).fetchall()
        }
        if "challenges" not in tables:
            raise CacheCorruptError(
                "Invalid offline cache schema: missing 'challenges' table.",
                reason="invalid_schema",
            )
        cols = {
            row["name"]
            for row in conn.execute("PRAGMA table_info(challenges);").fetchall()
        }
        missing = _REQUIRED_CHALLENGE_COLUMNS - cols
        if missing:
            raise CacheCorruptError(
                f"Invalid offline cache schema: missing columns {sorted(missing)}.",
                reason="invalid_schema",
            )

    def _has_meta_table(self, conn: sqlite3.Connection) -> bool:
        row = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'cache_meta';"
        ).fetchone()
        return row is not None

    def _read_meta_dict(self, conn: sqlite3.Connection) -> Dict[str, str]:
        if not self._has_meta_table(conn):
            return {}
        rows = conn.execute("SELECT key, value FROM cache_meta;").fetchall()
        return {str(r["key"]): str(r["value"]) for r in rows}

    def _set_meta_values(self, conn: sqlite3.Connection, values: Dict[str, Optional[str]]) -> None:
        for key, val in values.items():
            if val is None:
                conn.execute("DELETE FROM cache_meta WHERE key = ?;", (key,))
            else:
                conn.execute(
                    "INSERT INTO cache_meta (key, value) VALUES (?, ?) "
                    "ON CONFLICT(key) DO UPDATE SET value = excluded.value;",
                    (key, str(val)),
                )

    # ── Write ─────────────────────────────────────────────────────────────────

    def _prepare_rows(
        self,
        challenges: Iterable[Dict[str, Any]],
        solved_team_ids: Optional[Set[int]],
        now_iso: str,
        *,
        strict: bool,
    ) -> Tuple[List[Tuple[int, str, str, int, str, str, int, int, str]], int]:
        if not isinstance(challenges, Iterable) or isinstance(challenges, (str, bytes, dict)):
            raise CacheValidationError("challenges must be an iterable of challenge dicts.")

        validated_team_ids: Optional[Set[int]] = None
        if solved_team_ids is not None:
            if not isinstance(solved_team_ids, (set, frozenset, list, tuple)):
                raise CacheValidationError("solved_team_ids must be a set of positive integers or None.")
            validated_team_ids = {
                _validate_positive_int(tid, "solved_team_id") for tid in solved_team_ids
            }

        rows: List[Tuple[int, str, str, int, str, str, int, int, str]] = []
        seen_ids: Set[int] = set()
        aggregate_bytes = 0

        for ch in challenges:
            if not isinstance(ch, dict):
                raise CacheValidationError(f"Expected challenge dict, got {type(ch).__name__}.")

            raw_id = ch.get("id")
            if raw_id is None and not strict:
                continue
            cid = _validate_positive_int(raw_id, "challenge.id")
            if cid in seen_ids:
                raise CacheValidationError(f"Duplicate challenge ID in synchronization payload: {cid}")
            seen_ids.add(cid)

            if len(rows) >= self.limits.max_challenges_per_sync:
                raise CacheResourceLimitError(
                    f"Synchronization exceeds maximum challenge limit ({self.limits.max_challenges_per_sync})."
                )

            name, name_bytes = _validate_text_field_len(ch.get("name", ""), "name", self.limits.max_name_bytes)
            category, cat_bytes = _validate_text_field_len(
                ch.get("category", ""), "category", self.limits.max_category_bytes
            )
            raw_value = ch.get("value", 0)
            value = _validate_non_negative_int(0 if raw_value is None else raw_value, "value")
            description, desc_bytes = _validate_text_field_len(
                ch.get("description"),
                "description",
                self.limits.max_description_bytes,
                allow_none=True,
            )

            raw_files = ch.get("files", [])
            if raw_files is None:
                raw_files = []
            if not isinstance(raw_files, list):
                raise CacheValidationError(f"Challenge #{cid} 'files' must be a list of strings.")
            if len(raw_files) > self.limits.max_files_per_challenge:
                raise CacheResourceLimitError(
                    f"Challenge #{cid} exceeds attachment count limit ({self.limits.max_files_per_challenge})."
                )
            if not raw_files:
                files_json = "[]"
                files_json_bytes = 2
            else:
                files_list: List[str] = []
                for entry in raw_files:
                    entry_str, _ = _validate_text_field_len(entry, "files[]", self.limits.max_file_entry_bytes)
                    files_list.append(entry_str)
                files_json = json.dumps(files_list, ensure_ascii=True)
                files_json_bytes = len(files_json)
            if files_json_bytes > self.limits.max_files_json_bytes:
                raise CacheResourceLimitError(
                    f"Challenge #{cid} serialized files_json exceeds {self.limits.max_files_json_bytes} bytes."
                )

            solved_raw = ch.get("solved_by_me", False)
            if not isinstance(solved_raw, bool):
                raise CacheValidationError(
                    f"Challenge #{cid} 'solved_by_me' must be a boolean, got {solved_raw!r}"
                )

            aggregate_bytes += name_bytes + cat_bytes + desc_bytes + files_json_bytes + 64
            if aggregate_bytes > self.limits.max_sync_aggregate_bytes:
                raise CacheResourceLimitError(
                    f"Synchronization payload exceeds aggregate byte limit ({self.limits.max_sync_aggregate_bytes} bytes)."
                )

            team_solved_int = int(cid in validated_team_ids) if validated_team_ids is not None else 0
            rows.append(
                (
                    cid,
                    name,
                    category,
                    value,
                    description,
                    files_json,
                    int(solved_raw),
                    team_solved_int,
                    now_iso,
                )
            )

        return rows, aggregate_bytes

    def upsert_challenges(
        self,
        challenges: List[Dict[str, Any]],
        solved_team_ids: Optional[Set[int]] = None,
        *,
        snapshot_mode: str = "upsert",
        event_origin: Optional[str] = None,
        event_name: Optional[str] = None,
        strict: bool = False,
    ) -> int:
        """
        Validate and atomically insert/update challenges inside an explicit transaction.

        Args:
            challenges:      List of challenge dicts from CTFd API.
            solved_team_ids: Optional set of challenge IDs solved by the team (None = unavailable).
            snapshot_mode:   `"upsert"` (preserve unrelated rows) or `"full"` (replace snapshot).
            event_origin:    Optional canonical event origin (`scheme://host:port`).
            event_name:      Optional event name.
            strict:          If True, reject items missing `id` instead of skipping.
        """
        conn = self._require_open()
        if self.read_only:
            raise PermissionError("Cannot write to OfflineCache opened in read-only mode.")
        if snapshot_mode not in ("upsert", "full"):
            raise ValueError(f"Invalid snapshot_mode: {snapshot_mode!r}")

        now_iso = datetime.now(timezone.utc).isoformat()
        rows, aggregate_bytes = self._prepare_rows(challenges, solved_team_ids, now_iso, strict=strict)

        try:
            try:
                ckpt = conn.execute("PRAGMA wal_checkpoint(PASSIVE);").fetchone()
                if ckpt is not None and ckpt[0] == 0 and ckpt[1] > 0 and ckpt[1] == ckpt[2]:
                    conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
            except sqlite3.OperationalError:
                pass

            disk_before = _measure_cache_storage_bytes(self.db_path)
            if (
                disk_before > self.limits.max_db_storage_bytes
                or disk_before + aggregate_bytes > self.limits.max_db_storage_bytes
            ):
                raise CacheResourceLimitError(
                    f"Cache write would exceed storage limit ({disk_before + aggregate_bytes} > {self.limits.max_db_storage_bytes} bytes)."
                )

            conn.execute("BEGIN IMMEDIATE;")
            existing_meta = self._read_meta_dict(conn)
            stored_origin = existing_meta.get("event_origin")
            target_origin = event_origin or self.expected_origin
            if stored_origin and target_origin and stored_origin != target_origin:
                raise CacheIdentityMismatchError(
                    f"Offline cache belongs to event '{stored_origin}', not '{target_origin}'."
                )

            prior_team_state = existing_meta.get("team_state")
            prior_team_synced_at = existing_meta.get("team_synced_at")
            prior_team_map: Dict[int, int] = {}
            if solved_team_ids is None and snapshot_mode == "full" and prior_team_state in ("available", "retained_stale"):
                for r in conn.execute("SELECT id, solved_by_team FROM challenges;").fetchall():
                    prior_team_map[int(r["id"])] = int(r["solved_by_team"])

            if snapshot_mode == "full":
                if len(rows) > self.limits.max_cached_challenges:
                    raise CacheResourceLimitError(
                        f"Snapshot exceeds max_cached_challenges ({self.limits.max_cached_challenges})."
                    )
                if prior_team_map:
                    rows = [
                        (r[0], r[1], r[2], r[3], r[4], r[5], r[6], prior_team_map.get(r[0], 0), r[8])
                        for r in rows
                    ]
                conn.execute("DELETE FROM challenges;")
                if rows:
                    conn.executemany(_UPSERT_SQL, rows)
            else:
                if rows:
                    if solved_team_ids is not None:
                        conn.executemany(_UPSERT_SQL, rows)
                    else:
                        conn.executemany(_UPSERT_PRESERVE_TEAM_SQL, rows)
                total_count = int(conn.execute("SELECT COUNT(*) AS n FROM challenges;").fetchone()["n"])
                if total_count > self.limits.max_cached_challenges:
                    raise CacheResourceLimitError(
                        f"Cached challenge count ({total_count}) exceeds limit ({self.limits.max_cached_challenges})."
                    )

            if solved_team_ids is not None:
                team_state = "available"
                team_synced_at: Optional[str] = now_iso
            elif prior_team_state in ("available", "retained_stale"):
                team_state = "retained_stale"
                team_synced_at = prior_team_synced_at
            else:
                team_state = "unavailable"
                team_synced_at = None

            meta_updates: Dict[str, Optional[str]] = {
                "schema_version": CACHE_SCHEMA_VERSION,
                "last_sync_at": now_iso,
                "snapshot_mode": snapshot_mode,
                "team_state": team_state,
                "team_synced_at": team_synced_at,
            }
            if target_origin:
                meta_updates["event_origin"] = target_origin
            if event_name is not None:
                meta_updates["event_name"] = event_name[:256]

            self._set_meta_values(conn, meta_updates)
            disk_mid = _measure_cache_storage_bytes(self.db_path)
            if disk_mid > self.limits.max_db_storage_bytes:
                raise CacheResourceLimitError(
                    f"Cache write exceeded storage limit ({disk_mid} > {self.limits.max_db_storage_bytes} bytes)."
                )
            conn.execute("COMMIT;")
        except Exception as exc:
            if conn.in_transaction:
                try:
                    conn.execute("ROLLBACK;")
                except sqlite3.Error:
                    pass
            if isinstance(exc, OfflineCacheError):
                raise
            if isinstance(exc, sqlite3.OperationalError) and _is_locked_error(exc):
                raise CacheLockedError(f"Offline cache write locked: {exc}") from exc
            if isinstance(exc, sqlite3.DatabaseError) and _is_corrupt_error(exc):
                raise CacheCorruptError(f"Offline cache write failed due to corruption: {exc}") from exc
            raise

        logger.info("Synchronized %d challenges into offline cache (%s)", len(rows), snapshot_mode)
        return len(rows)

    def replace_snapshot(
        self,
        challenges: List[Dict[str, Any]],
        solved_team_ids: Optional[Set[int]] = None,
        *,
        event_origin: Optional[str] = None,
        event_name: Optional[str] = None,
    ) -> int:
        """Atomically replace the full challenge snapshot in the cache."""
        return self.upsert_challenges(
            challenges,
            solved_team_ids=solved_team_ids,
            snapshot_mode="full",
            event_origin=event_origin,
            event_name=event_name,
            strict=True,
        )

    # ── Read ──────────────────────────────────────────────────────────────────

    @contextmanager
    def _read_transaction(self, conn: sqlite3.Connection) -> Iterator[None]:
        """Hold a single SQLite read snapshot across related metadata and row queries."""
        started = False
        if not conn.in_transaction:
            conn.execute("BEGIN DEFERRED;")
            started = True
        try:
            yield
        finally:
            if started and conn.in_transaction:
                try:
                    conn.execute("ROLLBACK;")
                except sqlite3.Error:
                    pass

    def _build_metadata(
        self,
        conn: sqlite3.Connection,
        meta: Dict[str, str],
        *,
        row_count: Optional[int] = None,
    ) -> CacheMetadata:
        is_legacy = not bool(meta)
        resolved_count = row_count if row_count is not None else self.count()
        last_sync = meta.get("last_sync_at") or self.get_last_sync_time()
        parsed_sync = _parse_iso_timestamp(last_sync)
        is_stale = True
        if parsed_sync is not None:
            age = (datetime.now(timezone.utc) - parsed_sync).total_seconds()
            is_stale = age > self.limits.stale_after_seconds

        return CacheMetadata(
            event_origin=meta.get("event_origin"),
            event_name=meta.get("event_name"),
            last_sync_at=last_sync,
            snapshot_mode=meta.get("snapshot_mode", "legacy" if is_legacy else "upsert"),
            team_state=meta.get("team_state", "legacy" if is_legacy else "unavailable"),
            team_synced_at=meta.get("team_synced_at"),
            is_legacy=is_legacy,
            is_stale=is_stale,
            row_count=resolved_count,
            schema_version=meta.get("schema_version"),
        )

    def get_metadata(self) -> CacheMetadata:
        """Return cache provenance, freshness, team-solve availability, and row count."""
        conn = self._require_open()
        with self._read_transaction(conn):
            meta = self._read_meta_dict(conn)
            return self._build_metadata(conn, meta)

    def _verify_origin_in_snapshot(self, meta: Dict[str, str]) -> None:
        """Verify stored snapshot `event_origin` matches `expected_origin` (accepting legacy caches)."""
        stored_origin = meta.get("event_origin")
        if self.expected_origin and stored_origin and stored_origin != self.expected_origin:
            raise CacheIdentityMismatchError(
                f"Offline cache belongs to event '{stored_origin}', "
                f"not active event '{self.expected_origin}'."
            )

    def get_challenges_with_metadata(
        self, category: Optional[str] = None
    ) -> Tuple[List[Dict[str, Any]], CacheMetadata]:
        """Read validated challenges and matching cache metadata within one SQLite snapshot."""
        conn = self._require_open()
        with self._read_transaction(conn):
            meta = self._read_meta_dict(conn)
            self._verify_origin_in_snapshot(meta)
            challenges = self._get_challenges_in_snapshot(conn, meta, category)
            cache_meta = self._build_metadata(
                conn,
                meta,
                row_count=len(challenges) if category is None else None,
            )
            return challenges, cache_meta

    def get_status_summary(self) -> Tuple[List[Dict[str, Any]], CacheMetadata]:
        """Read aggregated per-category summary and CacheMetadata within one SQLite snapshot."""
        conn = self._require_open()
        with self._read_transaction(conn):
            meta = self._read_meta_dict(conn)
            self._verify_origin_in_snapshot(meta)

            step_interval = min(1000, self.limits.max_query_steps)
            steps_executed = [0]

            def _progress() -> int:
                steps_executed[0] += step_interval
                return 1 if steps_executed[0] >= self.limits.max_query_steps else 0

            cursor: Optional[sqlite3.Cursor] = None
            conn.set_progress_handler(_progress, step_interval)
            try:
                cursor = conn.cursor()
                cursor.row_factory = None
                limit_plus_one = self.limits.max_result_rows + 1
                cursor.execute(
                    "SELECT id, category, value, solved_by_me FROM challenges LIMIT ?;",
                    (limit_plus_one,),
                )

                max_rows = self.limits.max_result_rows
                max_category_bytes = self.limits.max_category_bytes
                max_result_bytes = self.limits.max_result_bytes
                total_rows = 0
                total_bytes = 0
                by_category: Dict[str, Dict[str, Any]] = {}

                for cid_raw, cat_raw, val_raw, sbm_raw in cursor:
                    if total_rows >= max_rows:
                        raise CacheResourceLimitError(
                            f"Cached query exceeded maximum result row limit ({max_rows})."
                        )
                    cid = _validate_positive_int(cid_raw, "challenges.id")
                    cat, cat_bytes = _validate_text_field_len(
                        cat_raw, "challenges.category", max_category_bytes
                    )
                    val = _validate_non_negative_int(val_raw, "challenges.value")
                    if sbm_raw not in (0, 1):
                        raise CacheValidationError(
                            f"Challenge #{cid} has invalid solved flag state.",
                            reason="invalid_data",
                        )

                    total_rows += 1
                    total_bytes += cat_bytes + 32
                    if total_bytes > max_result_bytes:
                        raise CacheResourceLimitError(
                            f"Cached query output exceeds byte limit ({max_result_bytes} bytes)."
                        )

                    cat_key = cat or "Uncategorized"
                    bucket = by_category.get(cat_key)
                    if bucket is None:
                        bucket = {
                            "category": cat_key,
                            "total": 0,
                            "solved": 0,
                            "points": 0,
                            "earned_points": 0,
                        }
                        by_category[cat_key] = bucket
                    bucket["total"] += 1
                    bucket["points"] += val
                    if sbm_raw == 1:
                        bucket["solved"] += 1
                        bucket["earned_points"] += val

                rows = [by_category[k] for k in sorted(by_category)]
                cache_meta = self._build_metadata(conn, meta, row_count=total_rows)
                return rows, cache_meta
            except sqlite3.OperationalError as exc:
                if "interrupted" in str(exc).lower():
                    raise CacheResourceLimitError("Offline cache query exceeded execution step limit.") from exc
                if _is_locked_error(exc):
                    raise CacheLockedError(f"Offline cache read locked: {exc}") from exc
                if _is_corrupt_error(exc):
                    raise CacheCorruptError(f"Offline cache database is corrupt: {exc}") from exc
                raise
            except sqlite3.DatabaseError as exc:
                if _is_corrupt_error(exc):
                    raise CacheCorruptError(f"Offline cache database is corrupt: {exc}") from exc
                raise
            finally:
                try:
                    if cursor is not None:
                        try:
                            cursor.close()
                        except sqlite3.Error:
                            pass
                finally:
                    conn.set_progress_handler(None, 0)

    def get_challenges(
        self, category: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """
        Retrieve validated challenges from the cache within bounded row/byte limits.
        """
        conn = self._require_open()
        with self._read_transaction(conn):
            meta = self._read_meta_dict(conn)
            self._verify_origin_in_snapshot(meta)
            return self._get_challenges_in_snapshot(conn, meta, category)

    def _get_challenges_in_snapshot(
        self,
        conn: sqlite3.Connection,
        meta: Dict[str, str],
        category: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        team_state = meta.get("team_state", "legacy" if not meta else "unavailable")
        team_unknown = team_state == "unavailable"

        step_interval = min(1000, self.limits.max_query_steps)
        steps_executed = [0]

        def _progress() -> int:
            steps_executed[0] += step_interval
            return 1 if steps_executed[0] >= self.limits.max_query_steps else 0

        cursor: Optional[sqlite3.Cursor] = None
        conn.set_progress_handler(_progress, step_interval)
        try:
            cursor = conn.cursor()
            cursor.row_factory = None
            limit_plus_one = self.limits.max_result_rows + 1
            if category:
                cursor.execute(
                    "SELECT id, name, category, value, description, files_json, "
                    "solved_by_me, solved_by_team, synced_at "
                    "FROM challenges WHERE LOWER(category) = LOWER(?) LIMIT ?;",
                    (category, limit_plus_one),
                )
            else:
                cursor.execute(
                    "SELECT id, name, category, value, description, files_json, "
                    "solved_by_me, solved_by_team, synced_at "
                    "FROM challenges ORDER BY category, value LIMIT ?;",
                    (limit_plus_one,),
                )

            result: List[Dict[str, Any]] = []
            total_bytes = 0
            last_valid_synced_at: Optional[str] = None
            max_rows = self.limits.max_result_rows
            max_name_bytes = self.limits.max_name_bytes
            max_category_bytes = self.limits.max_category_bytes
            max_description_bytes = self.limits.max_description_bytes
            max_files_json_bytes = self.limits.max_files_json_bytes
            max_files_per_challenge = self.limits.max_files_per_challenge
            max_file_entry_bytes = self.limits.max_file_entry_bytes
            max_result_bytes = self.limits.max_result_bytes

            for (
                cid_raw,
                name_raw,
                cat_raw,
                val_raw,
                desc_raw,
                files_json_raw,
                sbm_raw,
                sbt_raw,
                synced_at,
            ) in cursor:
                if len(result) >= max_rows:
                    raise CacheResourceLimitError(
                        f"Cached query exceeded maximum result row limit ({max_rows})."
                    )

                cid = _validate_positive_int(cid_raw, "challenges.id")
                name, name_bytes = _validate_text_field_len(name_raw, "challenges.name", max_name_bytes)
                cat, cat_bytes = _validate_text_field_len(cat_raw, "challenges.category", max_category_bytes)
                val = _validate_non_negative_int(val_raw, "challenges.value")
                desc, desc_bytes = _validate_text_field_len(
                    desc_raw,
                    "challenges.description",
                    max_description_bytes,
                    allow_none=True,
                )

                if not isinstance(files_json_raw, str):
                    raise CacheValidationError(
                        f"Challenge #{cid} has non-text files_json.",
                        reason="invalid_data",
                    )
                if files_json_raw == "[]":
                    files_json_bytes = 2
                    if files_json_bytes > max_files_json_bytes:
                        raise CacheResourceLimitError(
                            f"Challenge #{cid} stored files_json exceeds limit ({max_files_json_bytes} bytes)."
                        )
                    files_parsed: List[Any] = []
                else:
                    if files_json_raw.isascii():
                        files_json_bytes = len(files_json_raw)
                    else:
                        try:
                            files_json_bytes = len(files_json_raw.encode("utf-8"))
                        except UnicodeEncodeError as exc:
                            raise CacheValidationError(
                                f"Challenge #{cid} files_json contains invalid Unicode."
                            ) from exc
                    if files_json_bytes > max_files_json_bytes:
                        raise CacheResourceLimitError(
                            f"Challenge #{cid} stored files_json exceeds limit ({max_files_json_bytes} bytes)."
                        )
                    try:
                        files_parsed = json.loads(files_json_raw)
                    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
                        raise CacheValidationError(f"Challenge #{cid} has malformed files_json.") from exc
                    if not isinstance(files_parsed, list) or len(files_parsed) > max_files_per_challenge:
                        raise CacheValidationError(f"Challenge #{cid} has invalid files list.")
                    for entry in files_parsed:
                        _validate_text_field_len(entry, "challenges.files[]", max_file_entry_bytes)

                if sbm_raw not in (0, 1) or sbt_raw not in (0, 1):
                    raise CacheValidationError(f"Challenge #{cid} has invalid solved flag state.")

                if not (isinstance(synced_at, str) and synced_at == last_valid_synced_at):
                    if _parse_iso_timestamp(synced_at) is None:
                        raise CacheValidationError(f"Challenge #{cid} has invalid synced_at timestamp.")
                    last_valid_synced_at = synced_at

                total_bytes += name_bytes + cat_bytes + desc_bytes + files_json_bytes + 64
                if total_bytes > max_result_bytes:
                    raise CacheResourceLimitError(
                        f"Cached query output exceeds byte limit ({max_result_bytes} bytes)."
                    )

                result.append(
                    {
                        "id": cid,
                        "name": name,
                        "category": cat,
                        "value": val,
                        "description": desc,
                        "files": files_parsed,
                        "solved_by_me": bool(sbm_raw),
                        "solved_by_team": None if team_unknown else bool(sbt_raw),
                        "_cached_at": synced_at,
                    }
                )
            return result
        except sqlite3.OperationalError as exc:
            if "interrupted" in str(exc).lower():
                raise CacheResourceLimitError("Offline cache query exceeded execution step limit.") from exc
            if _is_locked_error(exc):
                raise CacheLockedError(f"Offline cache read locked: {exc}") from exc
            if _is_corrupt_error(exc):
                raise CacheCorruptError(f"Offline cache database is corrupt: {exc}") from exc
            raise
        except sqlite3.DatabaseError as exc:
            if _is_corrupt_error(exc):
                raise CacheCorruptError(f"Offline cache database is corrupt: {exc}") from exc
            raise
        finally:
            try:
                if cursor is not None:
                    try:
                        cursor.close()
                    except sqlite3.Error:
                        pass
            finally:
                conn.set_progress_handler(None, 0)

    def get_last_sync_time(self) -> Optional[str]:
        """Return the most recent synced_at timestamp stored in the cache."""
        conn = self._require_open()
        row = conn.execute("SELECT MAX(synced_at) AS last_sync FROM challenges;").fetchone()
        return row["last_sync"] if row else None

    def count(self) -> int:
        """Return the total number of cached challenges."""
        conn = self._require_open()
        row = conn.execute("SELECT COUNT(*) AS n FROM challenges;").fetchone()
        return int(row["n"])

    def clear(self) -> None:
        """Wipe all rows from the challenges table atomically."""
        conn = self._require_open()
        if self.read_only:
            raise PermissionError("Cannot clear OfflineCache opened in read-only mode.")
        conn.execute("BEGIN IMMEDIATE;")
        try:
            conn.execute("DELETE FROM challenges;")
            if self._has_meta_table(conn):
                conn.execute("DELETE FROM cache_meta;")
            conn.execute("COMMIT;")
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK;")
            raise
        logger.info("Offline cache cleared")


# ── Module-level convenience helpers ─────────────────────────────────────────

def get_cache_path(workspace_root: Path) -> Path:
    """Return the expected path of ctf_cache.db for the given workspace."""
    return Path(workspace_root) / CACHE_DB_FILENAME


def inspect_cache(
    workspace_root: Path,
    *,
    limits: Optional[CacheLimits] = None,
    expected_origin: Optional[str] = None,
) -> CacheInspection:
    """Inspect an offline cache non-destructively in read-only mode without creating files."""
    db_path = get_cache_path(workspace_root)
    if not os.path.lexists(db_path):
        return CacheInspection(status="missing", error=None, metadata=None)

    try:
        with OfflineCache(
            workspace_root,
            read_only=True,
            limits=limits,
            expected_origin=expected_origin,
        ) as cache:
            meta = cache.get_metadata()
            status = "empty" if meta.row_count == 0 else "ok"
            return CacheInspection(status=status, error=None, metadata=meta)
    except CacheIdentityMismatchError as exc:
        return CacheInspection(status="identity_mismatch", error=str(exc), metadata=None)
    except CacheResourceLimitError as exc:
        return CacheInspection(status="oversized", error=str(exc), metadata=None)
    except CacheLockedError as exc:
        return CacheInspection(status="locked", error=str(exc), metadata=None)
    except CacheCorruptError as exc:
        return CacheInspection(status="corrupt", error=str(exc), metadata=None)
    except CacheValidationError as exc:
        return CacheInspection(status="unsafe_path", error=str(exc), metadata=None)
    except sqlite3.DatabaseError as exc:
        return CacheInspection(status="corrupt", error=str(exc), metadata=None)
    except OSError as exc:
        return CacheInspection(status="unsafe_path", error=str(exc), metadata=None)


def cache_exists(workspace_root: Path) -> bool:
    """Return True if a valid non-empty ctf_cache.db exists (never creates a database)."""
    inspection = inspect_cache(workspace_root)
    return inspection.status == "ok"
