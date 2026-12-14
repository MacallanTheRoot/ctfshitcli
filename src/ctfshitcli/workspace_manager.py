"""
Workspace Manager Module
Handles local CTF workspace scaffolding: init, add challenge directories,
README/solve.py templates, and challenge metadata (.challenge.json).

Design:
  - find_workspace_root() walks up the directory tree (like git) to locate
    the nearest .ctf_config.json file.
  - All paths are resolved relative to the workspace root or cwd as appropriate.
"""

import json
import logging
import os
import re
import stat
from datetime import datetime
from pathlib import Path
from typing import Optional

from ctfshitcli.security import (
    directory_write_lock,
    encode_bounded_json,
    ensure_contained_path,
    ensure_safe_workspace_subdirs,
    is_sensitive_config_key,
    read_safe_json_at_fd,
    read_safe_json_file,
    redact_value,
    sanitize_url,
    supports_dir_fd,
    validate_challenge_path_parts,
    write_regular_file_at_fd,
    write_secure_json_file,
    write_text_file_atomic,
    write_text_file_exclusive,
)

logger = logging.getLogger(__name__)


def slugify(text: str) -> str:
    """Convert text to a filesystem-safe, URL-friendly slug.

    Examples:
        "PicoCTF 2025"  -> "picoctf-2025"
        "SQL Injection!" -> "sql-injection"
        "Web/XSS"        -> "web-xss"
    """
    text = str(text).lower().strip()
    text = re.sub(r"[^\w\s-]", "", text)
    text = re.sub(r"[\s_/\\]+", "-", text)
    text = re.sub(r"-+", "-", text)
    text = text.strip("-")
    return text or "challenge"

# ─── Constants ────────────────────────────────────────────────────────────────

WORKSPACE_CONFIG_FILENAME = ".ctf_config.json"
CHALLENGE_META_FILENAME = ".challenge.json"
DEFAULT_NOTES_DIR = "notes"
DEFAULT_FLAGS_CSV = "flags.csv"
FLAGS_CSV_HEADER = "challenge_id,flag,category,name\n"
MAX_CONFIG_JSON_BYTES = 1 * 1024 * 1024
MAX_META_JSON_BYTES = 1 * 1024 * 1024


# ─── Templates ────────────────────────────────────────────────────────────────

def _readme_template(category: str, name: str) -> str:
    """Generate a README.md template for a challenge directory."""
    title = name.replace("-", " ").replace("_", " ").title()
    return f"""# {title}

> **Category:** {category.upper()}
> **Status:** 🔴 Unsolved
> **Points:** TBD
> **Author:** TBD

---

## 📋 Challenge Description

<!-- Paste the challenge description here -->

---

## 🔍 Enumeration

<!-- Document your recon steps, tools used, findings -->

```
$ 
```

---

## 💥 Exploitation

<!-- Step-by-step exploitation notes -->

### Approach 1

### Approach 2

---

## 🏁 Flag

```
flag{{}}
```

---

## 📎 Files / Resources

<!-- List attached files, URLs, service addresses -->

---

## 🧠 Notes & Lessons Learned

<!-- What did you learn? Any rabbit holes? -->
"""


def _solve_py_template(category: str, name: str) -> str:
    """Generate a solve.py template for a challenge directory."""
    var_name = re.sub(r"[^a-zA-Z0-9_]", "_", name).lower()
    return f'''#!/usr/bin/env python3
"""
CTF Challenge: {name}
Category: {category}
Date: {datetime.now().strftime("%Y-%m-%d")}

Usage:
    python solve.py
    python solve.py --host <host> --port <port>
"""

import argparse
import sys
from pathlib import Path

# ─── Uncomment as needed ───────────────────────────────────────────────────
# from pwn import *
# import requests
# from Crypto.Util.number import *
# from z3 import *

# ─── Configuration ─────────────────────────────────────────────────────────

TARGET_HOST = "localhost"
TARGET_PORT = 1337


def solve(host: str = TARGET_HOST, port: int = TARGET_PORT) -> str:
    """
    Main solve function.
    Returns the flag string on success, or raises an exception.
    """
    flag = ""

    # ── Your exploit here ─────────────────────────────────────────────────

    # TODO: Implement solution

    # ─────────────────────────────────────────────────────────────────────

    return flag


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Solve: {name} [{category}]"
    )
    parser.add_argument("--host", default=TARGET_HOST)
    parser.add_argument("--port", type=int, default=TARGET_PORT)
    parser.add_argument("--debug", action="store_true")
    args = parser.parse_args()

    try:
        flag = solve(host=args.host, port=args.port)
        if flag:
            print(f"[+] Flag: {{flag}}")
            return 0
        else:
            print("[-] No flag obtained.", file=sys.stderr)
            return 1
    except KeyboardInterrupt:
        print("\\n[!] Aborted by user", file=sys.stderr)
        return 130
    except Exception as e:
        print(f"[!] Error: {{e}}", file=sys.stderr)
        if args.debug:
            raise
        return 1


if __name__ == "__main__":
    sys.exit(main())
'''


def _solve_pwn_template(category: str, name: str) -> str:
    """Generate a pwntools solve.py template for a challenge."""
    return f'''#!/usr/bin/env python3
"""
CTF Challenge: {name}
Category: {category}
Date: {datetime.now().strftime("%Y-%m-%d")}
"""

import os
import sys
from pwn import *

# ─── Configuration ─────────────────────────────────────────────────────────

# Set up pwntools context
exe = context.binary = ELF('./{name}') if os.path.exists('./{name}') else None
host = args.HOST or 'localhost'
port = int(args.PORT or 1337)

def start_local(argv=[], *a, **kw):
    """Execute the target binary locally"""
    if args.GDB:
        return gdb.debug([exe.path] + argv, gdbscript=gdbscript, *a, **kw)
    else:
        return process([exe.path] + argv, *a, **kw)

def start_remote(argv=[], *a, **kw):
    """Connect to the target"""
    return remote(host, port, *a, **kw)

def start(argv=[], *a, **kw):
    """Start the exploit against the target"""
    if args.LOCAL:
        return start_local(argv, *a, **kw)
    else:
        return start_remote(argv, *a, **kw)

gdbscript = \\'\\'\\'
continue
\\'\\'\\'.format(**locals())

# ─── Exploit ───────────────────────────────────────────────────────────────

def main():
    io = start()

    # Your exploit goes here...
    
    io.interactive()

if __name__ == '__main__':
    main()
'''


def _solve_web_template(category: str, name: str) -> str:
    """Generate a requests solve.py template for a web challenge."""
    return f'''#!/usr/bin/env python3
"""
CTF Challenge: {name}
Category: {category}
Date: {datetime.now().strftime("%Y-%m-%d")}
"""

import requests
# import urllib3
# urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# ─── Configuration ─────────────────────────────────────────────────────────

TARGET_URL = "http://localhost:1337"

# Useful for routing traffic through BurpSuite
PROXIES = {{
    # "http": "http://127.0.0.1:8080",
    # "https": "http://127.0.0.1:8080"
}}

def main():
    session = requests.Session()
    session.proxies.update(PROXIES)
    session.verify = True  # Set to False only for local proxy/self-signed lab targets
    
    print(f"[*] Targeting {{TARGET_URL}}")

    # ─── Exploit ───────────────────────────────────────────────────────────────

    # Example:
    # r = session.get(f"{{TARGET_URL}}/")
    # print(r.text)

if __name__ == "__main__":
    main()
'''


def _notes_txt_template(category: str, name: str) -> str:
    """Generate a quick notes.txt for categories that don't suit Python."""
    return f"""# {name.upper()} [{category.upper()}]
# Created: {datetime.now().strftime("%Y-%m-%d %H:%M")}
# Status: Unsolved

## Quick Notes

## Commands Run

## Resources

"""


# ─── Workspace Root Detection ─────────────────────────────────────────────────

def find_workspace_root(start: Optional[Path] = None) -> Optional[Path]:
    """
    Walk up the directory tree from `start` (default: cwd) to find the nearest
    .ctf_config.json file.

    Returns:
        Path to the directory containing .ctf_config.json, or None if not found.
    """
    current = Path(start or Path.cwd()).resolve()
    while True:
        candidate = current / WORKSPACE_CONFIG_FILENAME
        if candidate.is_file():
            logger.debug(f"Found workspace root: {current}")
            return current
        parent = current.parent
        if parent == current:
            # Reached filesystem root
            logger.debug("No workspace root found (no .ctf_config.json in tree)")
            return None
        current = parent


def load_workspace_config(workspace_root: Optional[Path] = None) -> dict:
    """
    Load .ctf_config.json from the workspace root.

    Args:
        workspace_root: Explicit path. If None, auto-detects via find_workspace_root().

    Returns:
        Parsed config dictionary.

    Raises:
        FileNotFoundError: If workspace root or config file not found.
        ValueError: If config JSON is malformed.
    """
    root = workspace_root or find_workspace_root()
    if root is None:
        raise FileNotFoundError(
            "No CTF workspace found. Run 'ctf init' first, or provide --env."
        )

    config_path = root / WORKSPACE_CONFIG_FILENAME
    try:
        data = read_safe_json_file(config_path, max_bytes=MAX_CONFIG_JSON_BYTES)
        if not isinstance(data, dict):
            raise ValueError(f"Invalid {WORKSPACE_CONFIG_FILENAME}: expected JSON object.")
        logger.debug(f"Loaded workspace config from {config_path}")
        return data
    except json.JSONDecodeError as e:
        raise ValueError(f"Malformed {WORKSPACE_CONFIG_FILENAME}: {e}")


def detect_challenge_context(start: Optional[Path] = None) -> Optional[dict]:
    """
    Check whether the current directory (or `start`) is a challenge directory
    by looking for .challenge.json.

    Returns:
        Parsed .challenge.json dict, or None if not a challenge directory.
    """
    current = Path(start or Path.cwd()).resolve()
    meta_file = current / CHALLENGE_META_FILENAME
    if os.path.lexists(meta_file):
        try:
            data = read_safe_json_file(meta_file, max_bytes=MAX_META_JSON_BYTES)
            if not isinstance(data, dict):
                logger.warning(f"Invalid {CHALLENGE_META_FILENAME}: expected JSON object.")
                return None
            logger.debug(f"Detected challenge context: {data}")
            return data
        except (json.JSONDecodeError, OSError, ValueError) as e:
            logger.warning(f"Could not read {CHALLENGE_META_FILENAME}: {e}")
    return None


# ─── Workspace Init ──────────────────────────────────────────────────────────

def init_workspace(
    path: Path,
    ctf_url: str,
    ctf_token: str,
    ctf_name: str = "",
    force: bool = False,
) -> Path:
    """
    Initialize a new CTF workspace at `path`.

    Creates:
        .ctf_config.json   — workspace config with URL and token
        flags.csv          — CSV log for discovered flags
        notes/             — directory for free-form notes

    Args:
        path:       Directory to initialize (must exist).
        ctf_url:    CTFd base URL.
        ctf_token:  API token.
        ctf_name:   Human-readable CTF event name (optional).
        force:      Overwrite existing config if present.

    Returns:
        Path to the created .ctf_config.json.

    Raises:
        FileExistsError:  If workspace already initialized and force=False.
        ValueError:       If URL is missing.
    """
    path = Path(path).resolve()
    if not path.is_dir():
        raise ValueError(f"Workspace path must be an existing directory: {path}")

    config_file = path / WORKSPACE_CONFIG_FILENAME
    flags_csv = path / DEFAULT_FLAGS_CSV
    notes_dir = path / DEFAULT_NOTES_DIR
    gitkeep = notes_dir / ".gitkeep"

    # ── Preflight validation (before any filesystem mutation) ─────────────────
    if os.path.lexists(config_file):
        st_cfg = os.lstat(config_file)
        if stat.S_ISLNK(st_cfg.st_mode) or not stat.S_ISREG(st_cfg.st_mode):
            raise ValueError(f"Refusing to overwrite symlink or non-regular config target: {config_file}")
        if not force:
            raise FileExistsError(
                f"Workspace already initialized at {path}.\n"
                f"Use --force to reinitialize."
            )

    if not ctf_url:
        raise ValueError("CTF URL must not be empty.")

    from ctfshitcli.config_manager import (
        validate_ctf_name_value,
        validate_ctf_token_value,
        validate_ctf_url_value,
    )

    ctf_url_clean = validate_ctf_url_value(ctf_url)
    ctf_url = ctf_url.strip().rstrip("/") or ctf_url_clean
    ctf_token = validate_ctf_token_value(ctf_token)
    ctf_name = validate_ctf_name_value(ctf_name)

    if os.path.lexists(flags_csv):
        st_flags = os.lstat(flags_csv)
        if stat.S_ISLNK(st_flags.st_mode) or not stat.S_ISREG(st_flags.st_mode):
            raise ValueError(f"Refusing to use unsafe flags.csv target: {flags_csv}")

    if os.path.lexists(notes_dir):
        st_notes = os.lstat(notes_dir)
        if stat.S_ISLNK(st_notes.st_mode) or not stat.S_ISDIR(st_notes.st_mode):
            raise ValueError(f"Refusing to use unsafe notes directory: {notes_dir}")
        if os.path.lexists(gitkeep):
            st_keep = os.lstat(gitkeep)
            if stat.S_ISLNK(st_keep.st_mode) or not stat.S_ISREG(st_keep.st_mode):
                raise ValueError(f"Refusing to use unsafe .gitkeep target: {gitkeep}")

    # Normalize URL
    ctf_url = ctf_url.rstrip("/")

    # Prepare config payload
    config_data = {
        "ctf_name": ctf_name or "My CTF",
        "ctf_url": ctf_url,
        "ctf_token": ctf_token,
        "api_timeout": 15,
        "max_retries": 3,
        "poll_interval": 30,
        "log_level": "INFO",
        "created_at": datetime.now().isoformat(),
        "version": "2.0",
    }

    # ── Create auxiliary targets first, then commit .ctf_config.json last ──────
    created_flags = False
    created_notes_dir = False
    created_gitkeep = False
    try:
        if supports_dir_fd():
            o_dir = getattr(os, "O_DIRECTORY")
            o_nofollow = getattr(os, "O_NOFOLLOW")
            root_fd = os.open(path, os.O_RDONLY | o_dir | o_nofollow)
            try:
                if write_regular_file_at_fd(root_fd, DEFAULT_FLAGS_CSV, FLAGS_CSV_HEADER, exclusive=True):
                    created_flags = True
                    logger.info(f"Created flags.csv: {flags_csv}")
            finally:
                os.close(root_fd)

            notes_existed = os.path.lexists(notes_dir)
            _, notes_fd = ensure_safe_workspace_subdirs(path, [DEFAULT_NOTES_DIR])
            try:
                if not notes_existed:
                    created_notes_dir = True
                if write_regular_file_at_fd(notes_fd, ".gitkeep", "", exclusive=True):
                    created_gitkeep = True
                logger.info(f"Created notes directory: {notes_dir}")
            finally:
                os.close(notes_fd)
        else:
            if write_text_file_exclusive(flags_csv, FLAGS_CSV_HEADER):
                created_flags = True
                logger.info(f"Created flags.csv: {flags_csv}")

            if not os.path.lexists(notes_dir):
                notes_dir.mkdir()
                created_notes_dir = True
            if write_text_file_exclusive(gitkeep, ""):
                created_gitkeep = True
            logger.info(f"Created notes directory: {notes_dir}")

        write_secure_json_file(config_file, config_data, mode=0o600, max_bytes=MAX_CONFIG_JSON_BYTES)
        logger.info(f"Created workspace config: {config_file}")
    except Exception:
        if created_gitkeep:
            try:
                gitkeep.unlink()
            except OSError:
                pass
        if created_notes_dir:
            try:
                notes_dir.rmdir()
            except OSError:
                pass
        if created_flags:
            try:
                flags_csv.unlink()
            except OSError:
                pass
        raise

    return config_file


# ─── Challenge Scaffolding ───────────────────────────────────────────────────

def _validate_optional_int(value: Optional[int], field_name: str) -> Optional[int]:
    """Validate an optional integer argument, rejecting booleans."""
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{field_name} must be an integer, got: {value!r}")
    return value


def _merge_challenge_metadata(
    existing: Optional[dict],
    *,
    challenge_id: Optional[int],
    name: str,
    category: str,
    points: Optional[int],
    challenge_dir: Path,
) -> dict:
    """
    Merge existing local challenge metadata with incoming scaffold/remote fields.

    Preserves local solved state, stored flag, creation timestamp, and unknown
    extension fields while failing closed on ID conflicts or invalid existing IDs.
    """
    validated_id = _validate_optional_int(challenge_id, "challenge_id")
    validated_points = _validate_optional_int(points, "points")

    if existing is None:
        return {
            "id": validated_id,
            "name": name,
            "category": category,
            "points": validated_points,
            "solved": False,
            "flag": None,
            "created_at": datetime.now().isoformat(),
        }

    merged = dict(existing)

    existing_id = existing.get("id")
    if existing_id is not None:
        if isinstance(existing_id, bool) or not isinstance(existing_id, int):
            raise ValueError(
                f"Ambiguous or invalid challenge 'id' in {CHALLENGE_META_FILENAME} at {challenge_dir}; "
                "refusing to overwrite metadata."
            )
        if validated_id is not None and validated_id != existing_id:
            raise ValueError(
                f"Challenge ID conflict in {challenge_dir}: existing id={existing_id} "
                f"does not match requested id={validated_id}. Refusing to overwrite metadata."
            )
        merged["id"] = existing_id
    else:
        merged["id"] = validated_id

    existing_name = existing.get("name")
    if isinstance(existing_name, str) and existing_name.strip():
        merged["name"] = existing_name
    else:
        merged["name"] = name

    existing_category = existing.get("category")
    if isinstance(existing_category, str) and existing_category.strip():
        merged["category"] = existing_category
    else:
        merged["category"] = category

    if validated_points is not None:
        merged["points"] = validated_points
    elif "points" not in merged:
        merged["points"] = None

    if "solved" in existing:
        merged["solved"] = existing["solved"]
    else:
        merged["solved"] = False

    if "flag" in existing:
        merged["flag"] = existing["flag"]
    else:
        merged["flag"] = None

    existing_created = existing.get("created_at")
    if isinstance(existing_created, str) and existing_created.strip():
        merged["created_at"] = existing_created
    else:
        merged["created_at"] = datetime.now().isoformat()

    return merged


def add_challenge(
    challenge_path: str,
    challenge_id: Optional[int] = None,
    points: Optional[int] = None,
    description: str = "",
    workspace_root: Optional[Path] = None,
    lang: str = "python",
) -> dict:
    """
    Scaffold a challenge directory structure.

    Args:
        challenge_path: Slash-separated category/name (e.g. 'web/easy-sqli').
        challenge_id:   Optional CTFd challenge ID for metadata.
        points:         Optional point value.
        description:    Optional challenge description to pre-fill README.
        workspace_root: Workspace root. If None, auto-detected.

    Returns:
        Dict with created paths: {root, readme, solve_py, notes_txt, meta}.

    Raises:
        ValueError: If challenge_path format or metadata state is invalid.
        FileNotFoundError: If workspace root not found.
    """
    validated_id = _validate_optional_int(challenge_id, "challenge_id")
    validated_points = _validate_optional_int(points, "points")

    # Parse and validate path before touching the filesystem
    parts = validate_challenge_path_parts(challenge_path)
    category = parts[0]
    name_slug = "/".join(parts[1:])  # Support nested like 'web/easy/sqli'

    # Resolve workspace root
    root = workspace_root or find_workspace_root()
    if root is None:
        raise FileNotFoundError(
            "No CTF workspace found. Run 'ctf init' first."
        )
    root_resolved = Path(root).resolve()
    if not root_resolved.is_dir():
        raise ValueError(f"Workspace root is not a valid directory: {root_resolved}")

    # Pre-flight symlink/object-type check on existing components so we reject
    # invalid targets before creating any partial directory structure.
    probe = root_resolved
    for seg in parts:
        probe = probe / seg
        if os.path.lexists(probe):
            st_probe = os.lstat(probe)
            if stat.S_ISLNK(st_probe.st_mode) or not stat.S_ISDIR(st_probe.st_mode):
                raise ValueError(f"Unsafe or non-directory workspace component at {probe}")

    intended_dir = ensure_contained_path(root_resolved, root_resolved.joinpath(*parts), allow_equal=False)

    if os.path.lexists(intended_dir):
        for fname in ("challenge.txt", CHALLENGE_META_FILENAME):
            fpath = intended_dir / fname
            if os.path.lexists(fpath):
                st_file = os.lstat(fpath)
                if stat.S_ISLNK(st_file.st_mode) or not stat.S_ISREG(st_file.st_mode):
                    raise ValueError(f"Refusing to write unsafe file target: {fpath}")

    challenge_txt_content = description if description else "<!-- Soru açıklaması buraya gelecek -->\n"

    if supports_dir_fd():
        challenge_dir, leaf_fd = ensure_safe_workspace_subdirs(root_resolved, parts)
        try:
            with directory_write_lock(challenge_dir, dir_fd=leaf_fd):
                has_existing = True
                try:
                    existing_meta = read_safe_json_at_fd(
                        leaf_fd,
                        CHALLENGE_META_FILENAME,
                        max_bytes=MAX_META_JSON_BYTES,
                    )
                except FileNotFoundError:
                    has_existing = False
                    existing_meta = None
                except json.JSONDecodeError as exc:
                    raise ValueError(
                        f"Malformed {CHALLENGE_META_FILENAME} in {challenge_dir}: "
                        "refusing to overwrite existing metadata."
                    ) from exc

                if has_existing and not isinstance(existing_meta, dict):
                    raise ValueError(
                        f"Invalid {CHALLENGE_META_FILENAME} in {challenge_dir}: expected JSON object."
                    )

                meta_data = _merge_challenge_metadata(
                    existing_meta,
                    challenge_id=validated_id,
                    name=name_slug,
                    category=category,
                    points=validated_points,
                    challenge_dir=challenge_dir,
                )
                meta_payload = encode_bounded_json(
                    meta_data,
                    max_bytes=MAX_META_JSON_BYTES,
                    indent=2,
                    ensure_ascii=True,
                    label=challenge_dir / CHALLENGE_META_FILENAME,
                )

                created = {"root": challenge_dir}
                challenge_txt_path = challenge_dir / "challenge.txt"
                if write_regular_file_at_fd(leaf_fd, "challenge.txt", challenge_txt_content, exclusive=True):
                    created["challenge_txt"] = challenge_txt_path
                    logger.info(f"Created challenge.txt: {challenge_txt_path}")

                meta_path = challenge_dir / CHALLENGE_META_FILENAME
                write_regular_file_at_fd(
                    leaf_fd,
                    CHALLENGE_META_FILENAME,
                    meta_payload,
                    exclusive=False,
                    preserve_existing_mode=True,
                )
                created["meta"] = meta_path
                logger.info(f"Saved {CHALLENGE_META_FILENAME}: {meta_path}")
        finally:
            os.close(leaf_fd)
    else:
        intended_dir.mkdir(parents=True, exist_ok=True)
        challenge_dir = ensure_contained_path(root_resolved, intended_dir, allow_equal=False)
        with directory_write_lock(challenge_dir):
            meta_path = challenge_dir / CHALLENGE_META_FILENAME
            has_existing = True
            try:
                existing_meta = read_safe_json_file(meta_path, max_bytes=MAX_META_JSON_BYTES)
            except FileNotFoundError:
                has_existing = False
                existing_meta = None
            except json.JSONDecodeError as exc:
                raise ValueError(
                    f"Malformed {CHALLENGE_META_FILENAME} in {challenge_dir}: "
                    "refusing to overwrite existing metadata."
                ) from exc

            if has_existing and not isinstance(existing_meta, dict):
                raise ValueError(
                    f"Invalid {CHALLENGE_META_FILENAME} in {challenge_dir}: expected JSON object."
                )

            meta_data = _merge_challenge_metadata(
                existing_meta,
                challenge_id=validated_id,
                name=name_slug,
                category=category,
                points=validated_points,
                challenge_dir=challenge_dir,
            )
            meta_payload = encode_bounded_json(
                meta_data,
                max_bytes=MAX_META_JSON_BYTES,
                indent=2,
                ensure_ascii=True,
                label=meta_path,
            )

            created = {"root": challenge_dir}
            challenge_txt_path = challenge_dir / "challenge.txt"
            if write_text_file_exclusive(challenge_txt_path, challenge_txt_content):
                created["challenge_txt"] = challenge_txt_path
                logger.info(f"Created challenge.txt: {challenge_txt_path}")

            write_text_file_atomic(meta_path, meta_payload, preserve_existing_mode=True)
            created["meta"] = meta_path
            logger.info(f"Saved {CHALLENGE_META_FILENAME}: {meta_path}")

    return created


def update_challenge_meta(
    challenge_dir: Optional[Path] = None,
    *,
    expected_challenge_id: Optional[int] = None,
    lock_timeout: Optional[float] = None,
    **kwargs,
) -> bool:
    """
    Update fields in a challenge's .challenge.json.

    Args:
        challenge_dir:         Path to challenge directory. Defaults to cwd.
        expected_challenge_id: Optional challenge ID to validate under the same lock/dir_fd.
        lock_timeout:          Optional lock wait timeout in seconds.
        **kwargs:              Fields to update (e.g. solved=True, flag='flag{...}').

    Returns:
        True if .challenge.json was updated, False if it was absent.
    """
    cdir = Path(challenge_dir or Path.cwd()).resolve()
    meta_path = cdir / CHALLENGE_META_FILENAME
    if not os.path.lexists(meta_path):
        logger.warning(f"No .challenge.json found at {cdir}")
        return False

    if supports_dir_fd():
        o_dir = getattr(os, "O_DIRECTORY")
        o_nofollow = getattr(os, "O_NOFOLLOW")
        dir_fd = os.open(cdir, os.O_RDONLY | o_dir | o_nofollow)
        try:
            with directory_write_lock(cdir, dir_fd=dir_fd, timeout=lock_timeout):
                try:
                    data = read_safe_json_at_fd(dir_fd, CHALLENGE_META_FILENAME, max_bytes=MAX_META_JSON_BYTES)
                except FileNotFoundError:
                    logger.warning(f"No .challenge.json found at {cdir}")
                    return False
                except json.JSONDecodeError as exc:
                    raise ValueError(f"Malformed {CHALLENGE_META_FILENAME}: {exc}") from exc
                if not isinstance(data, dict):
                    raise ValueError(f"Invalid {CHALLENGE_META_FILENAME}: expected JSON object.")
                if expected_challenge_id is not None:
                    actual_id = data.get("id")
                    if (
                        not isinstance(actual_id, int)
                        or isinstance(actual_id, bool)
                        or actual_id <= 0
                        or actual_id != expected_challenge_id
                    ):
                        raise ValueError(
                            f"Challenge identity mismatch in {CHALLENGE_META_FILENAME}: "
                            f"expected {expected_challenge_id}, got {actual_id!r}"
                        )
                data.update(kwargs)
                payload = encode_bounded_json(
                    data,
                    max_bytes=MAX_META_JSON_BYTES,
                    indent=2,
                    ensure_ascii=True,
                    label=meta_path,
                )
                write_regular_file_at_fd(
                    dir_fd,
                    CHALLENGE_META_FILENAME,
                    payload,
                    exclusive=False,
                    preserve_existing_mode=True,
                )
        finally:
            os.close(dir_fd)
    else:
        with directory_write_lock(cdir, timeout=lock_timeout):
            try:
                data = read_safe_json_file(meta_path, max_bytes=MAX_META_JSON_BYTES)
            except FileNotFoundError:
                logger.warning(f"No .challenge.json found at {cdir}")
                return False
            except json.JSONDecodeError as exc:
                raise ValueError(f"Malformed {CHALLENGE_META_FILENAME}: {exc}") from exc
            if not isinstance(data, dict):
                raise ValueError(f"Invalid {CHALLENGE_META_FILENAME}: expected JSON object.")
            if expected_challenge_id is not None:
                actual_id = data.get("id")
                if (
                    not isinstance(actual_id, int)
                    or isinstance(actual_id, bool)
                    or actual_id <= 0
                    or actual_id != expected_challenge_id
                ):
                    raise ValueError(
                        f"Challenge identity mismatch in {CHALLENGE_META_FILENAME}: "
                        f"expected {expected_challenge_id}, got {actual_id!r}"
                    )
            data.update(kwargs)
            payload = encode_bounded_json(
                data,
                max_bytes=MAX_META_JSON_BYTES,
                indent=2,
                ensure_ascii=True,
                label=meta_path,
            )
            write_text_file_atomic(meta_path, payload, preserve_existing_mode=True)
    logger.debug(f"Updated .challenge.json fields: {sorted(kwargs.keys())}")
    return True


# ─── Workspace Config Update ──────────────────────────────────────────────────

# Mapping of user-friendly key aliases → actual .ctf_config.json field names
CONFIG_KEY_ALIASES: dict = {
    "token":         "ctf_token",
    "ctf_token":     "ctf_token",
    "url":           "ctf_url",
    "ctf_url":       "ctf_url",
    "name":          "ctf_name",
    "ctf_name":      "ctf_name",
    "timeout":       "api_timeout",
    "api_timeout":   "api_timeout",
    "retries":       "max_retries",
    "max_retries":   "max_retries",
    "poll":          "poll_interval",
    "poll_interval": "poll_interval",
    "log":           "log_level",
    "log_level":     "log_level",
    "discord":       "discord_webhook_url",
    "discord_webhook_url": "discord_webhook_url",
    "discord_include_flag": "discord_include_flag",
    "llm":           "llm_api_key",
    "llm_api_key":   "llm_api_key",
    "flag_format":   "flag_format",
}

# Fields that should be cast to int before writing
_INT_FIELDS = {"api_timeout", "max_retries", "poll_interval"}


def _validate_and_coerce_workspace_setting(canonical: str, value: object) -> object:
    """Validate and coerce a workspace configuration setting before persisting."""
    from ctfshitcli.config_manager import (
        validate_config_int_value,
        validate_ctf_name_value,
        validate_ctf_token_value,
        validate_ctf_url_value,
        validate_discord_include_flag_value,
        validate_discord_webhook_value,
        validate_flag_format_value,
        validate_llm_api_key_value,
        validate_log_level_value,
    )

    if canonical == "ctf_url":
        validate_ctf_url_value(value)
        return str(value).strip()
    if canonical == "ctf_token":
        return validate_ctf_token_value(value)
    if canonical == "ctf_name":
        return validate_ctf_name_value(value)
    if canonical == "api_timeout":
        return validate_config_int_value(value, "api_timeout", min_value=1, max_value=120)
    if canonical == "max_retries":
        return validate_config_int_value(value, "max_retries", min_value=0, max_value=10)
    if canonical == "poll_interval":
        return validate_config_int_value(value, "poll_interval", min_value=5, max_value=3600)
    if canonical == "log_level":
        return validate_log_level_value(value)
    if canonical == "discord_webhook_url":
        return validate_discord_webhook_value(value)
    if canonical == "discord_include_flag":
        return validate_discord_include_flag_value(value)
    if canonical == "llm_api_key":
        return validate_llm_api_key_value(value)
    if canonical == "flag_format":
        return validate_flag_format_value(value)
    return str(value).strip()


def update_workspace_config(
    key: str,
    value: str,
    workspace_root: Optional[Path] = None,
) -> tuple[str, object]:
    """
    Update a single field in the workspace .ctf_config.json.

    Accepts user-friendly aliases (e.g. 'token', 'url', 'timeout').

    Args:
        key:            Config key or alias (see CONFIG_KEY_ALIASES).
        value:          New value as string (cast to int for numeric fields).
        workspace_root: Workspace root path. Auto-detected if None.

    Returns:
        (canonical_key, coerced_value) — what was actually written.

    Raises:
        FileNotFoundError: Workspace or config file not found.
        ValueError:        Unknown key or invalid numeric value.
    """
    # Resolve alias
    canonical = CONFIG_KEY_ALIASES.get(key.lower().replace("-", "_"))
    if canonical is None:
        valid = sorted(set(CONFIG_KEY_ALIASES.keys()))
        raise ValueError(
            f"Unknown config key {key!r}.\n"
            f"Valid keys: {', '.join(valid)}"
        )

    # Coerce and validate before touching workspace files
    coerced = _validate_and_coerce_workspace_setting(canonical, value)

    # Locate workspace
    root = workspace_root or find_workspace_root()
    if root is None:
        raise FileNotFoundError(
            "No CTF workspace found. Run 'ctf init' first."
        )

    config_path = root / WORKSPACE_CONFIG_FILENAME
    if not os.path.lexists(config_path):
        raise FileNotFoundError(f"{WORKSPACE_CONFIG_FILENAME} not found at {root}")

    # Read → validate → patch → write (rejects symlinks/non-regular files, enforces 0o600)
    with directory_write_lock(root):
        try:
            data = read_safe_json_file(config_path, max_bytes=MAX_CONFIG_JSON_BYTES)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Malformed {WORKSPACE_CONFIG_FILENAME}: {exc}") from exc
        if not isinstance(data, dict):
            raise ValueError(f"Invalid {WORKSPACE_CONFIG_FILENAME}: expected JSON object.")

        old_value = data.get(canonical, "<not set>")
        data[canonical] = coerced

        from ctfshitcli.config_manager import (
            _parse_config_int,
            validate_ctf_name_value,
            validate_ctf_token_value,
            validate_ctf_url_value,
            validate_discord_include_flag_value,
            validate_discord_webhook_value,
            validate_flag_format_value,
            validate_llm_api_key_value,
            validate_log_level_value,
        )

        if "ctf_url" in data:
            validate_ctf_url_value(data["ctf_url"])
        if "ctf_token" in data:
            validate_ctf_token_value(data["ctf_token"])
        if "ctf_name" in data:
            validate_ctf_name_value(data["ctf_name"])
        _parse_config_int(data, "poll_interval", 30, min_value=5, max_value=3600)
        _parse_config_int(data, "api_timeout", 15, min_value=1, max_value=120)
        _parse_config_int(data, "max_retries", 3, min_value=0, max_value=10)
        if "log_level" in data:
            validate_log_level_value(data["log_level"])
        if "discord_webhook_url" in data:
            validate_discord_webhook_value(data["discord_webhook_url"])
        if data.get("discord_include_flag") is not None:
            validate_discord_include_flag_value(data["discord_include_flag"])
        if "llm_api_key" in data:
            validate_llm_api_key_value(data["llm_api_key"])
        if "flag_format" in data:
            validate_flag_format_value(data["flag_format"])

        write_secure_json_file(config_path, data, mode=0o600, max_bytes=MAX_CONFIG_JSON_BYTES)

    if is_sensitive_config_key(canonical):
        logged_new = redact_value(coerced, empty_placeholder="<empty>")
        logged_old = redact_value(old_value, empty_placeholder="<not set>")
        logger.info("Config updated: %s = %s (was %s)", canonical, logged_new, logged_old)
    elif canonical == "ctf_url":
        logged_new = sanitize_url(str(coerced))
        logged_old = "<not set>" if old_value == "<not set>" else sanitize_url(str(old_value))
        logger.info("Config updated: %s = %r (was %r)", canonical, logged_new, logged_old)
    else:
        logger.info(f"Config updated: {canonical} = {coerced!r} (was {old_value!r})")
    return canonical, coerced

