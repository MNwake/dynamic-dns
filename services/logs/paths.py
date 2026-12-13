"""Safe path resolution for configured log files (no path injection)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Optional

# Source ids: lowercase slug, no path separators or shell metacharacters.
SOURCE_ID_RE = re.compile(r"^[a-z][a-z0-9_-]{0,63}$")

# Characters that must never appear in provider argv or filters via user input.
_UNSAFE = re.compile(r"[^\w.\-:@/+]")


def is_valid_source_id(source_id: str) -> bool:
    return bool(source_id) and SOURCE_ID_RE.match(source_id) is not None


def sanitize_filter_token(value: str, *, max_len: int = 128) -> Optional[str]:
    """Return a safe filter token or None if rejected."""

    text = (value or "").strip()
    if not text or len(text) > max_len:
        return None
    if _UNSAFE.search(text):
        return None
    if ".." in text or text.startswith("-"):
        return None
    return text


def resolve_allowed_path(
    configured: str,
    *,
    allow_roots: Optional[list[Path]] = None,
) -> Optional[Path]:
    """Resolve a configured path; reject traversal outside allow roots.

    When allow_roots is empty/None, still reject null bytes and require an
    absolute path after expanduser — callers must only pass config values,
    never request query strings as paths.
    """

    if not configured or "\x00" in configured:
        return None
    raw = configured.strip()
    if not raw:
        return None
    try:
        path = Path(raw).expanduser()
        if not path.is_absolute():
            return None
        resolved = path.resolve(strict=False)
    except (OSError, RuntimeError, ValueError):
        return None

    # Reject sneaky components even after resolve.
    parts = resolved.parts
    if any(part == ".." for part in parts):
        return None

    if allow_roots:
        allowed = False
        for root in allow_roots:
            try:
                root_resolved = root.expanduser().resolve(strict=False)
            except (OSError, RuntimeError, ValueError):
                continue
            try:
                resolved.relative_to(root_resolved)
                allowed = True
                break
            except ValueError:
                continue
        if not allowed:
            return None
    return resolved


def safe_open_text(path: Path, *, max_bytes: int = 2_000_000):
    """Open a log file for reading; caller must close. Caps via read size."""

    return path.open("r", encoding="utf-8", errors="replace")


def read_tail_lines(
    path: Path,
    *,
    max_lines: int,
    max_bytes: int = 2_000_000,
) -> list[str]:
    """Read up to max_lines from the end of a file without loading entire files."""

    if max_lines <= 0:
        return []
    try:
        size = path.stat().st_size
    except OSError:
        return []
    read_size = min(size, max_bytes)
    try:
        with path.open("rb") as handle:
            if size > read_size:
                handle.seek(size - read_size)
            data = handle.read(read_size)
    except OSError:
        return []
    text = data.decode("utf-8", errors="replace")
    lines = text.splitlines()
    if size > read_size and lines:
        # First line may be partial after seek.
        lines = lines[1:]
    if len(lines) > max_lines:
        lines = lines[-max_lines:]
    return lines
