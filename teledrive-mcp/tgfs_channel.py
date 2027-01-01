"""
Telegram-native channel management, smart Auto-Clean, @alias routing,
grouped_id album correlation, forward_origin rules, op_log undo, and
in-channel commands for ManCloud (TGFS).
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import sqlite3


DEFAULT_ALIASES: dict[str, str] = {
    "m": "/Media/Movies",
    "movies": "/Media/Movies",
    "tv": "/Media/Series",
    "an": "/Media/Anime",
    "anime": "/Media/Anime",
    "phy": "/Study/Physics",
    "math": "/Study/Maths",
    "chem": "/Study/Chemistry",
    "bio": "/Study/Biology",
    "pyq": "/Study/PYQs",
    "lec": "/Study/Lectures",
    "docs": "/Docs",
    "apk": "/Apps",
    "books": "/Books",
    "tmp": "/Inbox/Temp",
}

KNOWN_COMMANDS = frozenset(
    {"/find", "/ls", "/stream", "/undo", "/undo_rename", "/alias", "/aliases", "/rule", "/batch", "/help"}
)

_PROTECTED_DOT_RE = re.compile(r"(?<![A-Za-z0-9])(v\d+(?:\.\d+)+|vol\.?\d+)(?![A-Za-z0-9])", re.IGNORECASE)
_BRACKET_PROMO_RE = re.compile(
    r"(?:\[(?:[^\[\]]*(?:@|t\.me|join|hdhub|filmy|movies|backup|telegram|free)[^\[\]]*)\]"
    r"|\((?:[^()]*(?:@|t\.me|join|telegram|free)[^()]*)\)"
    r"|【[^】]*】|★[^★]*★)",
    re.IGNORECASE,
)
_URL_RE = re.compile(r"(?:https?://|t\.me/|bit\.ly/)\S+", re.IGNORECASE)
_HANDLE_RE = re.compile(r"(?:via\s+)?@[A-Za-z0-9]+(?=[_\s.\-\[]|$)", re.IGNORECASE)
_VIDEO_EXTS = {".mp4", ".mkv", ".mov", ".webm", ".avi", ".m4v", ".ts"}
_YEAR_RE = re.compile(r"(?<![(\d])((?:19|20)\d{2})(?![)\d])")


def normalize_channel_path(raw: str) -> str | None:
    cleaned = raw.strip().replace("\\", "/")
    if "\x00" in cleaned:
        return None
    parts = [p.strip() for p in cleaned.split("/") if p.strip()]
    if not parts or any(p in (".", "..") for p in parts):
        return None
    return "/" + "/".join(parts)


def clean_filename(
    raw_name: str,
    *,
    strip_channel_tags: bool = True,
    extra_patterns: list[str] | None = None,
) -> str:
    """Clean messy Telegram forwarded filenames while preserving version numbers, year, quality, and extension."""
    raw = (raw_name or "").replace("\x00", "").replace("/", "_").replace("\\", "_").strip()
    if not raw or raw in (".", ".."):
        return raw

    p = Path(raw)
    ext = p.suffix if (p.suffix and len(p.suffix) <= 12 and " " not in p.suffix) else ""
    stem = raw[: -len(ext)] if ext else raw
    if re.fullmatch(r"tg_\d+", stem):
        return raw

    stem = re.sub(r"[\u200b-\u200f\ufeff]", "", stem)
    stem = _URL_RE.sub(" ", stem)

    if strip_channel_tags:
        stem = _BRACKET_PROMO_RE.sub(" ", stem)
        stem = _HANDLE_RE.sub(" ", stem)
        stem = re.sub(r"\bjoin[_\s]+now\b", " ", stem, flags=re.IGNORECASE)

    for pat in extra_patterns or []:
        if not pat:
            continue
        try:
            stem = re.sub(pat, " ", stem, flags=re.IGNORECASE)
        except re.error:
            stem = stem.replace(pat, " ")

    # Protect version tokens like v1.23.1 before turning dots/underscores into spaces
    protected: list[str] = []

    def _stash(m: re.Match) -> str:
        protected.append(m.group(0))
        return f"\x01PROT{len(protected) - 1}\x01"

    stem = _PROTECTED_DOT_RE.sub(_stash, stem)
    stem = stem.replace("_", " ").replace(".", " ")
    for idx, val in enumerate(protected):
        stem = stem.replace(f"\x01PROT{idx}\x01", val)

    stem = re.sub(r"\s*-\s*$", "", re.sub(r"^\s*-\s*", "", stem))
    stem = re.sub(r"\s{2,}", " ", stem).strip(" .-")

    if ext.lower() in _VIDEO_EXTS:
        stem = _YEAR_RE.sub(r"(\1)", stem)

    if not stem:
        return ""
    return f"{stem}{ext}"


def extract_fwd_origin(msg) -> tuple[str, str]:
    """Return (fwd_origin_key, display_name) from msg.fwd_from without any network calls."""
    fwd = getattr(msg, "fwd_from", None)
    if not fwd:
        return "", ""
    fid = getattr(fwd, "from_id", None)
    if fid is not None:
        if hasattr(fid, "channel_id") and fid.channel_id:
            return f"ch:{int(fid.channel_id)}", f"ch:{int(fid.channel_id)}"
        if hasattr(fid, "user_id") and fid.user_id:
            return f"usr:{int(fid.user_id)}", f"usr:{int(fid.user_id)}"
        if hasattr(fid, "chat_id") and fid.chat_id:
            return f"chat:{int(fid.chat_id)}", f"chat:{int(fid.chat_id)}"
    fname = (getattr(fwd, "from_name", None) or "").strip()
    if fname:
        norm_name = re.sub(r"\s+", " ", fname.lower())
        return f"name:{norm_name}", fname
    return "", ""


def extract_media_uid(msg) -> str:
    """Extract stable zero-download Telegram media ID (doc:<id> or photo:<id>)."""
    doc = getattr(msg, "document", None)
    if doc is not None and getattr(doc, "id", None):
        return f"doc:{int(doc.id)}"
    photo = getattr(msg, "photo", None)
    if photo is not None and getattr(photo, "id", None):
        return f"photo:{int(photo.id)}"
    media = getattr(msg, "media", None)
    if media is not None:
        mdoc = getattr(media, "document", None)
        if mdoc is not None and getattr(mdoc, "id", None):
            return f"doc:{int(mdoc.id)}"
        mphoto = getattr(media, "photo", None)
        if mphoto is not None and getattr(mphoto, "id", None):
            return f"photo:{int(mphoto.id)}"
    return ""


def load_aliases(conn: sqlite3.Connection) -> tuple[dict[str, str], str]:
    """Return (aliases_map, default_dir)."""
    merged = dict(DEFAULT_ALIASES)
    default_dir = "/Forwarded"
    for row in conn.execute("SELECT alias, target_dir FROM aliases").fetchall():
        key = row["alias"].lstrip("@").lower()
        if key == "__default__":
            default_dir = row["target_dir"] or "/Forwarded"
        else:
            merged[key] = row["target_dir"]
    return merged, default_dir


def resolve_alias_dir(token: str, aliases_map: dict[str, str]) -> str | None:
    """Resolve '@alias' or '@alias/Subfolder' (or '#alias') to a normalized folder path."""
    if not token or token[0] not in ("@", "#"):
        return None
    body = token[1:].strip("/")
    if not body:
        return None
    head, *rest = body.split("/", 1)
    base = aliases_map.get(head.lower())
    if not base:
        return None
    if rest:
        return normalize_channel_path(f"{base}/{rest[0]}")
    return normalize_channel_path(base)


def parse_directive_line(
    first_line: str,
    aliases_map: dict[str, str],
) -> dict:
    """
    Parse caption or rn: directive into:
      {explicit_path, explicit_is_dir, target_dir, custom_name, tags}
    """
    line = (first_line or "").strip()
    out = {
        "explicit_path": None,
        "explicit_is_dir": False,
        "target_dir": None,
        "custom_name": None,
        "tags": [],
    }
    if not line:
        return out

    if line.startswith("tgfs://"):
        raw = line[len("tgfs://"):].strip()
        if raw.endswith("/") or raw == "":
            out["target_dir"] = normalize_channel_path(raw) or "/"
            out["explicit_is_dir"] = True
        else:
            out["explicit_path"] = normalize_channel_path(raw)
        return out
    if line.startswith("tgfs:"):
        raw = line[len("tgfs:"):].strip()
        if raw.endswith("/") or raw == "":
            out["target_dir"] = normalize_channel_path(raw) or "/"
            out["explicit_is_dir"] = True
        else:
            out["explicit_path"] = normalize_channel_path(raw)
        return out
    if line.startswith("/") and len(line) < 512 and (line.endswith("/") or "." in line.rsplit("/", 1)[-1]):
        if line.endswith("/"):
            out["target_dir"] = normalize_channel_path(line) or "/"
            out["explicit_is_dir"] = True
        else:
            out["explicit_path"] = normalize_channel_path(line)
        return out

    # Supports '@phy | Ray Optics Notes' or '@m/SciFi | Interstellar (2014) #4k'
    if "|" in line:
        left, right = [part.strip() for part in line.split("|", 1)]
        for tok in left.split():
            if tok.startswith("@"):
                adir = resolve_alias_dir(tok, aliases_map)
                if adir:
                    out["target_dir"] = adir
            elif tok.startswith("#") and len(tok) > 1:
                tag = tok[1:].lower()
                out["tags"].append(tag)
                if out["target_dir"] is None:
                    adir = resolve_alias_dir(tok, aliases_map)
                    if adir:
                        out["target_dir"] = adir
        title_parts = []
        for tok in right.split():
            if tok.startswith("#") and len(tok) > 1:
                out["tags"].append(tok[1:].lower())
            elif tok.startswith("@") and resolve_alias_dir(tok, aliases_map):
                out["target_dir"] = resolve_alias_dir(tok, aliases_map)
            else:
                title_parts.append(tok)
        if title_parts:
            out["custom_name"] = " ".join(title_parts)
        return out

    # Inline tokens: 'Inception (2010) @m #hd' or '@phy' or '#phy'
    tokens = line.split()
    name_tokens: list[str] = []
    has_directive_token = False
    for tok in tokens:
        if tok.startswith("@"):
            adir = resolve_alias_dir(tok, aliases_map)
            if adir:
                out["target_dir"] = adir
                has_directive_token = True
                continue
        elif tok.startswith("#") and len(tok) > 1:
            tag = tok[1:].lower()
            out["tags"].append(tag)
            has_directive_token = True
            if out["target_dir"] is None:
                adir = resolve_alias_dir(tok, aliases_map)
                if adir:
                    out["target_dir"] = adir
            continue
        elif tok.startswith("/") and tok.endswith("/") and len(tok) > 1:
            ndir = normalize_channel_path(tok)
            if ndir:
                out["target_dir"] = ndir
                has_directive_token = True
                continue
        name_tokens.append(tok)

    if has_directive_token and name_tokens:
        out["custom_name"] = " ".join(name_tokens)
    return out


def disambiguate_path(conn: sqlite3.Connection, remote_path: str) -> tuple[str, bool]:
    """Return (available_path, collided) using ' (2)' suffix if remote_path already exists."""
    if not conn.execute("SELECT 1 FROM files WHERE remote_path = ?", (remote_path,)).fetchone():
        return remote_path, False
    p = Path(remote_path)
    idx = 2
    while True:
        cand = str(p.with_name(f"{p.stem} ({idx}){p.suffix}")).replace("\\", "/")
        if not conn.execute("SELECT 1 FROM files WHERE remote_path = ?", (cand,)).fetchone():
            return cand, True
        idx += 1


def record_op(
    conn: sqlite3.Connection,
    op_type: str,
    payload: dict,
    summary: str,
    *,
    batch_id: str = "",
) -> int:
    now = datetime.now(timezone.utc).isoformat()
    cur = conn.execute(
        "INSERT INTO op_log (batch_id, op_type, payload_json, summary, undone, created_at) VALUES (?, ?, ?, ?, 0, ?)",
        (batch_id, op_type, json.dumps(payload), summary, now),
    )
    row_id = int(cur.lastrowid)
    conn.execute("DELETE FROM op_log WHERE id <= ?", (row_id - 100,))
    return row_id


def resolve_msg_raw_filename(msg, first_line: str = "", has_directive: bool = False) -> str:
    raw_fname = (getattr(getattr(msg, "file", None), "name", None) or "").strip().replace("/", "_").replace("\\", "_").replace("\x00", "")
    if raw_fname not in ("", ".", ".."):
        return raw_fname
    ext = getattr(getattr(msg, "file", None), "ext", None) or ""
    if first_line and not has_directive and not first_line.startswith(("tgfs:", "/")) and len(first_line) <= 80 and "/" not in first_line:
        stem = re.sub(r'[<>:"/\\|?*\x00-\x1f]+', "_", first_line).strip(" .")
        if stem:
            return stem if (ext and stem.lower().endswith(ext.lower())) else f"{stem}{ext}"
    return f"tg_{msg.id}{ext}"


def apply_custom_name_preserving_ext(custom_name: str, fallback_ext: str) -> str:
    cleaned = custom_name.strip().replace("\r", "").replace("\n", " ").replace("/", "_").replace("\\", "_").replace("\x00", "")
    if not cleaned:
        return ""
    suf = Path(cleaned).suffix
    has_real_ext = bool(suf and (suf.lower() == fallback_ext.lower() or re.fullmatch(r"\.[A-Za-z][A-Za-z0-9]{0,5}", suf)))
    if fallback_ext and not has_real_ext:
        return f"{cleaned}{fallback_ext}"
    return cleaned


def undo_last_op(conn: sqlite3.Connection, *, rename_only: bool = False, mark_dirty_fn=None) -> dict:
    """Revert the latest non-undone operation (or entire batch_id) in op_log."""
    where_extra = "AND op_type IN ('rename', 'auto_clean')" if rename_only else ""
    last = conn.execute(
        f"SELECT * FROM op_log WHERE undone = 0 {where_extra} ORDER BY id DESC LIMIT 1"
    ).fetchone()
    if not last:
        return {"undone": False, "message": "Nothing to undo."}

    batch_id = last["batch_id"] or ""
    if batch_id and not rename_only:
        rows = conn.execute(
            "SELECT * FROM op_log WHERE undone = 0 AND batch_id = ? ORDER BY id DESC",
            (batch_id,),
        ).fetchall()
    else:
        rows = [last]

    reverted: list[str] = []
    touched_paths: list[str] = []
    now = datetime.now(timezone.utc).isoformat()
    for r in rows:
        payload = json.loads(r["payload_json"])
        op_type = r["op_type"]
        did_row = False
        if op_type in ("rename", "auto_clean"):
            cur_path = payload.get("new_path")
            old_path = payload.get("old_path")
            mid = payload.get("msg_id")
            row = conn.execute("SELECT remote_path FROM files WHERE remote_path = ?", (cur_path,)).fetchone() if cur_path else None
            if not row and mid:
                row = conn.execute("SELECT remote_path FROM files WHERE msg_id = ? AND kind = 'file' LIMIT 1", (int(mid),)).fetchone()
            if row and old_path:
                actual_cur = row["remote_path"]
                target_back, _ = disambiguate_path(conn, old_path) if actual_cur != old_path else (old_path, False)
                if "old_tags" in payload:
                    conn.execute(
                        "UPDATE files SET remote_path = ?, tags = ? WHERE remote_path = ?",
                        (target_back, json.dumps(payload["old_tags"]), actual_cur),
                    )
                else:
                    conn.execute(
                        "UPDATE files SET remote_path = ? WHERE remote_path = ?",
                        (target_back, actual_cur),
                    )
                reverted.append(f"{actual_cur} -> {target_back}")
                touched_paths.extend([actual_cur, target_back])
                did_row = True
        elif op_type == "index":
            target = payload.get("remote_path")
            mid = payload.get("msg_id")
            row = conn.execute("SELECT * FROM files WHERE remote_path = ?", (target,)).fetchone() if target else None
            if not row and mid:
                row = conn.execute("SELECT * FROM files WHERE msg_id = ? AND kind = 'file' LIMIT 1", (int(mid),)).fetchone()
            if row:
                rd = dict(row)
                conn.execute(
                    """
                    INSERT INTO trash
                    (remote_path, kind, msg_id, msg_ids, part_sizes, size, sha256, encrypted, tags, topic_id, archive_entries, media_meta, thumb_path, created_at, trashed_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        rd["remote_path"], rd["kind"], rd["msg_id"], rd["msg_ids"], rd["part_sizes"],
                        rd["size"], rd["sha256"], rd["encrypted"], rd["tags"], rd["topic_id"],
                        rd["archive_entries"], rd["media_meta"], rd["thumb_path"], rd["created_at"], now,
                    ),
                )
                conn.execute("DELETE FROM files WHERE remote_path = ?", (rd["remote_path"],))
                reverted.append(f"trashed {rd['remote_path']}")
                touched_paths.append(rd["remote_path"])
                did_row = True
        if did_row:
            conn.execute("UPDATE op_log SET undone = 1 WHERE id = ?", (r["id"],))

    if reverted and mark_dirty_fn:
        mark_dirty_fn(conn)
    return {"undone": bool(reverted), "count": len(reverted), "reverted": reverted, "touched_paths": touched_paths}


@dataclass
class AlbumBuffer:
    grouped_id: int
    messages: list = field(default_factory=list)
    first_seen: float = 0.0
    timer_task: asyncio.Task | None = None
