#!/usr/bin/env python3
"""
File Sieve — lightweight duplicate finder + file organizer.

Stdlib only. Run the GUI with no arguments, or use it as a CLI:

    python file_sieve.py                       # GUI
    python file_sieve.py C:\\Photos --json dupes.json
    python file_sieve.py C:\\Downloads --organize --dest C:\\Sorted --dry-run
    python file_sieve.py C:\\Downloads --organize --dest C:\\Sorted --apply

Safety model
------------
* Duplicate detection is size -> partial-hash -> full SHA-256, so identical
  bytes are required before anything is called a duplicate.
* "Protected" files are never offered for moving/deleting while strict
  protection is on (the default): executables/libraries, system folders,
  dependency/VCS dirs (node_modules, .git, venv, ...), app bundles, and any
  file living inside a folder that looks like an installed application or a
  code project (an .exe next to .dlls, a *_Data folder, package.json + ...
  Moving those files is how apps break, so Sieve leaves them alone and
  explains why in the Protected tab.
* Deletes go to the Recycle Bin on Windows (undoable).
* Organizing writes a timestamped manifest so the last run can be undone.
* Empty folder trees (subtrees with no files at all) are reported whole —
  deleting one removes the entire tree bottom-up with rmdir only, after
  re-verifying it is still empty. The scan root itself is never proposed.
* Dry-run/preview is the default for organize plans and deletions.
* Optional whole-drive hunt (`--system-scan` / GUI checkbox) for executables
  mimicking genuine Windows system filenames: exact-name impostors in the
  wrong place, typosquats (edit distance, leetspeak, homoglyphs), deceptive
  double extensions and RTLO spoofing — cross-checked by SHA-256 comparison
  against the genuine system copies on the same drive and by Authenticode
  signature verification, with file-size deltas and version-metadata
  (company/author/description/version) differences, plus free Microsoft
  Learn / VirusTotal lookup links per finding. Findings are *potential*
  threats to investigate,
  not verdicts; Windows' own component stores (WinSxS, DriverStore, …) and
  genuine system directories are whitelisted by location.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import queue
import re
import shutil
import sys
import threading
import time
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

# --------------------------------------------------------------------------
# Categorisation
# --------------------------------------------------------------------------

# Categories are deliberately finer than "Audio"/"Other" dumps:
#  * GIFs are animated — never mixed with still photos (Images).
#  * Music (songs: mp3/flac/aac/ogg…) is separated from Voice (recordings:
#    wav/amr/opus/m4a voice notes…). This is an extension-based heuristic —
#    "By extension" mode is the purely mechanical alternative.
#  * Fonts/Ebooks/Databases/Disc Images keep those file types out of Other,
#    and whatever still lands in Other is subfoldered by extension
#    (Other/XYZ/…, Other/NO_EXT/…) instead of one flat dumping ground.
CATEGORIES: list[tuple[str, set[str]]] = [
    ("Images", {".jpg", ".jpeg", ".png", ".webp", ".bmp", ".svg", ".tif", ".tiff",
                ".heic", ".heif", ".avif", ".ico", ".raw", ".cr2", ".nef", ".arw", ".dng"}),
    ("GIFs", {".gif"}),
    ("PDFs", {".pdf"}),
    ("ZIPs", {".zip", ".rar", ".7z", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".lz4",
              ".cab", ".arj"}),
    ("Disc Images", {".iso", ".img", ".dmg", ".toast"}),
    ("Music", {".mp3", ".flac", ".ogg", ".aac", ".wma", ".aiff", ".aif", ".alac",
               ".ape", ".wv", ".mka"}),
    ("Voice", {".wav", ".wave", ".amr", ".opus", ".oga", ".m4a", ".caf", ".voc",
               ".dvf", ".msv"}),
    ("Video", {".mp4", ".mkv", ".avi", ".mov", ".wmv", ".webm", ".flv", ".m4v", ".mpg", ".mpeg"}),
    ("Docs", {".doc", ".docx", ".txt", ".md", ".rtf", ".odt", ".pages", ".xls", ".xlsx", ".csv",
              ".ods", ".ppt", ".pptx", ".odp", ".key"}),
    ("Ebooks", {".epub", ".mobi", ".azw3", ".ibooks"}),
    ("Fonts", {".ttf", ".otf", ".woff", ".woff2", ".eot"}),
    ("Databases", {".db", ".sqlite", ".sqlite3", ".mdb", ".accdb"}),
    ("Code", {".py", ".js", ".ts", ".tsx", ".jsx", ".html", ".htm", ".css", ".java", ".c", ".h",
              ".cpp", ".hpp", ".cs", ".rs", ".go", ".rb", ".php", ".sh", ".ps1", ".json", ".yaml",
              ".yml", ".toml", ".xml", ".sql", ".vue", ".kt", ".swift"}),
]
EXT_TO_CATEGORY = {ext: name for name, exts in CATEGORIES for ext in exts}

PROTECTED_EXTS = {
    ".exe", ".dll", ".so", ".dylib", ".sys", ".drv", ".com", ".msi", ".ko", ".ocx",
    ".scr", ".vxd", ".bat", ".cmd", ".jar", ".war", ".ear", ".app", ".deb", ".rpm",
}
# Dirs that are always app internals / dependencies / VCS — never sifted into.
BLOCKED_PARTS = {
    "node_modules", "__pycache__", ".git", ".svn", ".hg", ".venv", "venv", "env",
    ".idea", ".tox", ".mypy_cache", ".pytest_cache", "$recycle.bin",
    "system volume information", ".next", "target",  # rust/java build outputs
}
PROJECT_MARKERS = {
    "package.json", "pyproject.toml", "setup.py", "setup.cfg", "go.mod", "cargo.toml",
    "pom.xml", "build.gradle", "build.gradle.kts", "composer.json", "gemfile",
    "requirements.txt", "dockerfile", "makefile", "cmakelists.txt",
}
PROTECTED_FILENAMES = {
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "cargo.lock",
    "gemfile.lock", "composer.lock", ".env", "pyvenv.cfg",
}
SYSTEM_FIRST_PARTS = {
    "windows", "winnt", "program files", "program files (x86)", "programdata",
    "boot", "recovery", "usr", "bin", "sbin", "etc", "proc", "sys", "dev",
    "system", "library", "applications",
}


def category_for(path: Path) -> str:
    name = path.name.lower()
    if name.endswith(".tar.gz"):
        return "ZIPs"
    return EXT_TO_CATEGORY.get(path.suffix.lower(), "Other")


def extension_label(path: Path) -> str:
    name = path.name.lower()
    if name.endswith(".tar.gz"):
        return "TAR.GZ"
    suffix = path.suffix.lower().lstrip(".")
    return suffix.upper() if suffix else "NO_EXT"


# Files carry their provenance in their path and name: WhatsApp exports are
# "IMG-20240101-WA0001.jpg" under a WhatsApp folder, camera photos are
# IMG_1234 / PXL_… under DCIM, screenshots say so in folder and filename.
# When a source is recognisable, organizing keeps files grouped by it
# (Images/WhatsApp/, Images/Screenshots/, Images/Camera Roll/, …) instead
# of flattening everything into one undifferentiated Images folder.
_WHATSAPP_NAME_RE = re.compile(r"^(img|vid|ptt|aud|doc|stk)-.*-wa\d*(?=\.|$)")
_SCREENSHOT_NAME_RE = re.compile(r"^(screenshot|screen shot|screen capture|screencapture)[ _\-(\[]")
_CAMERA_NAME_RE = re.compile(
    r"^(img[_-]\d{3,}|dsc[_-]?\d|pxl_\d|mvimg_|sam_|sdc2|wp_\d|dscn\d|\d{8}_\d{6})")


def detect_source(path: Path) -> str | None:
    """Best-effort provenance label from path components + filename pattern.

    Returns "WhatsApp" / "Telegram" / "Signal" / "Screenshots" /
    "Camera Roll", or None when nothing recognisable applies.
    """
    parts = [str(p).lower() for p in path.parts]
    name = path.name.lower()
    if any("whatsapp" in p for p in parts) or _WHATSAPP_NAME_RE.match(name):
        return "WhatsApp"
    if any("telegram" in p for p in parts):
        return "Telegram"
    if any("signal" in p and "messenger" in p or p.strip() == "signal" for p in parts):
        return "Signal"
    if any("screenshot" in p for p in parts) or _SCREENSHOT_NAME_RE.match(name):
        return "Screenshots"
    if any(p.strip() in ("dcim", "camera roll") or "camera roll" in p for p in parts) \
            or _CAMERA_NAME_RE.match(name):
        return "Camera Roll"
    return None


def _is_voice_context(path: Path) -> bool:
    """Voice-note clues: recorder/message folders or WhatsApp PTT- names."""
    parts = [str(p).lower() for p in path.parts]
    name = path.name.lower()
    return any("voice" in p for p in parts) or name.startswith("ptt-")


def human_size(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


# --------------------------------------------------------------------------
# Protection heuristics — "don't break the app"
# --------------------------------------------------------------------------

def _key(p) -> str:
    s = str(p)
    return s.casefold() if os.name == "nt" else s


def _is_system_path(path: Path) -> bool:
    parts = [str(p).strip("\\/").lower() for p in path.absolute().parts]
    # First real components after the anchor (C:\ or /).
    head = [p for p in parts if p not in ("", ":")][:2]
    if head and head[0] in SYSTEM_FIRST_PARTS:
        return True
    # Any clearly-system folder anywhere (e.g. a backed-up Windows tree).
    return any(p in {"$recycle.bin", "system volume information", "recovery", "boot"}
               for p in parts)


class Protector:
    """Decides whether moving/deleting a file could break something."""

    def __init__(self, root: Path | None = None):
        self.root = Path(root).absolute() if root else None
        self._dir_cache: dict[str, str | None] = {}

    # -- per-directory "is this an app/project folder?" detection ----------
    def _dir_reason(self, directory: Path) -> str | None:
        key = _key(directory)
        if key in self._dir_cache:
            return self._dir_cache[key]
        reason = self._detect_app_dir(directory)
        self._dir_cache[key] = reason
        return reason

    @staticmethod
    def _detect_app_dir(directory: Path) -> str | None:
        try:
            names = os.listdir(directory)
        except OSError:
            return None
        lower = {n.lower() for n in names}
        name_set = {n.casefold() for n in names}
        exes = [n for n in names if n.lower().endswith((".exe", ".app"))]
        dlls = [n for n in names if n.lower().endswith((".dll", ".so", ".dylib"))]
        dir_name = directory.name.lower()

        # Unity build:  MyGame.exe + MyGame_Data\
        if exes and any(n.lower().endswith("_data") for n in names):
            return "Unity/application folder (executable + *_Data) — its files belong together"
        # Electron:     App.exe + resources\app.asar
        if exes and "resources" in lower and (directory / "resources" / "app.asar").exists():
            return "Electron app folder — its files belong together"
        # Portable/installed app sitting flat in this folder.
        if exes and dlls:
            return "Application folder (executable(s) alongside libraries) — moving files can break it"
        # Folder named after the program inside it:  Spotify\Spotify.exe
        if dir_name and any(Path(e).stem.lower() == dir_name for e in exes):
            return "Application folder named after its program — its files belong together"
        if "pyvenv.cfg" in lower:
            return "Python virtual environment — imports break if files move"
        if ".git" in lower:
            return "Code repository (.git present) — moving files can break the project"
        if lower & PROJECT_MARKERS:
            marker = sorted(lower & PROJECT_MARKERS)[0]
            return f"Code project folder ({marker} present) — moving files can break the project"
        if any(n.lower().endswith((".sln", ".csproj", ".fsproj")) for n in names):
            return "Visual Studio solution/project folder — moving files can break the project"
        if "package.json" in lower and "node_modules" in lower:
            return "Node application folder — its files belong together"
        return None

    def check(self, path: Path) -> str | None:
        """Return a protection reason, or None if the file is safe to touch."""
        p = Path(path)
        low_parts = [str(x).lower() for x in p.absolute().parts]

        if p.suffix.lower() in PROTECTED_EXTS:
            return "Executable/library/installer file — programs need it where it is"
        if p.name.lower() in PROTECTED_FILENAMES or p.suffix.lower() == ".lock":
            return "App configuration/lock file — its program expects it here"
        if any(part.endswith(".app") for part in low_parts):
            return "Inside a macOS .app bundle — moving files breaks the app"
        blocked = [part for part in low_parts if part in BLOCKED_PARTS]
        if blocked:
            return f"Inside '{blocked[0]}' (dependencies / VCS / cache internals)"
        if _is_system_path(p):
            return "System folder — Windows/macOS manages these files"

        # File named after a sibling executable: MyApp.ini next to MyApp.exe
        try:
            siblings = os.listdir(p.parent)
        except OSError:
            siblings = []
        stem = p.stem.lower()
        if any(Path(s).stem.lower() == stem and s.lower().endswith((".exe", ".app"))
               for s in siblings):
            return "Data/config file named after its program — the program expects it beside the .exe"

        # Walk ancestors up to (and including) the scan root.
        cur = p.parent.absolute()
        while True:
            reason = self._dir_reason(cur)
            if reason:
                return reason
            if self.root is not None and _key(cur) == _key(self.root):
                break
            if self.root is not None and _key(self.root) not in { _key(a) for a in cur.parents }:
                break
            if cur.parent == cur:
                break
            cur = cur.parent
        return None


# --------------------------------------------------------------------------
# Scanning + duplicate detection
# --------------------------------------------------------------------------

class ScanCancelled(Exception):
    pass


@dataclass
class FileInfo:
    path: Path
    size: int
    mtime: float

    @property
    def category(self) -> str:
        return category_for(self.path)


@dataclass
class DupGroup:
    digest: str
    size: int
    files: list[FileInfo] = field(default_factory=list)

    @property
    def wasted(self) -> int:
        return self.size * max(0, len(self.files) - 1)


@dataclass
class EmptyTree:
    """A maximal subtree containing no files at all — only (nested) empty folders.

    `path` is the topmost such folder; deleting the tree removes it and every
    empty folder under it. The scan root itself is never proposed.
    """
    path: Path
    folder_count: int = 1                 # folders in the tree, including `path`
    protected_reason: str | None = None   # set when an app/project/system owns it

    def __str__(self) -> str:
        return str(self.path)


@dataclass
class NameLookalikeGroup:
    """Files whose names differ only by a copy/download suffix
    (`image.jpg` vs `image (1).jpg` vs `Copy of image.jpg`).

    The name resemblance is only a hint — `verdict` is decided by size and
    SHA-256: "identical" means the bytes provably match (a normal duplicate);
    "different" means the contents differ despite the names, so both copies
    may be wanted (an edit, a recompression, a different crop…).
    """
    normalized_name: str                       # e.g. "imageme1.jpg"
    files: list[FileInfo] = field(default_factory=list)
    hashes: dict[str, str] = field(default_factory=dict)  # str(path) -> sha256 (when computed)
    verdict: str = ""                          # "identical" | "different" | "mixed"

    @property
    def identical(self) -> bool:
        return self.verdict == "identical"

    def identical_subgroups(self) -> list[list[FileInfo]]:
        """Subsets of files sharing both size and (computed) hash."""
        by_hash: dict[tuple[int, str], list[FileInfo]] = defaultdict(list)
        for f in self.files:
            digest = self.hashes.get(str(f.path))
            if digest:
                by_hash[(f.size, digest)].append(f)
        return [fs for fs in by_hash.values() if len(fs) > 1]


@dataclass
class ScanResult:
    root: Path
    files: list[FileInfo] = field(default_factory=list)
    groups: list[DupGroup] = field(default_factory=list)
    name_lookalikes: list[NameLookalikeGroup] = field(default_factory=list)
    empty_trees: list[EmptyTree] = field(default_factory=list)
    protected: dict[str, str] = field(default_factory=dict)  # str(path) -> reason
    skipped_dirs: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    elapsed: float = 0.0
    cancelled: bool = False

    @property
    def total_size(self) -> int:
        return sum(f.size for f in self.files)

    @property
    def wasted_size(self) -> int:
        return sum(g.wasted for g in self.groups)

    @property
    def empty_folder_count(self) -> int:
        return sum(t.folder_count for t in self.empty_trees)


def _is_hidden(path: Path, name: str) -> bool:
    if name.startswith(".") and name not in (".", ".."):
        return True
    try:  # Windows FILE_ATTRIBUTE_HIDDEN
        return bool(getattr(path.stat(follow_symlinks=False), "st_file_attributes", 0) & 0x2)
    except (AttributeError, OSError):
        return False


def _hash(path: Path, limit: int | None = None, tail: int = 0, errors: list[str] | None = None,
          cancel: threading.Event | None = None) -> str | None:
    h = hashlib.sha256()
    try:
        size = path.stat().st_size
        with open(path, "rb") as fh:
            if limit is None:
                while True:
                    if cancel is not None and cancel.is_set():
                        raise ScanCancelled()
                    chunk = fh.read(1024 * 256)
                    if not chunk:
                        break
                    h.update(chunk)
            else:
                h.update(fh.read(limit))
                if tail and size > limit:
                    fh.seek(max(limit, size - tail))
                    h.update(fh.read(tail))
    except ScanCancelled:
        raise
    except OSError as exc:
        if errors is not None:
            errors.append(f"{path}: {exc}")
        return None
    return h.hexdigest()


def _build_empty_trees(root_path: Path, all_dirs: list[Path], content_dirs: set[str],
                       protector: Protector | None = None) -> list[EmptyTree]:
    """Topmost file-less subtrees under `root_path` (the root itself excluded)."""
    fileless = [d for d in all_dirs
                if _key(d) != _key(root_path) and _key(d) not in content_dirs]
    if not fileless:
        return []
    fileless_keys = {_key(d) for d in fileless}
    # Parent -> visited-children map, for counting each tree's folders in O(n).
    children: dict[str, list[Path]] = defaultdict(list)
    seen = {_key(d) for d in all_dirs}
    for d in all_dirs:
        if _key(d.parent) in seen and _key(d) != _key(root_path):
            children[_key(d.parent)].append(d)

    def subtree_count(start: Path) -> int:
        count, stack = 0, [start]
        while stack:
            count += 1
            stack.extend(children.get(_key(stack.pop()), []))
        return count

    trees: list[EmptyTree] = []
    for d in sorted(fileless, key=lambda p: str(p)):
        if _key(d.parent) in fileless_keys:
            continue  # nested inside a bigger empty tree — the topmost one represents it
        reason = protector.check(d) if protector is not None else None
        trees.append(EmptyTree(path=d, folder_count=subtree_count(d),
                               protected_reason=reason))
    return trees


def _find_duplicate_groups(files: list[FileInfo], min_size: int = 0,
                           progress=None, cancel: threading.Event | None = None,
                           errors: list[str] | None = None) -> list[DupGroup]:
    """Group byte-identical files: size -> partial hash -> full SHA-256."""
    if errors is None:
        errors = []

    def check_cancel():
        if cancel is not None and cancel.is_set():
            raise ScanCancelled()

    by_size: dict[int, list[FileInfo]] = defaultdict(list)
    for f in files:
        if f.size >= max(min_size, 0):
            by_size[f.size].append(f)
    candidates = {s: fs for s, fs in by_size.items() if len(fs) > 1}

    # Stage 2: partial hash (head + tail) — cheaply splits most groups.
    stage2: dict[tuple[int, str], list[FileInfo]] = defaultdict(list)
    full_cache: dict[str, str] = {}
    items = list(candidates.items())
    for i, (size, group_files) in enumerate(items):
        check_cancel()
        for f in group_files:
            if f.size == 0:
                digest = hashlib.sha256(b"").hexdigest()
            elif f.size <= 256 * 1024:
                digest = _hash(f.path, errors=errors, cancel=cancel)
                if digest:
                    full_cache[str(f.path)] = digest
            else:
                digest = _hash(f.path, limit=65536, tail=65536,
                               errors=errors, cancel=cancel)
            if digest:
                stage2[(size, digest)].append(f)
        if progress:
            progress("Comparing file contents (1/2)", i + 1, len(items))

    # Stage 3: full SHA-256 for the survivors.
    stage3: dict[tuple[int, str], list[FileInfo]] = defaultdict(list)
    survivors = [fs for fs in stage2.values() if len(fs) > 1]
    for i, group_files in enumerate(survivors):
        check_cancel()
        for f in group_files:
            digest = full_cache.get(str(f.path)) or _hash(f.path, errors=errors, cancel=cancel)
            if digest:
                stage3[(f.size, digest)].append(f)
        if progress:
            progress("Comparing file contents (2/2)", i + 1, len(survivors))

    groups = [DupGroup(digest=d, size=s, files=sorted(fs, key=lambda x: str(x.path)))
              for (s, d), fs in stage3.items() if len(fs) > 1]
    groups.sort(key=lambda g: (-g.wasted, -g.size))
    return groups


# Copy/download suffixes browsers and file managers append. Deliberately
# NOT stripped: trailing digits alone (`photo1` vs `photo2` are different
# photos), underscores/dates, or any other part of the real name.
_COPY_SUFFIX_RE = re.compile(
    r"(\s*\(\d+\)|\s*-\s*copy|\s+copy|[_-]copy|[_-]duplicate|\s*\(\d+\)\s*-\s*copy)$")
_COPY_PREFIX_RE = re.compile(r"^copy of\s+", re.IGNORECASE)


def normalize_name_for_duplicates(filename: str) -> tuple[str, str]:
    """(normalized stem, extension) for copy-name grouping.

    `imageMe1 (1).JPG` -> (`imageme1`, `.jpg`); `Copy of report - Copy.pdf`
    -> (`report`, `.pdf`); `photo2.jpg` stays (`photo2`, `.jpg`).
    """
    p = Path(filename)
    stem, ext = p.stem.lower(), p.suffix.lower()
    if filename.lower().endswith(".tar.gz"):
        stem, ext = p.name[:-7].lower(), ".tar.gz"
    stem = stem.strip().rstrip(".")
    stem = _COPY_PREFIX_RE.sub("", stem)
    while True:
        stripped = _COPY_SUFFIX_RE.sub("", stem).strip().rstrip(".")
        if stripped == stem:
            break
        stem = stripped
    return stem, ext


def detect_name_lookalikes(files: list[FileInfo],
                         known_hashes: dict[str, str] | None = None,
                         errors: list[str] | None = None,
                         cancel: threading.Event | None = None) -> list[NameLookalikeGroup]:
    """Group files whose names differ only by a copy suffix, then verify
    each group by size and SHA-256 (hashes computed only when sizes match,
    or reused from duplicate detection when available)."""
    if errors is None:
        errors = []
    known_hashes = known_hashes or {}
    grouped: dict[tuple[str, str], list[FileInfo]] = defaultdict(list)
    for f in files:
        stem, ext = normalize_name_for_duplicates(f.path.name)
        if stem:
            grouped[(stem, ext)].append(f)

    groups: list[NameLookalikeGroup] = []
    for (stem, ext), members in sorted(grouped.items()):
        if len(members) < 2 or len({m.path.name.lower() for m in members}) < 2:
            continue  # same filename in different folders is plain duplicate territory
        members.sort(key=lambda f: str(f.path))
        group = NameLookalikeGroup(normalized_name=f"{stem}{ext}", files=members)
        sizes = {m.size for m in members}
        if len(sizes) == 1:
            for m in members:
                if cancel is not None and cancel.is_set():
                    raise ScanCancelled()
                digest = known_hashes.get(str(m.path)) or _hash(
                    m.path, errors=errors, cancel=cancel)
                if digest:
                    group.hashes[str(m.path)] = digest
            distinct = {group.hashes.get(str(m.path)) for m in members}
            if None not in distinct and len(distinct) == 1:
                group.verdict = "identical"
            elif group.identical_subgroups():
                group.verdict = "mixed"  # some copies identical, at least one differs
            else:
                group.verdict = "different"
        else:
            # Different sizes prove not-all-identical without reading a byte;
            # identical pairs may still hide inside (via already-known hashes).
            for m in members:  # reuse any hashes duplicate detection already computed
                if str(m.path) in known_hashes:
                    group.hashes[str(m.path)] = known_hashes[str(m.path)]
            group.verdict = "mixed" if group.identical_subgroups() else "different"
        groups.append(group)
    groups.sort(key=lambda g: (g.verdict != "different", g.normalized_name))
    return groups


def scan_root(root: str | Path, *, min_size: int = 0, include_hidden: bool = False,
              follow_symlinks: bool = False, find_duplicates: bool = True,
              find_name_lookalikes: bool = True,
              find_empty: bool = True,
              compute_protection: bool = True,
              exclude_dirs: set[str] | None = None,
              progress=None, cancel: threading.Event | None = None) -> ScanResult:
    """Recursively walk `root`, then find byte-identical files.

    `progress(stage, done, total)` is called for UI updates.
    Raises ScanCancelled if `cancel` is set.
    """
    root_path = Path(root).absolute()
    result = ScanResult(root=root_path)
    started = time.time()
    excluded = {_key(Path(d).absolute()) for d in (exclude_dirs or set())}
    protector = Protector(root_path) if compute_protection else None

    def check_cancel():
        if cancel is not None and cancel.is_set():
            raise ScanCancelled()

    def on_walk_error(err: OSError):
        result.errors.append(str(err))

    collected: list[FileInfo] = []
    # Empty-tree bookkeeping: every visited dir, plus the set of dirs that
    # have content (a file, or a pruned/skipped subdir) at or below them.
    # A visited dir outside that set sits in a tree with no files at all.
    all_dirs: list[Path] = []
    content_dirs: set[str] = set()

    def mark_content(directory: Path):
        cur = directory.absolute()
        while True:
            content_dirs.add(_key(cur))
            if _key(cur) == _key(root_path) or cur.parent == cur:
                break
            cur = cur.parent

    try:
        for dirpath, dirnames, filenames in os.walk(root_path, topdown=True,
                                                    onerror=on_walk_error,
                                                    followlinks=follow_symlinks):
            check_cancel()
            current = Path(dirpath)
            all_dirs.append(current)
            keep: list[str] = []
            for d in dirnames:
                full = current / d
                if _key(full.absolute()) in excluded:
                    result.skipped_dirs.append(str(full))
                    mark_content(current)  # parent is not empty — it holds this dir
                    continue
                if not include_hidden and _is_hidden(full, d):
                    result.skipped_dirs.append(str(full))
                    mark_content(current)
                    continue
                # App-internal dirs are never worth sifting (and hashing
                # node_modules/.git would crawl forever). Record + prune.
                if compute_protection and d.lower() in BLOCKED_PARTS:
                    result.skipped_dirs.append(str(full))
                    mark_content(current)
                    continue
                if not follow_symlinks and full.is_symlink():
                    result.skipped_dirs.append(str(full))
                    mark_content(current)
                    continue
                keep.append(d)
            dirnames[:] = keep

            for name in filenames:
                check_cancel()
                full = current / name
                mark_content(current)  # even skipped (hidden) files mean "not empty"
                if not include_hidden and _is_hidden(full, name):
                    continue
                try:
                    st = full.stat()  # follows symlinks for size/mtime
                except OSError as exc:
                    result.errors.append(f"{full}: {exc}")
                    continue
                collected.append(FileInfo(path=full, size=st.st_size, mtime=st.st_mtime))
            if progress:
                progress("Scanning folders", len(collected), len(collected))
    except ScanCancelled:
        result.files = collected
        result.elapsed = time.time() - started
        result.cancelled = True
        raise

    result.files = collected

    if find_empty:
        result.empty_trees = _build_empty_trees(root_path, all_dirs, content_dirs,
                                                protector if compute_protection else None)

    if protector is not None:
        for f in collected:
            check_cancel()
            reason = protector.check(f.path)
            if reason:
                result.protected[str(f.path)] = reason

    if find_duplicates:
        result.groups = _find_duplicate_groups(collected, min_size,
                                               progress=progress, cancel=cancel,
                                               errors=result.errors)

    if find_name_lookalikes:
        known = {str(f.path): g.digest for g in result.groups for f in g.files}
        eligible = [f for f in collected if f.size >= max(min_size, 0)]
        result.name_lookalikes = detect_name_lookalikes(
            eligible, known_hashes=known, errors=result.errors, cancel=cancel)

    result.elapsed = time.time() - started
    return result


def pick_keeper(files: list[FileInfo], strategy: str) -> FileInfo:
    if strategy == "Oldest":
        return min(files, key=lambda f: (f.mtime, len(str(f.path)), str(f.path)))
    if strategy == "Shortest path":
        return min(files, key=lambda f: (len(str(f.path)), str(f.path)))
    # Default: Newest
    return max(files, key=lambda f: (f.mtime, -len(str(f.path))))


# --------------------------------------------------------------------------
# Empty folder trees
# --------------------------------------------------------------------------

def delete_empty_trees(trees: list[EmptyTree | Path],
                       progress=None, cancel: threading.Event | None = None
                       ) -> tuple[list[Path], int, list[str]]:
    """Delete whole empty trees, bottom-up, with `rmdir` only.

    Each tree is re-verified immediately before deletion (a scan can be
    stale): if anything — a file, a symlink, a new subfolder with content —
    has appeared inside, that tree is skipped, never force-deleted. Folders
    are removed with os.rmdir, deepest first, so a non-empty folder simply
    fails instead of being emptied.

    Returns (fully_deleted_trees, folders_removed, errors).
    """
    normalised: list[Path] = [t.path if isinstance(t, EmptyTree) else Path(t) for t in trees]
    # Deepest / longest paths first so nested selections can't strand parents.
    normalised.sort(key=lambda p: len(str(p)), reverse=True)
    deleted: list[Path] = []
    removed = 0
    errors: list[str] = []

    for idx, top in enumerate(normalised):
        if cancel is not None and cancel.is_set():
            raise ScanCancelled()
        if not top.is_dir() or top.is_symlink():
            errors.append(f"{top}: no longer a folder (skipped)")
            continue

        # Re-verify: walk the whole tree; any file or symlink = not empty.
        offenders: list[str] = []
        folders: list[Path] = []
        for dirpath, dirnames, filenames in os.walk(top, topdown=False):
            folders.append(Path(dirpath))
            offenders.extend(str(Path(dirpath) / n) for n in filenames)
            offenders.extend(str(Path(dirpath) / n) for n in dirnames
                             if Path(dirpath, n).is_symlink())
        if offenders:
            errors.append(f"{top}: skipped — no longer empty (e.g. {offenders[0]})")
            continue

        all_gone = True
        for folder in folders:  # bottom-up: children before their parents
            try:
                os.rmdir(folder)
                removed += 1
            except OSError as exc:
                all_gone = False
                errors.append(f"{folder}: {exc}")
        if all_gone and not top.exists():
            deleted.append(top)
        elif not top.exists():
            deleted.append(top)
        if progress:
            progress("Deleting empty trees", idx + 1, len(normalised))
    return deleted, removed, errors


# --------------------------------------------------------------------------
# Full-drive hunt for fake / mimicking system files
# --------------------------------------------------------------------------
#
# Malware routinely names itself svchost.exe / explorer.exe / kernel32.dll,
# or a one-letter-off typosquat of one (scvhost, svch0st), and drops the copy
# in a user-writable folder. This engine walks a whole drive collecting only
# executables/libraries, then flags:
#   * known system filenames in non-canonical locations,
#   * near-miss spellings (edit distance, leetspeak, homoglyphs, RTLO tricks),
#   * deceptive double extensions (invoice.pdf.exe),
# cross-checked by comparing SHA-256 content against the genuine system
# copies found on the same drive, and (optionally) Authenticode signatures.

EXECUTABLE_EXTS = {
    ".exe", ".scr", ".com", ".pif", ".msi", ".dll", ".sys", ".cpl", ".ocx",
    ".drv", ".bat", ".cmd", ".ps1", ".hta", ".jar",
}

# Canonical home directories, relative to the drive root. "{W}" = the Windows
# folder name ("Windows" on a normal install). A trailing "\*" is a wildcard
# for onelevels below a Store-app-style bundle folder. Kinds: "critical"
# (core OS processes — a stray copy is a strong signal), "core-dll", "tool"
# (well-known Windows utilities), "redistributable" (legitimately bundled
# inside third-party apps, so only flagged in user-writable locations).
_SYSTEM_KIND: dict[str, str] = {}
SYSTEM_BINARIES: dict[str, tuple[str, ...]] = {}


def _register(names, dirs, kind):
    for n in names:
        SYSTEM_BINARIES[n.lower()] = tuple(dirs)
        _SYSTEM_KIND[n.lower()] = kind


_WIN_DIRS = ("{W}\\System32", "{W}\\SysWOW64")

CRITICAL_PROCESSES = {
    "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "lsass.exe", "lsm.exe",
    "services.exe", "svchost.exe", "spoolsv.exe", "dllhost.exe", "rundll32.exe",
    "conhost.exe", "dwm.exe", "explorer.exe", "audiodg.exe", "fontdrvhost.exe",
    "logonui.exe", "userinit.exe", "taskhost.exe", "taskhostw.exe", "taskhostex.exe",
    "ctfmon.exe", "sihost.exe", "wlanext.exe", "sppsvc.exe", "msdtc.exe",
    "searchindexer.exe", "searchprotocolhost.exe", "searchfilterhost.exe",
    "runtimebroker.exe", "applicationframehost.exe", "wmiprvse.exe",
    "trustedinstaller.exe", "tiworker.exe", "msmpeng.exe", "nissrv.exe",
    "securityhealthservice.exe", "sgrmbroker.exe",
}
_register(CRITICAL_PROCESSES, _WIN_DIRS, "critical")
_register(["explorer.exe"], ("{W}", "{W}\\SysWOW64"), "critical")
_register(["trustedinstaller.exe", "tiworker.exe"], ("{W}\\servicing",), "critical")
_register(["wmiprvse.exe"], ("{W}\\System32\\wbem", "{W}\\SysWOW64\\wbem"), "critical")
_register(["msmpeng.exe", "nissrv.exe", "mpcmdrun.exe"],
          ("Program Files\\Windows Defender", "Program Files (x86)\\Windows Defender",
           "Program Files\\Windows Defender\\Platform\\*",
           "Program Files (x86)\\Windows Defender\\Platform\\*",
           # Modern Defender keeps versioned platform copies here:
           "ProgramData\\Microsoft\\Windows Defender\\Platform\\*"), "critical")
_register(["securityhealthservice.exe", "securityhealthsystray.exe"],
          ("{W}\\System32", "{W}\\SysWOW64",
           "Program Files\\Windows Defender", "Program Files (x86)\\Windows Defender",
           "ProgramData\\Microsoft\\Windows Defender\\Platform\\*"), "critical")

_register(["notepad.exe", "cmd.exe", "taskmgr.exe", "mmc.exe", "control.exe",
           "winver.exe", "regsvr32.exe", "wscript.exe", "cscript.exe", "mshta.exe",
           "wordpad.exe", "write.exe", "cleanmgr.exe", "mobsync.exe", "vssvc.exe",
           "dfrgsvc.exe"], _WIN_DIRS, "tool")
_register(["regedit.exe"], ("{W}", "{W}\\SysWOW64"), "tool")
_register(["powershell.exe"],
          ("{W}\\System32\\WindowsPowerShell\\v1.0", "{W}\\SysWOW64\\WindowsPowerShell\\v1.0"), "tool")
_register(["pwsh.exe"], ("Program Files\\PowerShell", "Program Files\\PowerShell\\*"), "tool")
_register(["calc.exe", "mspaint.exe"],
          ("{W}\\System32", "{W}\\SysWOW64", "Program Files\\WindowsApps\\*"), "tool")
_register(["iexplore.exe"], ("Program Files\\Internet Explorer", "Program Files (x86)\\Internet Explorer"), "tool")
_register(["microsoftedge.exe"],
          ("Program Files (x86)\\Microsoft\\Edge\\Application", "Program Files\\Microsoft\\Edge\\Application",
           "Program Files (x86)\\Microsoft\\EdgeWebView\\Application",
           "Program Files\\Microsoft\\EdgeWebView\\Application"), "tool")

_register(["ntdll.dll", "kernel32.dll", "kernelbase.dll", "user32.dll", "gdi32.dll",
           "advapi32.dll", "sechost.dll", "rpcss.dll", "ole32.dll", "combase.dll",
           "shell32.dll", "shlwapi.dll", "setupapi.dll", "crypt32.dll", "bcrypt.dll",
           "ncrypt.dll", "powrprof.dll", "profapi.dll", "imm32.dll", "win32u.dll",
           "ws2_32.dll", "dnsapi.dll", "iphlpapi.dll", "version.dll",
           "wininet.dll", "urlmon.dll", "sensapi.dll", "imagehlp.dll",
           "psapi.dll", "kernel.appcore.dll", "userenv.dll", "winsta.dll", "umpo.dll",
           "authz.dll", "samsrv.dll", "lsasrv.dll"], _WIN_DIRS, "core-dll")
_register(["clr.dll"],
          ("{W}\\Microsoft.NET\\Framework\\v4.0.30319", "{W}\\Microsoft.NET\\Framework64\\v4.0.30319",
           "{W}\\Microsoft.NET\\Framework\\*", "{W}\\Microsoft.NET\\Framework64\\*"), "core-dll")
_register(["mscoree.dll"],
          ("{W}\\System32", "{W}\\SysWOW64",
           "{W}\\Microsoft.NET\\Framework\\v4.0.30319", "{W}\\Microsoft.NET\\Framework64\\v4.0.30319",
           "{W}\\Microsoft.NET\\Framework\\*", "{W}\\Microsoft.NET\\Framework64\\*"), "core-dll")

# Redistributables are legitimately bundled at older versions inside apps,
# SDKs and installer caches — including msvcrt/dbghelp, which old apps ship.
_register(["ucrtbase.dll", "msvcp140.dll", "vcruntime140.dll", "vcruntime140_1.dll",
           "concrt140.dll", "vccorlib140.dll", "msvcrt.dll", "dbghelp.dll",
           "msvcr120.dll", "msvcp120.dll",
           "msvcr110.dll", "msvcp110.dll", "msvcr100.dll", "msvcp100.dll",
           "msvcr90.dll", "msvcp90.dll"], _WIN_DIRS, "redistributable")

# Windows' own side-by-side / component stores hold legitimate copies of
# system binaries in odd-looking paths — never flag those by location.
_LEGIT_STORE_FRAGMENTS = (
    "\\winsxs\\", "\\driverstore\\filerepository\\", "\\windows\\servicing\\",
    "\\windows\\assembly\\", "\\$windows.~bt\\", "\\$sysreset\\",
    "\\microsoft.net\\framework", "\\microsoft.net\\framework64\\", "\\windowsapps\\",
)
# A deceptive double extension only matters on files a user double-clicks to
# *run* — dotted library names (Ionic.Zip.dll, Windows.Data.Pdf.dll,
# Microsoft.Ceres...Docx.dll) are how real components are named.
DECEPTIVE_PROGRAM_EXTS = {".exe", ".scr", ".com", ".pif", ".hta"}
_DOWNLOAD_LIKE_PARTS = {"downloads", "desktop", "temp", "tmp", "documents", "pictures"}
_WRITABLE_PARTS = {
    "users", "appdata", "temp", "tmp", "downloads", "desktop", "documents",
    "pictures", "public", "programdata", "perflogs",
}
DECEPTIVE_INNER_EXTS = {
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".jpg", ".jpeg",
    ".png", ".gif", ".txt", ".zip", ".mp3", ".mp4", ".rtf", ".csv",
}
_BIDI_CONTROLS = {0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068,
                 0x2069, 0x200E, 0x200F, 0xFEFF}
SEVERITY_RANK = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}
_RANK_SEVERITY = {v: k for k, v in SEVERITY_RANK.items()}


def _escalate(severity: str) -> str:
    return _RANK_SEVERITY[min(4, SEVERITY_RANK.get(severity, 1) + 1)]


def system_drive_root() -> Path:
    drive = os.environ.get("SystemDrive", "C:")
    anchor = Path(drive + "\\").anchor if os.name == "nt" else "/"
    return Path(anchor or "C:\\")


@dataclass
class ThreatFinding:
    path: Path
    name: str
    severity: str = "Medium"  # Critical | High | Medium | Low
    reasons: list[str] = field(default_factory=list)
    canonical_path: str | None = None     # where the genuine file should live
    comparison: str = ""                  # hash comparison vs the genuine copy
    sha256: str | None = None
    signer: str | None = None             # Authenticode status/signer, if checked
    related: list[str] = field(default_factory=list)  # other paths, same content
    # Size comparison against the genuine system copy on this drive.
    size: int | None = None
    canonical_size: int | None = None
    # Windows version-resource metadata (company, description, version, ...)
    # for this file and for the genuine copy, plus human-readable differences.
    metadata: dict[str, str] = field(default_factory=dict)
    canonical_metadata: dict[str, str] = field(default_factory=dict)
    metadata_differences: list[str] = field(default_factory=list)

    @property
    def size_delta(self) -> int | None:
        if self.size is None or self.canonical_size is None:
            return None
        return self.size - self.canonical_size

    def lookup_urls(self) -> dict[str, str]:
        return threat_lookup_urls(self)

    def add(self, severity: str, reason: str):
        if SEVERITY_RANK.get(severity, 0) > SEVERITY_RANK.get(self.severity, 0):
            self.severity = severity
        if reason not in self.reasons:
            self.reasons.append(reason)

    def escalate(self, reason: str):
        self.severity = _escalate(self.severity)
        if reason not in self.reasons:
            self.reasons.append(reason)


@dataclass
class SystemScanResult:
    root: Path
    total_files: int = 0
    executable_files: int = 0
    findings: list[ThreatFinding] = field(default_factory=list)
    duplicate_groups: list[DupGroup] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    dropped_errors: int = 0
    elapsed: float = 0.0
    signatures_checked: bool = False
    cancelled: bool = False

    @property
    def severity_counts(self) -> dict[str, int]:
        counts: dict[str, int] = defaultdict(int)
        for f in self.findings:
            counts[f.severity] += 1
        return dict(counts)


def _damerau(a: str, b: str) -> int:
    """Optimal-string-alignment distance (adjacent transposition costs 1)."""
    la, lb = len(a), len(b)
    if abs(la - lb) > 2:
        return abs(la - lb)
    prev2: list[int] | None = None
    prev = list(range(lb + 1))
    for i in range(1, la + 1):
        cur = [i] + [0] * lb
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if (prev2 is not None and i > 1 and j > 1
                    and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]):
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        prev2, prev = prev, cur
    return prev[lb]


_CONFUSABLES = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y",
    "і": "i", "ї": "i", "ј": "j", "ѕ": "s", "һ": "h", "ԁ": "d", "ԍ": "g",
    "ο": "o", "α": "a", "ε": "e", "ν": "v", "ρ": "p", "τ": "t", "ι": "i",
})
_LEET = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b"})


def _normalized_stem(stem_lower: str) -> str:
    """Map homoglyphs and leetspeak digits back to plain letters."""
    return stem_lower.translate(_CONFUSABLES).translate(_LEET)


def _windows_rel_name(root_path: Path) -> str:
    if (root_path / "Windows").is_dir():
        return "Windows"
    system_root = os.environ.get("SystemRoot", "")
    name = Path(system_root).name if system_root else ""
    return name or "Windows"


def _canonical_templates(name_lower: str, root_path: Path) -> tuple[list[Path], list[Path], str]:
    """(exact dirs, wildcard-prefix dirs, kind) for a known system filename."""
    if name_lower.startswith(("api-ms-win-", "ext-ms-win-")):
        templates, kind = _WIN_DIRS, "redistributable"
    elif name_lower in SYSTEM_BINARIES:
        templates, kind = SYSTEM_BINARIES[name_lower], _SYSTEM_KIND.get(name_lower, "tool")
    else:
        return [], [], ""
    win = _windows_rel_name(root_path)
    exact: list[Path] = []
    wild: list[Path] = []
    for t in templates:
        resolved = root_path / t.replace("{W}", win).replace("\\", "/")
        if str(resolved).endswith("*"):
            wild.append(resolved.parent)
        else:
            exact.append(resolved)
    return exact, wild, kind


def _is_canonical(parent: Path, exact: list[Path], wild: list[Path],
                  root_path: Path | None = None) -> bool:
    pk = _key(parent.absolute())
    if pk in {_key(d) for d in exact}:
        return True
    parents = {_key(p) for p in parent.absolute().parents}
    if any(pk == _key(w) or _key(w) in parents for w in wild):
        return True
    # Tail matching, so scanning a subfolder (e.g. C:\Windows\System32 itself)
    # still recognises genuine locations: the parent's trailing segments must
    # equal the template's segments (e.g. …\Windows\System32).
    if root_path is not None:
        pparts = [str(p).lower() for p in parent.absolute().parts]
        for d in exact:
            try:
                segs = [str(p).lower() for p in d.absolute().relative_to(root_path.absolute()).parts]
            except ValueError:
                continue
            if len(segs) >= 2 and pparts[-len(segs):] == segs:
                return True
            # One-segment templates ("{W}" for explorer.exe): only genuine
            # directly under a drive root, e.g. C:\Windows.
            if len(segs) == 1 and pparts[-1:] == segs and \
                    parent.absolute().parent == Path(parent.absolute().anchor):
                return True
        # Wildcard templates (e.g. …\Windows Defender\Platform\*): the
        # template's segment sequence appearing anywhere in the parent path
        # counts, so subfolder-root scans (root=C:\ProgramData) still match.
        for w in wild:
            try:
                segs = [str(p).lower()
                        for p in w.absolute().relative_to(root_path.absolute()).parts]
            except ValueError:
                continue
            if segs and any(pparts[i:i + len(segs)] == segs
                            for i in range(len(pparts) - len(segs) + 1)):
                return True
    return False


def _in_system_dir(parent: Path, root_path: Path) -> bool:
    """True when the folder sits inside a genuine Windows system directory."""
    parts = [str(p).lower() for p in parent.absolute().parts]
    win = _windows_rel_name(root_path).lower()
    if parts and parts[-1] in ("system32", "syswow64"):
        return True
    return any(parts[i] == win and parts[i + 1] in ("system32", "syswow64", "servicing")
               for i in range(len(parts) - 1))


def _is_writable_location(path: Path, root_path: Path) -> tuple[bool, str]:
    # Judge by the path *relative to the scanned root* — ancestors above the
    # root (e.g. a scan of a folder inside %TEMP%) must not count.
    try:
        rel_parts = [str(p).lower() for p in path.absolute().relative_to(root_path.absolute()).parts]
    except ValueError:
        rel_parts = [str(p).lower() for p in path.absolute().parts[1:]]
    if any(p in _WRITABLE_PARTS for p in rel_parts):
        return True, "user-writable folder"
    drive_root = len(root_path.absolute().parts) <= 1  # e.g. C:\ itself
    if drive_root and len(rel_parts) <= 1:
        return True, "top level of the drive"
    return False, "non-system folder"


def _is_download_like(path: Path, root_path: Path) -> bool:
    """Dropped-by-a-user locations (Downloads, Desktop, Temp, …) as opposed
    to app/installer locations (Program Files, ProgramData, AppData apps)."""
    try:
        rel_parts = [str(p).lower()
                     for p in path.absolute().relative_to(root_path.absolute()).parts]
    except ValueError:
        rel_parts = [str(p).lower() for p in path.absolute().parts[1:]]
    if any(p in _DOWNLOAD_LIKE_PARTS for p in rel_parts):
        return True
    return len(root_path.absolute().parts) <= 1 and len(rel_parts) <= 1


def _is_genuine_bundled_copy(finding: ThreatFinding, download_like: bool) -> bool:
    """A DLL-kind finding that is verifiably a genuine Microsoft component
    (valid Microsoft Authenticode signature + Microsoft version metadata)
    sitting in an app/installer location — i.e. a redistributed copy an
    app shipped, not an impostor. Critical-process names never qualify."""
    kind = _SYSTEM_KIND.get(finding.name.lower())
    if finding.name.lower().startswith(("api-ms-win-", "ext-ms-win-")):
        kind = "redistributable"
    if kind not in ("redistributable", "core-dll") or download_like:
        return False
    signer = finding.signer or ""
    if not signer.startswith("Valid") or "microsoft" not in signer.lower():
        return False
    return "microsoft" in finding.metadata.get("company", "").lower()


def _is_reparse(path: Path) -> bool:
    try:
        return bool(getattr(path.lstat(), "st_file_attributes", 0) & 0x400)
    except OSError:
        return False


# Windows version-resource fields compared between a suspect file and the
# genuine system copy: (internal key, version-info string name, report label)
METADATA_FIELDS = [
    ("company", "CompanyName", "Company"),
    ("description", "FileDescription", "Description"),
    ("file_version", "FileVersion", "File version"),
    ("internal_name", "InternalName", "Internal name"),
    ("original_filename", "OriginalFilename", "Original filename"),
    ("product_name", "ProductName", "Product"),
    ("product_version", "ProductVersion", "Product version"),
    ("legal_copyright", "LegalCopyright", "Copyright"),
]


def get_file_metadata(path: str | Path) -> dict[str, str]:
    """Windows version-resource metadata (company, description, versions...).

    Returns {} for non-PE files, missing files, and non-Windows platforms.
    This is the same data Explorer's Details tab shows.
    """
    if os.name != "nt":
        return {}
    try:
        import ctypes
        from ctypes import wintypes

        version = ctypes.windll.version
        version.GetFileVersionInfoSizeW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(wintypes.DWORD)]
        version.GetFileVersionInfoSizeW.restype = wintypes.DWORD
        version.GetFileVersionInfoW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD,
                                                wintypes.DWORD, ctypes.c_void_p]
        version.GetFileVersionInfoW.restype = wintypes.BOOL
        version.VerQueryValueW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR,
                                           ctypes.POINTER(ctypes.c_void_p),
                                           ctypes.POINTER(wintypes.UINT)]
        version.VerQueryValueW.restype = wintypes.BOOL

        target = str(path)
        size = version.GetFileVersionInfoSizeW(target, None)
        if not size:
            return {}
        buffer = ctypes.create_string_buffer(size)
        if not version.GetFileVersionInfoW(target, 0, size, buffer):
            return {}

        def query(sub_block: str):
            ptr = ctypes.c_void_p()
            length = wintypes.UINT()
            if version.VerQueryValueW(buffer, sub_block, ctypes.byref(ptr),
                                      ctypes.byref(length)) and ptr.value:
                return ptr, length.value
            return None, 0

        lang, codepage = 0x0409, 1200  # en-US / Unicode defaults
        ptr, length = query("\\VarFileInfo\\Translation")
        if ptr is not None and length >= 4:
            words = ctypes.cast(ptr, ctypes.POINTER(ctypes.c_ushort))
            lang, codepage = words[0], words[1]

        metadata: dict[str, str] = {}
        for key, string_name, _label in METADATA_FIELDS:
            ptr, length = query(f"\\StringFileInfo\\{lang:04x}{codepage:04x}\\{string_name}")
            if ptr is not None and length:
                value = ctypes.wstring_at(ptr.value, length).strip("\x00").strip()
                if value:
                    metadata[key] = value
        return metadata
    except Exception:
        return {}


def _metadata_differences(suspect: dict[str, str],
                          canonical: dict[str, str]) -> list[str]:
    """Human-readable per-field differences between two metadata dicts."""
    lines: list[str] = []
    for key, _string_name, label in METADATA_FIELDS:
        s_val, c_val = suspect.get(key, ""), canonical.get(key, "")
        if s_val != c_val and (s_val or c_val):
            lines.append(f"{label}: this file '{s_val or '(none)'}' "
                         f"vs genuine '{c_val or '(none)'}'")
    return lines


def expected_profile(name: str) -> dict[str, str]:
    """What the genuine file is expected to claim, from the built-in lexicon
    of Microsoft OS binaries (canonical locations are resolved at scan time
    against the copies actually present on this machine)."""
    lower = name.lower()
    known = lower in SYSTEM_BINARIES or lower.startswith(("api-ms-win-", "ext-ms-win-"))
    return {
        "publisher": "Microsoft Corporation" if known else "Unknown — not a known system filename",
        "canonical_locations": list(SYSTEM_BINARIES.get(lower, _WIN_DIRS)) if known else [],
        "kind": _SYSTEM_KIND.get(lower, "redistributable" if lower.startswith("api-ms-") else "unknown"),
    }


def threat_lookup_urls(finding: ThreatFinding) -> dict[str, str]:
    """Free, no-signup web lookups for a finding. Only the filename / SHA-256
    hash go into the URL — never file contents, and nothing is downloaded or
    executed. Intended to be opened in the user's own browser."""
    from urllib.parse import quote

    urls = {
        "microsoft_learn": "https://learn.microsoft.com/en-us/search/?terms="
                           + quote(finding.name),
    }
    if finding.sha256:
        urls["virustotal_by_sha256"] = \
            f"https://www.virustotal.com/gui/search/{finding.sha256}"
    return urls


def check_signatures(paths: list[str]) -> dict[str, tuple[str, str]]:
    """Batch Authenticode check via one PowerShell process (Windows only).

    Returns {path: (status, signer_subject)}. Empty dict when unavailable —
    callers simply proceed without signature evidence.
    """
    if os.name != "nt" or not paths:
        return {}
    import subprocess

    ps = shutil.which("powershell") or shutil.which("pwsh")
    if not ps:
        return {}
    script = (
        "$ErrorActionPreference='SilentlyContinue'\n"
        "while(($line=[Console]::In.ReadLine()) -ne $null){ $p=$line.Trim(); if(-not $p){continue}\n"
        " try { $s=Get-AuthenticodeSignature -LiteralPath $p\n"
        " $signer=''; if($s.SignerCertificate){$signer=$s.SignerCertificate.Subject}\n"
        " [pscustomobject]@{Path=$p;Status=[string]$s.Status;Signer=$signer} | ConvertTo-Json -Compress }\n"
        " catch { [pscustomobject]@{Path=$p;Status='Error';Signer=$_.Exception.Message} | ConvertTo-Json -Compress } }\n"
    )
    try:
        proc = subprocess.run([ps, "-NoProfile", "-NonInteractive", "-Command", script],
                              input="\n".join(paths) + "\n", text=True,
                              capture_output=True, timeout=300)
    except (OSError, subprocess.SubprocessError):
        return {}
    out: dict[str, tuple[str, str]] = {}
    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
            out[str(obj["Path"])] = (str(obj.get("Status", "")), str(obj.get("Signer", "")))
        except (ValueError, KeyError, TypeError):
            continue
    return out


def scan_system_drive(root: str | Path, *, verify_signatures: bool = True,
                      progress=None, cancel: threading.Event | None = None) -> SystemScanResult:
    """Hunt a whole drive for executables mimicking genuine system files.

    `progress(stage, done, total)` — total is unknown while walking, so the
    stage string carries the counts. Raises ScanCancelled on cancel.
    """
    root_path = Path(root).absolute()
    result = SystemScanResult(root=root_path)
    started = time.time()

    def check_cancel():
        if cancel is not None and cancel.is_set():
            raise ScanCancelled()

    def add_error(msg: str):
        if len(result.errors) < 5000:
            result.errors.append(msg)
        else:
            result.dropped_errors += 1

    exe_files: list[FileInfo] = []
    skipped_root_names = {"$recycle.bin", "system volume information", "recovery"}
    try:
        for dirpath, dirnames, filenames in os.walk(root_path, topdown=True):
            check_cancel()
            current = Path(dirpath)
            dirnames[:] = [d for d in dirnames
                           if d.lower() not in skipped_root_names
                           and not (current / d).is_symlink()
                           and not _is_reparse(current / d)]
            result.total_files += len(filenames)
            for name in filenames:
                if Path(name).suffix.lower() in EXECUTABLE_EXTS:
                    full = current / name
                    try:
                        st = full.stat()
                    except OSError as exc:
                        add_error(f"{full}: {exc}")
                        continue
                    exe_files.append(FileInfo(path=full, size=st.st_size, mtime=st.st_mtime))
            if progress:
                progress(f"Scanning {root_path} — {result.total_files:,} files · "
                         f"{len(exe_files):,} executables/binaries",
                         result.total_files, result.total_files)
    except ScanCancelled:
        result.cancelled = True
        result.elapsed = time.time() - started
        raise
    result.executable_files = len(exe_files)

    findings: dict[str, ThreatFinding] = {}

    def ensure(f: FileInfo) -> ThreatFinding:
        k = _key(f.path)
        if k not in findings:
            findings[k] = ThreatFinding(path=f.path, name=f.path.name)
        return findings[k]

    def is_store_path(p: Path) -> bool:
        norm = "\\" + "\\".join(str(x).lower() for x in p.absolute().parts) + "\\"
        return any(frag in norm for frag in _LEGIT_STORE_FRAGMENTS)

    canonical_by_name: dict[str, list[FileInfo]] = defaultdict(list)
    known_by_name: dict[str, list[FileInfo]] = defaultdict(list)

    for f in exe_files:
        check_cancel()
        name = f.path.name
        lower = name.lower()
        stem = lower.rsplit(".", 1)[0] if "." in lower else lower
        suffix = f.path.suffix.lower()
        store = is_store_path(f.path)
        writable, loc_label = _is_writable_location(f.path, root_path)
        exact_dirs, wild_dirs, kind = _canonical_templates(lower, root_path)
        known = bool(exact_dirs or wild_dirs)
        canonical = known and _is_canonical(f.path.parent, exact_dirs, wild_dirs, root_path)
        if known:
            known_by_name[lower].append(f)
            if canonical:
                canonical_by_name[lower].append(f)
        ref = str(exact_dirs[0] / name) if exact_dirs else (
            str(wild_dirs[0] / name) if wild_dirs else None)

        if any(ord(c) in _BIDI_CONTROLS for c in name):
            ensure(f).add("Critical",
                          "Filename contains invisible Unicode direction-control characters "
                          "(right-to-left override spoofing)")

        # Only for runnable programs (invoice.pdf.exe): dotted *library* names
        # (Ionic.Zip.dll, Windows.Data.Pdf.dll, Microsoft.Ceres...Docx.dll)
        # are how genuine components are named, and cry wolf otherwise.
        if suffix in DECEPTIVE_PROGRAM_EXTS and name.count(".") >= 2 \
                and not (_in_system_dir(f.path.parent, root_path) and not writable):
            inner = "." + lower.rsplit(".", 2)[1]
            if inner in DECEPTIVE_INNER_EXTS:
                ensure(f).add("High",
                              f"Deceptive double extension ('{lower}'): masquerades as a "
                              f"{inner} document/file but runs as a {suffix} program")

        if known and not store and not canonical:
            if kind == "redistributable" and not writable:
                pass  # bundled runtime copies inside apps are normal
            else:
                if kind == "critical":
                    severity = "Critical" if writable else "High"
                elif kind == "core-dll":
                    severity = "High" if writable else "Medium"
                elif kind == "redistributable":
                    severity = "Medium"
                else:
                    severity = "High" if writable else "Medium"
                finding = ensure(f)
                finding.canonical_path = ref
                finding.add(severity,
                            f"Named exactly like the system file '{name}' ({kind}) but sits in a "
                            f"{loc_label}: {f.path.parent} — genuine copies live in {ref}")

        if not known and suffix in EXECUTABLE_EXTS and not store:
            normalized = _normalized_stem(stem)
            best_name, best_dist, best_confusable = None, 99, False
            for canon in SYSTEM_BINARIES:
                canon_stem, canon_ext = canon.rsplit(".", 1)
                # Compare like with like: a .dll is not typosquatting an .exe
                # (comhost.dll ≠ conhost.exe), and 3-letter system stems
                # (lsm, dwm, cmd) collide with ordinary tool names (ls, cmp).
                if len(canon_stem) < 4:
                    continue
                if "." + canon_ext != suffix and not (
                        suffix in DECEPTIVE_PROGRAM_EXTS
                        and "." + canon_ext in DECEPTIVE_PROGRAM_EXTS):
                    continue
                if normalized == canon_stem:
                    if canon_stem != stem:
                        best_name, best_dist, best_confusable = canon, 0, True
                        break
                    continue
                if abs(len(stem) - len(canon_stem)) > 2:
                    continue
                dist = _damerau(stem, canon_stem)
                threshold = 1 if len(canon_stem) <= 8 else 2
                if dist <= threshold and dist < best_dist:
                    best_name, best_dist, best_confusable = canon, dist, False
            # A look-alike already living inside a genuine system directory
            # (win32k.sys, WmiPrvSD.dll, the *d.dll debug runtimes, ...) is a
            # real OS component, not a typosquat — those need admin to plant.
            if best_name and _in_system_dir(f.path.parent, root_path) and not writable:
                best_name = None
            if best_name:
                is_crit = best_name in CRITICAL_PROCESSES
                if best_confusable:
                    severity = ("Critical" if writable else "High") if is_crit else (
                        "Medium" if writable else "")
                    detail = ("look-alike (homoglyph / leetspeak) spelling of the system file "
                              f"'{best_name}'")
                else:
                    severity = ("High" if writable else "Medium") if is_crit else (
                        "Medium" if writable else "")
                    detail = (f"filename is edit-distance {best_dist} from the system file "
                              f"'{best_name}' — possible typosquat")
                if severity:
                    finding = ensure(f)
                    c_exact, c_wild, _ = _canonical_templates(best_name, root_path)
                    finding.canonical_path = (str(c_exact[0] / best_name) if c_exact else
                                              str(c_wild[0] / best_name) if c_wild else None)
                    finding.add(severity,
                                f"'{name}' in a {loc_label} ({f.path.parent}): {detail}")

    # --- Compare content: same-name copies vs the genuine canonical copies,
    #     and renamed copies (identical bytes under different filenames). ---
    def cmp_progress(stage, done, total):
        if progress:
            progress(f"Comparing executables by content — {stage} {done}/{total}", done, total)

    hash_groups = _find_duplicate_groups(exe_files, 0, progress=cmp_progress,
                                         cancel=cancel, errors=result.errors)
    result.duplicate_groups = hash_groups
    hash_by_path: dict[str, str] = {}
    for g in hash_groups:
        for f in g.files:
            hash_by_path[_key(f.path)] = g.digest

    for name_lower, group in known_by_name.items():
        if len(group) < 2:
            continue
        for f in group:
            if _key(f.path) not in hash_by_path:
                digest = _hash(f.path, errors=result.errors, cancel=cancel)
                if digest:
                    hash_by_path[_key(f.path)] = digest
        canon_hashes = {}
        for f in canonical_by_name.get(name_lower, []):
            digest = hash_by_path.get(_key(f.path))
            if digest:
                canon_hashes[digest] = f.path
        for f in group:
            finding = findings.get(_key(f.path))
            if finding is None:
                continue
            digest = hash_by_path.get(_key(f.path))
            finding.sha256 = digest or finding.sha256
            if not digest:
                finding.comparison = "Could not read file to compare hashes"
            elif canon_hashes and digest in canon_hashes:
                finding.comparison = f"Byte-identical to the canonical {canon_hashes[digest]}"
                finding.add(finding.severity,
                            "content matches the genuine system copy — a planted copy of the real binary")
            elif canon_hashes:
                canon_path = next(iter(canon_hashes.values()))
                finding.comparison = f"Content DIFFERS from the canonical {canon_path}"
                if _SYSTEM_KIND.get(name_lower) == "redistributable" or \
                        name_lower.startswith(("api-ms-win-", "ext-ms-win-")):
                    # Older redistributed runtime versions differ from the
                    # current OS copy by design — note it, don't escalate.
                    finding.add(finding.severity,
                                f"different version/content from the current OS '{name_lower}' "
                                "— normal for redistributed runtime copies")
                else:
                    finding.escalate(
                        f"different content from the legitimate '{name_lower}' — impostor binary, "
                        "not a copy of the real system file")
            else:
                finding.comparison = "No canonical copy found on this drive to compare against"

    for g in hash_groups:
        distinct = {f.path.name.lower() for f in g.files}
        if len(distinct) < 2:
            continue
        flagged = [f for f in g.files if _key(f.path) in findings]
        if not flagged:
            continue
        for f in flagged:
            finding = findings[_key(f.path)]
            finding.sha256 = g.digest
            others = [str(o.path) for o in g.files if o is not f]
            finding.related = sorted(set(finding.related) | set(others))
            finding.add(finding.severity,
                        "byte-identical content also found under a different filename "
                        f"({'; '.join(others)}) — renamed-copy masquerade")
            if any(o.path.name.lower() in SYSTEM_BINARIES for o in g.files if o is not f):
                finding.escalate(
                    "identical bytes to a genuine system-named file under a different name")

    # --- Authenticode signatures for flagged files (+ canonical criticals,
    #     whose signature failing means the real system binary was replaced).
    if verify_signatures and (findings or canonical_by_name):
        # Check the worst findings first if there are too many to check all.
        sig_targets: list[Path] = [f.path for f in sorted(
            findings.values(), key=lambda x: -SEVERITY_RANK.get(x.severity, 0))]
        canonical_targets: set[str] = set()
        for canon_name in CRITICAL_PROCESSES:
            c_exact, _, _ = _canonical_templates(canon_name, root_path)
            for directory in c_exact:
                candidate = directory / canon_name
                if candidate.is_file():
                    canonical_targets.add(_key(candidate))
                    if _key(candidate) not in {_key(p) for p in sig_targets}:
                        sig_targets.append(candidate)
        capped = sig_targets[:2500]
        if len(sig_targets) > 2500:
            add_error(f"Signature check capped at 2500 files ({len(sig_targets) - 2500} not checked)")
        sigs = check_signatures([str(p) for p in capped])
        result.signatures_checked = bool(sigs)
        for path_str, (status, signer) in sigs.items():
            k = _key(Path(path_str))
            sig_text = status + (f" — {signer}" if signer else "")
            if k in findings:
                finding = findings[k]
                finding.signer = sig_text
                if status != "Valid":
                    finding.escalate(
                        f"Authenticode signature is '{status}'"
                        + (f" ({signer})" if signer else "")
                        + " — a genuine system file would carry a valid Microsoft signature")
                elif "microsoft" in signer.lower():
                    finding.add(finding.severity,
                                f"Authenticode signature is valid (signed by {signer}) — the "
                                "content looks genuine; the name/location is the anomaly")
                elif signer:
                    finding.add(finding.severity,
                                f"validly signed, but not by Microsoft: {signer}")
            elif k in canonical_targets and status != "Valid":
                cpath = Path(path_str)
                cname = cpath.name
                finding = ThreatFinding(
                    path=cpath, name=cname, severity="Critical",
                    canonical_path=str(cpath),
                    comparison="The canonical system copy itself failed verification",
                    signer=sig_text)
                finding.add("Critical",
                            f"the system binary at its legitimate location failed Authenticode "
                            f"verification ('{status}') — possible tampering/replacement")
                findings[k] = finding

    # --- Size + version-metadata comparison against the genuine copy ------
    # Prefer a canonical copy actually present on this drive (System32 over
    # SysWOW64); fall back to the lexicon's canonical template path.
    canonical_actual: dict[str, Path] = {}
    for canon_name, canon_files in canonical_by_name.items():
        ordered = sorted(canon_files,
                         key=lambda f: 0 if f.path.parent.name.lower() == "system32" else 1)
        canonical_actual[canon_name] = ordered[0].path

    meta_cache: dict[str, dict[str, str]] = {}

    def cached_metadata(p: Path) -> dict[str, str]:
        k = _key(p)
        if k not in meta_cache:
            meta_cache[k] = get_file_metadata(p)
        return meta_cache[k]

    for finding in list(findings.values()):
        check_cancel()
        try:
            finding.size = finding.path.stat().st_size
        except OSError:
            finding.size = None
        canon_str = (str(canonical_actual[finding.name.lower()])
                     if finding.name.lower() in canonical_actual
                     else finding.canonical_path)
        canon_path = Path(canon_str) if canon_str else None
        finding.metadata = cached_metadata(finding.path)
        if canon_path is None or not canon_path.is_file():
            if canon_str:
                finding.canonical_path = canon_str
            continue
        if _key(canon_path) == _key(finding.path):
            finding.canonical_path = str(canon_path)
            finding.canonical_size = finding.size
            finding.canonical_metadata = finding.metadata
            continue
        finding.canonical_path = str(canon_path)
        try:
            finding.canonical_size = canon_path.stat().st_size
        except OSError:
            finding.canonical_size = None
        finding.canonical_metadata = cached_metadata(canon_path)
        finding.metadata_differences = _metadata_differences(
            finding.metadata, finding.canonical_metadata)

        if finding.size_delta:
            pct = (finding.size_delta * 100.0 / finding.canonical_size
                   if finding.canonical_size else 0.0)
            finding.add(finding.severity,
                        f"size differs from the genuine file by {finding.size_delta:+,} bytes "
                        f"({pct:+.1f}%): {finding.size:,} B vs {finding.canonical_size:,} B")

        canon_company = finding.canonical_metadata.get("company", "")
        if canon_company and "microsoft" in canon_company.lower():
            sus_company = finding.metadata.get("company", "")
            if not finding.metadata:
                reason = (f"no Windows version metadata at all (no CompanyName/author, "
                          f"description or version), while the genuine file carries "
                          f"CompanyName '{canon_company}'")
                if finding.name.lower() in CRITICAL_PROCESSES:
                    finding.escalate(reason)
                else:
                    finding.add(finding.severity, reason)
            elif sus_company and sus_company.lower() != canon_company.lower():
                finding.escalate(
                    f"CompanyName is '{sus_company}' — the genuine file's company is "
                    f"'{canon_company}'")
            elif not sus_company:
                finding.add(finding.severity,
                            f"CompanyName is missing, while the genuine file's is "
                            f"'{canon_company}'")

        if _is_genuine_bundled_copy(finding, _is_download_like(finding.path, root_path)):
            finding.severity = "Low"
            reason = ("genuine Microsoft redistributable/bundled copy (valid Microsoft "
                      "signature + Microsoft version metadata) in a non-system location "
                      "— likely shipped by an app/installer, not an impostor")
            if reason not in finding.reasons:
                finding.reasons.append(reason)

    result.findings = sorted(findings.values(),
                             key=lambda x: (-SEVERITY_RANK.get(x.severity, 0), str(x.path)))
    result.elapsed = time.time() - started
    return result


def system_result_to_dict(r: SystemScanResult) -> dict:
    return {
        "root": str(r.root), "total_files": r.total_files,
        "executable_files": r.executable_files,
        "elapsed_s": round(r.elapsed, 2),
        "signatures_checked": r.signatures_checked,
        "severity_counts": r.severity_counts,
        "findings": [
            {"path": str(f.path), "name": f.name, "severity": f.severity,
             "reasons": f.reasons, "canonical_path": f.canonical_path,
             "comparison": f.comparison, "sha256": f.sha256,
             "signer": f.signer, "related": f.related,
             "size": f.size, "canonical_size": f.canonical_size,
             "size_delta": f.size_delta,
             "expected": expected_profile(f.name),
             "metadata": f.metadata, "canonical_metadata": f.canonical_metadata,
             "metadata_differences": f.metadata_differences,
             "lookup_urls": threat_lookup_urls(f)}
            for f in r.findings],
        "errors": r.errors,
    }


# --------------------------------------------------------------------------
# Organize planning / applying / undoing
# --------------------------------------------------------------------------

@dataclass
class PlanEntry:
    src: Path
    dst: Path | None
    category: str
    status: str  # "Move" | "Skip"
    reason: str = ""


def _free_destination(dst: Path, used: set[str]) -> Path:
    if _key(dst) not in used and not dst.exists():
        return dst
    stem, suffix, parent = dst.stem, dst.suffix, dst.parent
    n = 1
    while True:
        candidate = parent / f"{stem} ({n}){suffix}"
        if _key(candidate) not in used and not candidate.exists():
            return candidate
        n += 1


def organize_folder(src: Path, mode: str = "category") -> str:
    """Destination subfolder (relative) for a file under the organize root.

    Category mode: `<Category>[/<Source>]` — e.g. `Images/WhatsApp`,
    `Images/Screenshots`, `Voice/WhatsApp`, `GIFs/Camera Roll` — with
    `Other` subfoldered by extension (`Other/XYZ`, `Other/NO_EXT`) so
    unrelated leftovers never pile into one flat folder. Extension mode is
    purely mechanical: just the extension label.
    """
    if mode != "category":
        return extension_label(src)
    base = category_for(src)
    if base in ("Music", "Voice") and _is_voice_context(src):
        base = "Voice"  # voice notes stay with voice notes, whatever the codec
    source = detect_source(src)
    if base == "Other":
        folder = f"Other/{extension_label(src)}"
        return f"{folder}/{source}" if source else folder
    if source and base != "Code":
        return f"{base}/{source}"
    return base


def build_plan(files: list[FileInfo], dest_root: str | Path, mode: str = "category",
               protected: dict[str, str] | None = None,
               exclude_protected: bool = True) -> list[PlanEntry]:
    protected = protected or {}
    dest_root = Path(dest_root).absolute()
    used: set[str] = set()
    plan: list[PlanEntry] = []
    for f in files:
        src = f.path
        if exclude_protected and str(src) in protected:
            plan.append(PlanEntry(src, None, f.category, "Skip",
                                  f"Protected — {protected[str(src)]}"))
            continue
        folder = organize_folder(src, mode)
        dst = _free_destination(dest_root / folder / src.name, used)
        if _key(dst) == _key(src.absolute()):
            plan.append(PlanEntry(src, None, folder, "Skip", "Already in place"))
            continue
        used.add(_key(dst))
        plan.append(PlanEntry(src, dst, folder, "Move"))
    return plan


def apply_plan(plan: list[PlanEntry], dest_root: str | Path,
               progress=None, cancel: threading.Event | None = None) -> tuple[Path, list[PlanEntry], list[str]]:
    """Move every 'Move' entry. Returns (manifest_path, results, errors)."""
    dest_root = Path(dest_root).absolute()
    dest_root.mkdir(parents=True, exist_ok=True)
    moves: list[PlanEntry] = []
    errors: list[str] = []
    movable = [e for e in plan if e.status == "Move" and e.dst is not None]
    for i, entry in enumerate(movable):
        if cancel is not None and cancel.is_set():
            raise ScanCancelled()
        try:
            entry.dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(entry.src), str(entry.dst))
            moves.append(entry)
        except OSError as exc:  # locked file, permission, path too long...
            entry.status = "Skip"
            entry.reason = f"Could not move: {exc}"
            errors.append(f"{entry.src}: {exc}")
        if progress:
            progress("Moving files", i + 1, len(movable))

    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    manifest = dest_root / f".file-sieve-manifest-{stamp}.json"
    manifest.write_text(json.dumps(
        {"created": datetime.now().isoformat(),
         "moves": [{"src": str(m.src), "dst": str(m.dst), "category": m.category} for m in moves]},
        indent=2), encoding="utf-8")
    return manifest, moves, errors


def undo_manifest(manifest_path: str | Path) -> tuple[int, list[str]]:
    data = json.loads(Path(manifest_path).read_text(encoding="utf-8"))
    restored, errors = 0, []
    for move in reversed(data.get("moves", [])):
        src, dst = Path(move["src"]), Path(move["dst"])
        try:
            if not dst.exists():
                errors.append(f"Missing (already moved/deleted?): {dst}")
                continue
            if src.exists():
                src = _free_destination(src, set())
            src.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(dst), str(src))
            restored += 1
        except OSError as exc:
            errors.append(f"{dst}: {exc}")
    return restored, errors


def latest_manifest(dest_root: str | Path) -> Path | None:
    dest = Path(dest_root)
    if not dest.is_dir():
        return None
    found = sorted(dest.glob(".file-sieve-manifest-*.json"))
    return found[-1] if found else None


# --------------------------------------------------------------------------
# Deletion (Recycle Bin on Windows)
# --------------------------------------------------------------------------

def delete_files(paths: list[Path], mode: str = "recycle") -> tuple[list[Path], list[str]]:
    """Returns (deleted, errors). mode: 'recycle' (Windows) or 'permanent'."""
    deleted: list[Path] = []
    errors: list[str] = []
    if mode == "recycle" and os.name == "nt" and paths:
        ok = _recycle_windows([str(p) for p in paths])
        if ok:
            return list(paths), []
        # Fall through to per-file attempts so one locked file can't block all.
    for p in paths:
        try:
            os.remove(p)
            deleted.append(p)
        except OSError as exc:
            errors.append(f"{p}: {exc}")
    return deleted, errors


def _recycle_windows(paths: list[str]) -> bool:
    import ctypes
    from ctypes import wintypes

    class SHFILEOPSTRUCTW(ctypes.Structure):
        _fields_ = [("hwnd", wintypes.HWND), ("wFunc", wintypes.UINT),
                    ("pFrom", wintypes.LPCWSTR), ("pTo", wintypes.LPCWSTR),
                    ("fFlags", wintypes.UINT),
                    ("fAnyOperationsAborted", wintypes.BOOL),
                    ("hNameMappings", ctypes.c_void_p),
                    ("lpszProgressTitle", wintypes.LPCWSTR)]

    FO_DELETE, FOF_ALLOWUNDO = 0x0003, 0x0040
    FOF_NOCONFIRMATION, FOF_SILENT, FOF_NOERRORUI = 0x0010, 0x0004, 0x0400
    op = SHFILEOPSTRUCTW()
    op.wFunc = FO_DELETE
    op.pFrom = "\0".join(paths) + "\0\0"
    op.fFlags = FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_SILENT | FOF_NOERRORUI
    try:
        result = ctypes.windll.shell32.SHFileOperationW(ctypes.byref(op))
    except (AttributeError, OSError):
        return False
    return result == 0 and not op.fAnyOperationsAborted


# --------------------------------------------------------------------------
# Opening files with their associated application (like Explorer)
# --------------------------------------------------------------------------

def reveal_in_explorer(path: str | Path) -> bool:
    """Select `path` in the file manager (Explorer's /select on Windows)."""
    p = Path(path)
    try:
        if os.name == "nt":
            import subprocess
            subprocess.Popen(["explorer", f"/select,{p}"])
        elif sys.platform == "darwin":
            import subprocess
            subprocess.Popen(["open", str(p.parent)])
        else:
            import subprocess
            subprocess.Popen(["xdg-open", str(p.parent)])
        return True
    except OSError:
        return False


def open_path(path: str | Path, reveal: bool = False) -> bool:
    """Open a file/folder in its associated application (os.startfile on
    Windows — the same shell association Explorer double-click uses), or
    merely reveal it in the file manager when reveal=True. False when the
    path no longer exists or no association could be launched."""
    p = Path(path)
    if not p.exists():
        return False
    if reveal:
        return reveal_in_explorer(p)
    try:
        if os.name == "nt":
            os.startfile(str(p))  # type: ignore[attr-defined]
        elif sys.platform == "darwin":
            import subprocess
            subprocess.Popen(["open", str(p)])
        else:
            import subprocess
            subprocess.Popen(["xdg-open", str(p)])
        return True
    except OSError:
        return False


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def run_cli(args: argparse.Namespace) -> int:
    if not args.path and not args.system_scan:
        print("error: give a root folder, e.g.  file_sieve.py C:\\Photos", file=sys.stderr)
        return 2
    root = Path(args.path).absolute() if args.path else system_drive_root()
    if not root.is_dir():
        print(f"Not a folder: {root}", file=sys.stderr)
        return 2

    min_size = int(args.min_mb * 1024 * 1024)
    dest = Path(args.dest).absolute() if args.dest else root / "_Organized"
    excl = {str(dest)} if _key(dest).startswith(_key(root)) else set()

    def progress(stage, done, total):
        if total:
            print(f"\r{stage}: {done}/{total}", end="", flush=True)

    if args.system_scan:
        try:
            sresult = scan_system_drive(root, verify_signatures=not args.no_signature_check,
                                        progress=progress)
        except ScanCancelled:
            print("\nCancelled.")
            return 130
        print()
        counts = sresult.severity_counts
        print(f"System scan of {root}: {sresult.total_files:,} files, "
              f"{sresult.executable_files:,} executables/binaries in {sresult.elapsed:.1f}s")
        print(f"Potential threats: {len(sresult.findings)} "
              f"(Critical {counts.get('Critical', 0)}, High {counts.get('High', 0)}, "
              f"Medium {counts.get('Medium', 0)}, Low {counts.get('Low', 0)})"
              + (" — Authenticode signatures checked" if sresult.signatures_checked else ""))
        print(f"Permission/read errors while walking: {len(sresult.errors) + sresult.dropped_errors}")
        for f in sresult.findings:
            print(f"\n[{f.severity}] {f.path}")
            for reason in f.reasons:
                print(f"    - {reason}")
            if f.comparison:
                print(f"    comparison: {f.comparison}")
            if f.canonical_path:
                print(f"    genuine file should be: {f.canonical_path}")
            if f.signer:
                print(f"    signature: {f.signer}")
            if f.size is not None:
                delta_txt = ""
                if f.size_delta is not None and f.canonical_size:
                    pct = f.size_delta * 100.0 / f.canonical_size
                    delta_txt = (f" (genuine: {f.canonical_size:,} B, "
                                 f"delta {f.size_delta:+,} B / {pct:+.1f}%)")
                print(f"    size: {f.size:,} B{delta_txt}")
            for diff in f.metadata_differences:
                print(f"    metadata differs — {diff}")
            if f.metadata and not f.metadata_differences and f.canonical_metadata:
                print(f"    metadata matches genuine copy (company: "
                      f"{f.metadata.get('company', '?')})")
            if f.sha256:
                print(f"    sha256: {f.sha256}")
            if args.lookup_urls:
                for label, url in threat_lookup_urls(f).items():
                    print(f"    lookup ({label}): {url}")
        if args.json:
            payload = system_result_to_dict(sresult)
            Path(args.json).write_text(json.dumps(payload, indent=2), encoding="utf-8")
            print(f"\nWrote {args.json}")
        if sresult.findings:
            print("\nThese are potential threats to investigate — a finding is a file "
                  "mimicking a system filename, not proof of malware. Check the "
                  "comparison/signature notes, or quarantine suspects from the GUI's "
                  "Threats tab (Recycle Bin).")
        return 0

    protector = Protector(root) if not args.no_protect else None
    try:
        result = scan_root(root, min_size=min_size, include_hidden=args.hidden,
                           find_duplicates=not args.no_duplicates,
                           find_name_lookalikes=not args.no_name_lookalikes,
                           find_empty=not args.no_empty,
                           compute_protection=protector is not None,
                           exclude_dirs=excl, progress=progress)
    except ScanCancelled:
        print("\nCancelled.")
        return 130
    print()

    n_dup_files = sum(len(g.files) for g in result.groups)
    print(f"Scanned {len(result.files)} files ({human_size(result.total_size)}) "
          f"under {root} in {result.elapsed:.1f}s")
    print(f"Duplicate groups: {len(result.groups)} ({n_dup_files} files) — "
          f"wasted space: {human_size(result.wasted_size)}")
    print(f"Name look-alike groups: {len(result.name_lookalikes)} "
          f"({sum(1 for g in result.name_lookalikes if g.verdict == 'identical')} identical-content, "
          f"{sum(1 for g in result.name_lookalikes if g.verdict == 'mixed')} mixed, "
          f"{sum(1 for g in result.name_lookalikes if g.verdict == 'different')} different-content)")
    for g in result.name_lookalikes:
        verdict = ("identical content — true duplicates" if g.verdict == "identical" else
                   "MIXED — some copies identical, some different" if g.verdict == "mixed" else
                   "DIFFERENT content despite similar names — check before deleting")
        print(f"  {g.normalized_name} [{verdict}]")
        for f in g.files:
            digest = g.hashes.get(str(f.path), "")
            print(f"    {f.path} ({human_size(f.size)}"
                  + (f", sha256 {digest[:12]}…" if digest else "") + ")")
    print(f"Protected files (left alone): {len(result.protected)}")
    print(f"Empty folder trees: {len(result.empty_trees)} "
          f"({result.empty_folder_count} folders) — entire trees, no files inside")
    for tree in result.empty_trees:
        tag = f" [protected: {tree.protected_reason}]" if tree.protected_reason else ""
        print(f"  empty tree ({tree.folder_count} folder(s)): {tree.path}{tag}")
    for folder in result.skipped_dirs:
        print(f"  skipped dir: {folder}")

    if args.json:
        payload = {
            "root": str(root), "files_scanned": len(result.files),
            "total_size": result.total_size, "elapsed_s": round(result.elapsed, 2),
            "duplicate_groups": [
                {"sha256": g.digest, "size": g.size, "wasted": g.wasted,
                 "files": [str(f.path) for f in g.files]} for g in result.groups],
            "name_lookalikes": [
                {"normalized_name": g.normalized_name, "verdict": g.verdict,
                 "files": [{"path": str(f.path), "size": f.size,
                            "sha256": g.hashes.get(str(f.path))} for f in g.files]}
                for g in result.name_lookalikes],
            "empty_trees": [
                {"path": str(t.path), "folder_count": t.folder_count,
                 "protected_reason": t.protected_reason} for t in result.empty_trees],
            "protected": result.protected, "errors": result.errors,
        }
        Path(args.json).write_text(json.dumps(payload, indent=2), encoding="utf-8")
        print(f"Wrote {args.json}")

    if args.delete_empty_trees:
        selectable = [t for t in result.empty_trees
                      if not t.protected_reason or args.no_protect]
        skipped = len(result.empty_trees) - len(selectable)
        print(f"\nDelete empty trees: {len(selectable)} tree(s) "
              f"({sum(t.folder_count for t in selectable)} folders), {skipped} protected skipped")
        if args.apply:
            deleted, removed, errors = delete_empty_trees(selectable, progress=progress)
            print(f"\nDeleted {len(deleted)} empty tree(s) — {removed} folders removed.")
            for err in errors:
                print(f"  ERROR {err}", file=sys.stderr)
        else:
            for tree in selectable:
                print(f"  would delete empty tree ({tree.folder_count} folder(s)): {tree.path}")
            print("\nDry run — re-run with --apply to actually delete them.")

    if args.organize:
        plan = build_plan(result.files, dest, mode=args.mode, protected=result.protected,
                          exclude_protected=protector is not None)
        movable = [e for e in plan if e.status == "Move"]
        print(f"\nOrganize plan: {len(movable)} to move into {dest}, "
              f"{len(plan) - len(movable)} skipped")
        for e in movable[: args.limit or len(movable)]:
            print(f"  {e.src} -> {e.dst}")
        if args.apply:
            manifest, moves, errors = apply_plan(plan, dest, progress=progress)
            print(f"\nMoved {len(moves)} files. Manifest: {manifest}")
            for err in errors:
                print(f"  ERROR {err}", file=sys.stderr)
        else:
            print("\nDry run — re-run with --apply to actually move files.")
    if args.undo:
        manifest = latest_manifest(dest)
        if not manifest:
            print(f"No manifest found in {dest}")
            return 1
        restored, errors = undo_manifest(manifest)
        print(f"Restored {restored} files from {manifest}")
        for err in errors:
            print(f"  ERROR {err}", file=sys.stderr)
    return 0


# --------------------------------------------------------------------------
# GUI
# --------------------------------------------------------------------------

THEMES = {
    "dark": {
        "bg": "#141724", "surface": "#1d2133", "surface2": "#262b42",
        "fg": "#eef1ff", "muted": "#9aa3bf", "accent": "#7c6cff",
        "accent_fg": "#ffffff", "border": "#333a57",
        "tree_bg": "#1a1e2e", "tree_fg": "#e6e9f5", "tree_alt": "#20263c",
        "heading_bg": "#262b42", "heading_fg": "#cfd6f2",
        "sel_bg": "#7c6cff", "sel_fg": "#ffffff",
        "good": "#4ade80", "warn": "#fbbf24", "bad": "#f87171",
    },
    "light": {
        "bg": "#eef0f7", "surface": "#ffffff", "surface2": "#e6e9f5",
        "fg": "#171a26", "muted": "#5b647c", "accent": "#6457e8",
        "accent_fg": "#ffffff", "border": "#d3d8ea",
        "tree_bg": "#ffffff", "tree_fg": "#23273a", "tree_alt": "#f2f4fb",
        "heading_bg": "#e6e9f5", "heading_fg": "#3a4060",
        "sel_bg": "#6457e8", "sel_fg": "#ffffff",
        "good": "#16a34a", "warn": "#b45309", "bad": "#dc2626",
    },
}


class FileSieveApp:
    def __init__(self, root):
        import tkinter as tk
        from tkinter import ttk

        self.tk = tk
        self.ttk = ttk
        self.root = root
        root.title("File Sieve — duplicate finder & organizer")
        root.geometry("1180x800")
        root.minsize(940, 640)

        self.theme_name = "dark"
        self.events: queue.Queue = queue.Queue()
        self.cancel_event = threading.Event()
        self.worker: threading.Thread | None = None
        self.result: ScanResult | None = None
        self.plan: list[PlanEntry] = []
        self.selected_dupes: set[str] = set()
        self.selected_empty: set[str] = set()
        self.threat_result: SystemScanResult | None = None
        self._item_threat: dict[str, ThreatFinding] = {}
        self._item_name: dict[str, FileInfo] = {}
        self._item_org: dict[str, PlanEntry] = {}
        self._item_protected: dict[str, Path] = {}
        self.keeper_paths: set[str] = set()
        self.last_manifest: Path | None = None
        self._item_file: dict[str, FileInfo] = {}
        self._item_empty: dict[str, EmptyTree] = {}
        self._busy = False

        tkv = self.tk

        self.var_root = tkv.StringVar()
        self.var_min_mb = tkv.IntVar(value=0)
        self.var_keeper = tkv.StringVar(value="Newest")
        self.var_dest = tkv.StringVar()
        self.var_mode = tkv.StringVar(value="By category")
        self.var_find_dupes = tkv.BooleanVar(value=True)
        self.var_find_empty = tkv.BooleanVar(value=True)
        self.var_name_lookalikes = tkv.BooleanVar(value=True)
        self.var_system_scan = tkv.BooleanVar(value=False)
        self.var_protect = tkv.BooleanVar(value=True)
        self.var_hidden = tkv.BooleanVar(value=False)
        self.var_organize = tkv.BooleanVar(value=True)
        self.var_dry_run = tkv.BooleanVar(value=True)

        self._build_ui()
        self._apply_theme()
        self.root.after(120, self._poll_events)
        self._log("Pick a folder and press  Sift files  to begin. "
                  "Nothing is moved or deleted until you say so — and app/system files are protected.")

    # ------------------------------------------------------------- theme
    def _apply_theme(self):
        c = THEMES[self.theme_name]
        ttk = self.ttk
        style = ttk.Style(self.root)
        try:
            style.theme_use("clam")
        except Exception:
            pass
        style.configure(".", background=c["bg"], foreground=c["fg"],
                        fieldbackground=c["surface"], bordercolor=c["border"],
                        lightcolor=c["border"], darkcolor=c["border"],
                        font=("Segoe UI", 10))
        style.configure("TFrame", background=c["bg"])
        style.configure("Surface.TFrame", background=c["surface"])
        style.configure("Header.TFrame", background=c["surface2"])
        style.configure("TLabel", background=c["bg"], foreground=c["fg"])
        style.configure("Surface.TLabel", background=c["surface"], foreground=c["fg"])
        style.configure("Muted.TLabel", background=c["surface"], foreground=c["muted"])
        style.configure("Title.TLabel", background=c["surface2"], foreground=c["fg"],
                        font=("Segoe UI", 18, "bold"))
        style.configure("Subtitle.TLabel", background=c["surface2"], foreground=c["muted"],
                        font=("Segoe UI", 10))
        style.configure("TCheckbutton", background=c["surface"], foreground=c["fg"])
        style.configure("TEntry", fieldbackground=c["surface2"], foreground=c["fg"],
                        insertcolor=c["fg"], padding=5)
        style.configure("TCombobox", fieldbackground=c["surface2"], foreground=c["fg"], padding=4)
        style.configure("TButton", background=c["surface2"], foreground=c["fg"],
                        bordercolor=c["border"], padding=(10, 5), font=("Segoe UI", 10))
        style.map("TButton", background=[("active", c["accent"]), ("disabled", c["surface2"])],
                  foreground=[("active", c["accent_fg"]), ("disabled", c["muted"])])
        style.configure("Accent.TButton", background=c["accent"], foreground=c["accent_fg"],
                        bordercolor=c["accent"], font=("Segoe UI", 10, "bold"), padding=(14, 6))
        style.map("Accent.TButton", background=[("active", c["surface2"]), ("disabled", c["muted"])],
                  foreground=[("active", c["fg"]), ("disabled", c["surface"])])
        style.configure("Danger.TButton", background=c["bad"], foreground="#ffffff",
                        bordercolor=c["bad"], font=("Segoe UI", 10, "bold"), padding=(12, 6))
        style.map("Danger.TButton", background=[("active", c["surface2"]), ("disabled", c["muted"])],
                  foreground=[("active", c["bad"]), ("disabled", c["surface"])])
        style.configure("TNotebook", background=c["bg"], borderwidth=0)
        style.configure("TNotebook.Tab", background=c["surface2"], foreground=c["muted"],
                        padding=(16, 7), font=("Segoe UI", 10, "bold"))
        style.map("TNotebook.Tab", background=[("selected", c["accent"])],
                  foreground=[("selected", c["accent_fg"])])
        style.configure("Treeview", background=c["tree_bg"], foreground=c["tree_fg"],
                        fieldbackground=c["tree_bg"], bordercolor=c["border"],
                        rowheight=26, font=("Segoe UI", 10))
        style.map("Treeview", background=[("selected", c["sel_bg"])],
                  foreground=[("selected", c["sel_fg"])])
        style.configure("Treeview.Heading", background=c["heading_bg"], foreground=c["heading_fg"],
                        font=("Segoe UI", 10, "bold"), padding=(6, 5))
        style.map("Treeview.Heading", background=[("active", c["surface2"])])
        style.configure("TProgressbar", background=c["accent"], troughcolor=c["surface2"],
                        bordercolor=c["border"])
        style.configure("TScrollbar", background=c["surface2"], troughcolor=c["surface"],
                        bordercolor=c["border"], arrowcolor=c["fg"])
        style.configure("TSLabelframe", background=c["surface"], foreground=c["fg"])
        style.configure("TSLabelframe.Label", background=c["surface"], foreground=c["muted"],
                        font=("Segoe UI", 9, "bold"))

        # Plain tk widgets follow their stored role.
        def walk(w):
            role = getattr(w, "_role", None)
            if role == "log":
                w.configure(bg=c["surface"], fg=c["tree_fg"], insertbackground=c["fg"],
                            selectbackground=c["sel_bg"], selectforeground=c["sel_fg"])
            elif role == "header":
                try:  # ttk frames take their colour from the style, not -bg
                    w.configure(bg=c["surface2"])
                except self.tk.TclError:
                    pass
            for child in w.winfo_children():
                walk(child)
        walk(self.root)
        self.root.configure(bg=c["bg"])
        if hasattr(self, "btn_theme"):
            self.btn_theme.configure(text="☀  Light" if self.theme_name == "dark" else "🌙  Dark")

        # Tree row tags (keeper / protected / alternate stripe / group header)
        for tree in getattr(self, "_trees", []):
            tree.tag_configure("keeper", foreground=c["good"], font=("Segoe UI", 10, "bold"))
            tree.tag_configure("dupe", foreground=c["tree_fg"])
            tree.tag_configure("protected", foreground=c["muted"], font=("Segoe UI", 10, "italic"))
            tree.tag_configure("group", foreground=c["heading_fg"], font=("Segoe UI", 10, "bold"))
            tree.tag_configure("odd", background=c["tree_alt"])
            tree.tag_configure("even", background=c["tree_bg"])
            tree.tag_configure("crit", foreground=c["bad"], font=("Segoe UI", 10, "bold"))
            tree.tag_configure("high", foreground=c["warn"], font=("Segoe UI", 10, "bold"))
            tree.tag_configure("med", foreground=c["tree_fg"])
            tree.tag_configure("lowt", foreground=c["muted"])

    def _toggle_theme(self):
        self.theme_name = "light" if self.theme_name == "dark" else "dark"
        self._apply_theme()

    # ------------------------------------------------------------- layout
    def _build_ui(self):
        tk, ttk = self.tk, self.ttk
        self._trees: list = []
        outer = ttk.Frame(self.root, padding=14)
        outer.pack(fill="both", expand=True)

        # Header -----------------------------------------------------
        header = ttk.Frame(outer, style="Header.TFrame", padding=(16, 12))
        header.pack(fill="x")
        header._role = "header"
        left = ttk.Frame(header, style="Header.TFrame")
        left._role = "header"
        left.pack(side="left", fill="x", expand=True)
        title = ttk.Label(left, text="◈  FILE SIEVE", style="Title.TLabel")
        title.pack(anchor="w")
        subtitle = ttk.Label(left, style="Subtitle.TLabel",
                             text="Find duplicates  •  tidy files by type  •  never break your apps")
        subtitle.pack(anchor="w", pady=(2, 0))
        self.btn_theme = ttk.Button(header, text="☀  Light", command=self._toggle_theme)
        self.btn_theme.pack(side="right")

        # Controls card ----------------------------------------------
        from tkinter import filedialog, messagebox  # noqa: F401  (used in handlers)
        self._filedialog = filedialog
        self._messagebox = messagebox

        card = ttk.Frame(outer, style="Surface.TFrame", padding=14)
        card.pack(fill="x", pady=(12, 0))

        row1 = ttk.Frame(card, style="Surface.TFrame")
        row1.pack(fill="x")
        ttk.Label(row1, text="Root folder", style="Surface.TLabel").pack(side="left")
        self.entry_root = ttk.Entry(row1, textvariable=self.var_root)
        self.entry_root.pack(side="left", fill="x", expand=True, padx=8)
        ttk.Button(row1, text="Browse…", command=self._browse_root).pack(side="left", padx=(0, 8))
        self.btn_scan = ttk.Button(row1, text="▶  Sift files", style="Accent.TButton",
                                   command=self._start_scan)
        self.btn_scan.pack(side="left")
        self.btn_cancel = ttk.Button(row1, text="Cancel", command=self._cancel, state="disabled")
        self.btn_cancel.pack(side="left", padx=(8, 0))
        self.chk_system = ttk.Checkbutton(
            row1, text="🛡 Hunt fake system files (whole drive)", variable=self.var_system_scan,
            command=self._on_system_toggle)
        self.chk_system.pack(side="left", padx=(14, 0))

        prog_row = ttk.Frame(card, style="Surface.TFrame")
        prog_row.pack(fill="x", pady=(10, 0))
        self.progress = ttk.Progressbar(prog_row, mode="determinate", maximum=100)
        self.progress.pack(side="left", fill="x", expand=True)
        self.lbl_status = ttk.Label(prog_row, text="Idle", style="Muted.TLabel")
        self.lbl_status.pack(side="left", padx=(10, 0))
        self.lbl_stats = ttk.Label(card, text="", style="Muted.TLabel")
        self.lbl_stats.pack(anchor="w", pady=(6, 0))

        opts = ttk.LabelFrame(card, text="OPTIONS", padding=10)
        opts.pack(fill="x", pady=(10, 0))

        def check(parent, text, var, col, row, tooltip=None):
            cb = ttk.Checkbutton(parent, text=text, variable=var)
            cb.grid(row=row, column=col, sticky="w", padx=(0, 18), pady=3)
            return cb

        check(opts, "Find duplicate files", self.var_find_dupes, 0, 0)
        check(opts, "🛡 Protect apps & system files (recommended)", self.var_protect, 1, 0)
        check(opts, "Include hidden files/folders", self.var_hidden, 2, 0)
        check(opts, "Build organize-by-type plan after scan", self.var_organize, 0, 1)
        check(opts, "Preview only (dry run — applies nothing)", self.var_dry_run, 1, 1)
        check(opts, "Find empty folder trees", self.var_find_empty, 2, 1)

        lab = ttk.Label(opts, text="Keep:", style="Surface.TLabel")
        lab.grid(row=2, column=0, sticky="e", pady=3)
        combo = ttk.Combobox(opts, textvariable=self.var_keeper, state="readonly", width=13,
                             values=["Newest", "Oldest", "Shortest path"])
        combo.grid(row=2, column=1, sticky="w", pady=3)
        combo.bind("<<ComboboxSelected>>", lambda _e: self._refresh_after_scan(rebuild=False))

        lab2 = ttk.Label(opts, text="Ignore smaller than (MB):", style="Surface.TLabel")
        lab2.grid(row=2, column=2, sticky="w", padx=(6, 4), pady=3)
        spin = ttk.Spinbox(opts, from_=0, to=10240, increment=1,
                           textvariable=self.var_min_mb, width=7)
        spin.grid(row=2, column=2, sticky="e", pady=3)

        lab3 = ttk.Label(opts, text="Organize into:", style="Surface.TLabel")
        lab3.grid(row=3, column=0, sticky="e", pady=3)
        dest_row = ttk.Frame(opts, style="Surface.TFrame")
        dest_row.grid(row=3, column=1, columnspan=2, sticky="we", pady=3)
        self.entry_dest = ttk.Entry(dest_row, textvariable=self.var_dest)
        self.entry_dest.pack(side="left", fill="x", expand=True)
        ttk.Label(dest_row, text="(blank = <root>\\_Organized)", style="Muted.TLabel").pack(side="left", padx=6)
        ttk.Button(dest_row, text="Browse…", command=self._browse_dest).pack(side="left")
        lab4 = ttk.Label(opts, text="Sort folders by:", style="Surface.TLabel")
        lab4.grid(row=4, column=0, sticky="e", pady=3)
        mode_combo = ttk.Combobox(opts, textvariable=self.var_mode, state="readonly", width=16,
                                  values=["By category", "By extension"])
        mode_combo.grid(row=4, column=1, sticky="w", pady=3)
        mode_combo.bind("<<ComboboxSelected>>", lambda _e: self._refresh_after_scan(rebuild=True))
        check(opts, "Flag copy-named look-alikes (e.g. “image (1).jpg”)",
              self.var_name_lookalikes, 2, 4)
        for c in range(3):
            opts.grid_columnconfigure(c, weight=1)

        # Notebook -----------------------------------------------------
        self.notebook = ttk.Notebook(outer)
        self.notebook.pack(fill="both", expand=True, pady=(12, 0))

        # --- Duplicates tab
        tab_dupes = ttk.Frame(self.notebook, style="Surface.TFrame", padding=10)
        self.notebook.add(tab_dupes, text="Duplicates")
        bar = ttk.Frame(tab_dupes, style="Surface.TFrame")
        bar.pack(fill="x", pady=(0, 8))
        self.lbl_dupes = ttk.Label(bar, text="No scan yet.", style="Muted.TLabel")
        self.lbl_dupes.pack(side="left")
        ttk.Button(bar, text="Select all duplicates", command=self._select_all_dupes).pack(side="right", padx=(6, 0))
        ttk.Button(bar, text="Select none", command=self._select_none).pack(side="right", padx=(6, 0))
        self.btn_delete = ttk.Button(bar, text="Delete selected…", style="Danger.TButton",
                                     command=self._delete_selected, state="disabled")
        self.btn_delete.pack(side="right")
        self.tree_dupes = self._make_tree(tab_dupes,
            [("sel", "✓", 38), ("name", "File", 300), ("folder", "Folder", 360),
             ("size", "Size", 95), ("modified", "Modified", 150), ("status", "Status", 150)],
            height=14)
        self.tree_dupes.bind("<Double-1>", self._open_dupe_row)
        self.tree_dupes.bind("<ButtonRelease-1>", self._toggle_dupe_row)
        self.tree_dupes.bind("<space>", lambda _e: self._toggle_dupe_row())

        # --- Name look-alikes tab
        tab_names = ttk.Frame(self.notebook, style="Surface.TFrame", padding=10)
        self.notebook.add(tab_names, text="Name look-alikes")
        bar_n = ttk.Frame(tab_names, style="Surface.TFrame")
        bar_n.pack(fill="x", pady=(0, 8))
        self.lbl_names = ttk.Label(bar_n, text="No scan yet.", style="Muted.TLabel")
        self.lbl_names.pack(side="left")
        self.btn_delete_names = ttk.Button(bar_n, text="Delete identical copies…",
                                           style="Danger.TButton",
                                           command=self._delete_lookalike_identical,
                                           state="disabled")
        self.btn_delete_names.pack(side="right")
        self.tree_names = self._make_tree(tab_names,
            [("name", "File", 280), ("folder", "Folder", 400), ("size", "Size", 95),
             ("sha256", "SHA-256 (first 12)", 150), ("status", "Verdict", 300)], height=14)
        self.tree_names.bind("<Double-1>", self._open_name_row)

        # --- Organize tab
        tab_org = ttk.Frame(self.notebook, style="Surface.TFrame", padding=10)
        self.notebook.add(tab_org, text="Organize by type")
        bar2 = ttk.Frame(tab_org, style="Surface.TFrame")
        bar2.pack(fill="x", pady=(0, 8))
        self.lbl_org = ttk.Label(bar2, text="No plan yet — run a scan first.",
                                 style="Muted.TLabel")
        self.lbl_org.pack(side="left")
        ttk.Button(bar2, text="Undo last organize", command=self._undo).pack(side="right", padx=(6, 0))
        self.btn_apply_org = ttk.Button(bar2, text="Apply plan…", style="Accent.TButton",
                                        command=self._apply_org, state="disabled")
        self.btn_apply_org.pack(side="right")
        ttk.Button(bar2, text="Rebuild plan", command=lambda: self._refresh_after_scan(rebuild=True)).pack(side="right", padx=(6, 0))
        self.tree_org = self._make_tree(tab_org,
            [("cat", "Folder", 130), ("name", "File", 300), ("dest", "Destination", 430),
             ("status", "Status", 220)], height=14)
        self.tree_org.bind("<Double-1>", self._open_org_row)

        # --- Empty folder trees tab
        tab_empty = ttk.Frame(self.notebook, style="Surface.TFrame", padding=10)
        self.notebook.add(tab_empty, text="Empty folders")
        bar_e = ttk.Frame(tab_empty, style="Surface.TFrame")
        bar_e.pack(fill="x", pady=(0, 8))
        self.lbl_empty = ttk.Label(bar_e, text="No scan yet.", style="Muted.TLabel")
        self.lbl_empty.pack(side="left")
        ttk.Button(bar_e, text="Select all trees", command=self._select_all_empty).pack(side="right", padx=(6, 0))
        ttk.Button(bar_e, text="Select none", command=self._select_none_empty).pack(side="right", padx=(6, 0))
        self.btn_delete_empty = ttk.Button(bar_e, text="Delete selected trees…", style="Danger.TButton",
                                           command=self._delete_selected_empty, state="disabled")
        self.btn_delete_empty.pack(side="right")
        self.tree_empty = self._make_tree(tab_empty,
            [("sel", "✓", 38), ("name", "Empty tree (top folder)", 320), ("folder", "Parent folder", 380),
             ("count", "Folders", 90), ("status", "Status", 240)], height=14)
        self.tree_empty.bind("<Double-1>", self._open_empty_row)
        self.tree_empty.bind("<ButtonRelease-1>", self._toggle_empty_row)
        self.tree_empty.bind("<space>", lambda _e: self._toggle_empty_row())

        # --- Threats tab (fake system files)
        tab_threats = ttk.Frame(self.notebook, style="Surface.TFrame", padding=10)
        self.tab_threats = tab_threats
        self.notebook.add(tab_threats, text="⚠ Threats")
        bar_t = ttk.Frame(tab_threats, style="Surface.TFrame")
        bar_t.pack(fill="x", pady=(0, 8))
        self.lbl_threats = ttk.Label(
            bar_t, style="Muted.TLabel",
            text="Tick “Hunt fake system files (whole drive)” above, then Sift files.")
        self.lbl_threats.pack(side="left")
        self.btn_threat_delete = ttk.Button(bar_t, text="Delete selected…", style="Danger.TButton",
                                            command=self._delete_threat, state="disabled")
        self.btn_threat_delete.pack(side="right")
        self.btn_threat_reveal = ttk.Button(bar_t, text="Reveal in Explorer",
                                            command=self._reveal_threat, state="disabled")
        self.btn_threat_reveal.pack(side="right", padx=(6, 0))
        self.btn_lookup_vt = ttk.Button(bar_t, text="VirusTotal by hash ↗",
                                        command=lambda: self._open_lookup("virustotal_by_sha256"),
                                        state="disabled")
        self.btn_lookup_vt.pack(side="right", padx=(6, 0))
        self.btn_lookup_ms = ttk.Button(bar_t, text="Microsoft Learn ↗",
                                        command=lambda: self._open_lookup("microsoft_learn"),
                                        state="disabled")
        self.btn_lookup_ms.pack(side="right", padx=(6, 0))
        ttk.Button(bar_t, text="Export report…", command=self._export_threats).pack(side="right", padx=(6, 0))
        ttk.Button(bar_t, text="Copy summary", command=self._copy_threat_summary).pack(side="right", padx=(6, 0))
        self.tree_threats = self._make_tree(tab_threats,
            [("sev", "Severity", 90), ("name", "File", 220), ("path", "Path", 400),
             ("size", "Size vs genuine", 190),
             ("comparison", "Comparison vs genuine system copy", 340),
             ("signature", "Signature", 250)], height=10)
        self.tree_threats.bind("<<TreeSelect>>", lambda _e: self._show_threat_details())
        self.tree_threats.bind("<Double-1>", self._reveal_threat_row)
        self.txt_threat_details = tk.Text(tab_threats, wrap="word", relief="flat", borderwidth=0,
                                          font=("Consolas", 10), padx=10, pady=8, height=5)
        self.txt_threat_details._role = "log"
        self.txt_threat_details.pack(fill="x", pady=(8, 0))

        # --- Protected tab
        tab_prot = ttk.Frame(self.notebook, style="Surface.TFrame", padding=10)
        self.notebook.add(tab_prot, text="🛡 Protected")
        bar3 = ttk.Frame(tab_prot, style="Surface.TFrame")
        bar3.pack(fill="x", pady=(0, 8))
        self.lbl_prot = ttk.Label(
            bar3, style="Muted.TLabel",
            text="Files Sieve refused to touch — they belong to an app, a project, or the OS.")
        self.lbl_prot.pack(side="left")
        self.tree_prot = self._make_tree(tab_prot,
            [("name", "File", 380), ("reason", "Why it is protected", 640)], height=14)
        self.tree_prot.bind("<Double-1>", self._open_protected_row)

        # --- Log tab
        tab_log = ttk.Frame(self.notebook, style="Surface.TFrame", padding=10)
        self.notebook.add(tab_log, text="Log")
        self.txt_log = tk.Text(tab_log, wrap="word", relief="flat", borderwidth=0,
                               font=("Consolas", 10), padx=10, pady=10)
        self.txt_log._role = "log"
        self.txt_log.pack(side="left", fill="both", expand=True)
        scroll = ttk.Scrollbar(tab_log, command=self.txt_log.yview)
        scroll.pack(side="right", fill="y")
        self.txt_log.configure(yscrollcommand=scroll.set)

    def _make_tree(self, parent, columns, height=12):
        ttk = self.ttk
        frame = ttk.Frame(parent, style="Surface.TFrame")
        frame.pack(fill="both", expand=True)
        cols = [c for c, _, _ in columns]
        tree = ttk.Treeview(frame, columns=cols, show="headings", height=height,
                            selectmode="browse")
        for name, title, width in columns:
            anchor = "center" if name in ("sel", "size") else "w"
            tree.heading(name, text=title)
            tree.column(name, width=width, minwidth=60, anchor=anchor, stretch=name not in ("sel", "size"))
        vsb = ttk.Scrollbar(frame, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=vsb.set)
        tree.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")
        self._trees.append(tree)
        return tree

    # ------------------------------------------------------------- helpers
    def _log(self, msg: str):
        self.txt_log.insert("end", msg + "\n")
        self.txt_log.see("end")

    def _set_busy(self, busy: bool):
        self._busy = busy
        self.btn_scan.configure(state="disabled" if busy else "normal")
        self.btn_cancel.configure(state="normal" if busy else "disabled")
        for w in (self.entry_root,):
            w.configure(state="disabled" if busy else "normal")

    def _dest_root(self) -> Path | None:
        typed = self.var_dest.get().strip()
        if typed:
            return Path(typed).absolute()
        root = self.var_root.get().strip()
        return (Path(root).absolute() / "_Organized") if root else None

    def _on_system_toggle(self):
        if self.var_system_scan.get():
            self.var_root.set(str(system_drive_root()))
            self.notebook.select(self.tab_threats)
            self._log("Whole-drive fake-system-file hunt armed: root set to "
                      f"{system_drive_root()}. Press “Sift files” — this walks every "
                      "executable/library on the drive, compares contents against the genuine "
                      "system copies, and verifies signatures of anything suspicious. "
                      "It can take a while on a full drive.")

    def _browse_root(self):
        chosen = self._filedialog.askdirectory(title="Choose the root folder to sift")
        if chosen:
            self.var_root.set(chosen)

    def _browse_dest(self):
        chosen = self._filedialog.askdirectory(title="Choose where organized folders go")
        if chosen:
            self.var_dest.set(chosen)

    def _cancel(self):
        self.cancel_event.set()
        self._log("Cancelling…")

    # ------------------------------------------------------------- scan
    def _start_scan(self):
        root = self.var_root.get().strip()
        if not root or not Path(root).is_dir():
            self._messagebox.showwarning("Pick a folder",
                                         "Choose a root folder that exists first.")
            return
        if self.var_system_scan.get():
            self._start_threat_scan(root)
            return
        self.progress.configure(mode="determinate", maximum=100)
        self.cancel_event = threading.Event()
        self._set_busy(True)
        self.progress.configure(value=0)
        self.lbl_stats.configure(text="")
        self._clear_trees()

        dest = self._dest_root()
        exclude = {str(dest)} if dest and _key(dest).startswith(_key(Path(root).absolute())) else set()
        opts = dict(min_size=int(self.var_min_mb.get() or 0) * 1024 * 1024,
                    include_hidden=self.var_hidden.get(),
                    find_duplicates=self.var_find_dupes.get(),
                    find_name_lookalikes=self.var_name_lookalikes.get(),
                    find_empty=self.var_find_empty.get(),
                    compute_protection=self.var_protect.get(),
                    exclude_dirs=exclude)

        def worker():
            def progress(stage, done, total):
                pct = int(done * 100 / total) if total else 0
                self.events.put(("progress", stage, pct))
            try:
                result = scan_root(root, progress=progress, cancel=self.cancel_event, **opts)
                self.events.put(("scan_done", result))
            except ScanCancelled:
                self.events.put(("scan_cancelled", None))
            except Exception as exc:  # surface, don't crash silently
                self.events.put(("error", f"{type(exc).__name__}: {exc}"))

        self.worker = threading.Thread(target=worker, daemon=True)
        self.worker.start()
        self._log(f"Sifting {root} …")

    def _start_threat_scan(self, root: str):
        self.cancel_event = threading.Event()
        self._set_busy(True)
        self.progress.configure(mode="determinate", maximum=100, value=0)
        self.lbl_stats.configure(text="")
        self._clear_trees()
        self.lbl_threats.configure(text="Scanning the whole drive for fake system files…")

        def worker():
            def progress(stage, done, total):
                self.events.put(("progress_text", stage))
            try:
                result = scan_system_drive(root, verify_signatures=True,
                                           progress=progress, cancel=self.cancel_event)
                self.events.put(("threat_done", result))
            except ScanCancelled:
                self.events.put(("scan_cancelled", None))
            except Exception as exc:
                self.events.put(("error", f"{type(exc).__name__}: {exc}"))

        self.worker = threading.Thread(target=worker, daemon=True)
        self.worker.start()
        self._log(f"Hunting fake system files across {root} …")

    def _poll_events(self):
        try:
            while True:
                event = self.events.get_nowait()
                kind = event[0]
                if kind == "progress":
                    _, stage, pct = event
                    self.progress.configure(value=pct)
                    self.lbl_status.configure(text=f"{stage} — {pct}%")
                elif kind == "progress_text":
                    _, stage = event
                    if self.progress.cget("mode") != "indeterminate":
                        self.progress.configure(mode="indeterminate")
                        self.progress.start(12)
                    self.lbl_status.configure(text=stage)
                elif kind == "threat_done":
                    self.progress.stop()
                    self._set_busy(False)
                    self.progress.configure(mode="determinate", maximum=100, value=100)
                    self.lbl_status.configure(text="Done")
                    self.threat_result = event[1]
                    self.result = None
                    self._show_threat_result()
                elif kind == "scan_done":
                    self._set_busy(False)
                    self.progress.configure(value=100)
                    self.lbl_status.configure(text="Done")
                    self.result = event[1]
                    self._show_result()
                elif kind == "scan_cancelled":
                    self.progress.stop()
                    self.progress.configure(mode="determinate", maximum=100)
                    self._set_busy(False)
                    self.lbl_status.configure(text="Cancelled")
                    self._log("Scan cancelled.")
                elif kind == "op_done":
                    self._set_busy(False)
                    _, fn = event
                    fn()
                elif kind == "error":
                    self.progress.stop()
                    self.progress.configure(mode="determinate", maximum=100)
                    self._set_busy(False)
                    self.lbl_status.configure(text="Error")
                    self._log(f"ERROR: {event[1]}")
                    self._messagebox.showerror("Something went wrong", event[1])
        except queue.Empty:
            pass
        self.root.after(120, self._poll_events)

    def _clear_trees(self):
        for tree in self._trees:
            for item in tree.get_children():
                tree.delete(item)
        self._item_file.clear()
        self._item_empty.clear()
        self._item_threat.clear()
        self._item_name.clear()
        self._item_org.clear()
        self._item_protected.clear()
        self.selected_dupes.clear()
        self.selected_empty.clear()
        self.keeper_paths.clear()
        self.plan = []
        self.threat_result = None
        self.btn_delete.configure(state="disabled")
        self.btn_delete_empty.configure(state="disabled")
        self.btn_delete_names.configure(state="disabled")
        self.btn_apply_org.configure(state="disabled")
        self.btn_threat_delete.configure(state="disabled")
        self.btn_threat_reveal.configure(state="disabled")
        self.btn_lookup_ms.configure(state="disabled")
        self.btn_lookup_vt.configure(state="disabled")
        self.txt_threat_details.delete("1.0", "end")

    def _show_result(self):
        r = self.result
        if r is None:
            return
        n_dup = sum(len(g.files) for g in r.groups)
        self.lbl_stats.configure(
            text=f"{len(r.files)} files  •  {human_size(r.total_size)}  •  "
                 f"{len(r.groups)} duplicate groups ({n_dup} files, wasted {human_size(r.wasted_size)})  •  "
                 f"{len(r.empty_trees)} empty trees ({r.empty_folder_count} folders)  •  "
                 f"{len(r.name_lookalikes)} name look-alike groups  •  "
                 f"{len(r.protected)} protected  •  {r.elapsed:.1f}s")
        self.lbl_dupes.configure(
            text=(f"{len(r.groups)} groups  •  recoverable: "
                  f"{human_size(r.wasted_size)} (minus protected copies)" if r.groups
                  else "No duplicates found. 🎉")
            + "  •  double-click a file to open it, click ✓ to toggle")
        self._log(f"Scan complete: {len(r.files)} files, {len(r.groups)} duplicate groups, "
                  f"{len(r.empty_trees)} empty trees ({r.empty_folder_count} folders), "
                  f"{len(r.protected)} protected, {len(r.errors)} errors in {r.elapsed:.1f}s")
        for err in r.errors[:20]:
            self._log(f"  ! {err}")
        for d in r.skipped_dirs[:20]:
            self._log(f"  skipped (app internals / hidden): {d}")
        if r.skipped_dirs:
            self._log(f"  …and {max(0, len(r.skipped_dirs) - 20)} more skipped folders")

        self._populate_duplicates()
        self._populate_name_lookalikes()
        self._populate_empty()
        self._populate_protected()
        if self.var_organize.get():
            self._refresh_after_scan(rebuild=True)
        else:
            self.lbl_org.configure(text="Organize is off — tick “Build organize-by-type plan” and rescan, "
                                        "or press Rebuild plan.")
            self._plan_to_tree()

    def _refresh_after_scan(self, rebuild: bool):
        if self.result is None:
            return
        if rebuild:
            dest = self._dest_root()
            if dest:
                mode = "extension" if self.var_mode.get() == "By extension" else "category"
                self.plan = build_plan(self.result.files, dest, mode=mode,
                                       protected=self.result.protected,
                                       exclude_protected=self.var_protect.get())
        self._populate_duplicates()
        self._plan_to_tree()

    # ------------------------------------------------------------- duplicates UI
    def _populate_duplicates(self):
        tree = self.tree_dupes
        for item in tree.get_children():
            tree.delete(item)
        self._item_file.clear()
        self.selected_dupes.clear()
        self.keeper_paths.clear()
        if self.result is None or not self.result.groups:
            self.btn_delete.configure(state="disabled")
            return
        protected = self.result.protected
        strategy = self.var_keeper.get()
        stripe = 0
        for gi, group in enumerate(self.result.groups, 1):
            header = tree.insert("", "end", iid=f"g{gi}",
                                 values=("", f"Group {gi} — {len(group.files)} copies",
                                         f"{human_size(group.size)} each · wasted {human_size(group.wasted)}",
                                         human_size(group.size), "", ""),
                                 tags=("group",))
            keeper = pick_keeper(group.files, strategy)
            self.keeper_paths.add(str(keeper.path))
            ordered = [keeper] + sorted((f for f in group.files if f is not keeper),
                                        key=lambda f: str(f.path))
            for f in ordered:
                stripe += 1
                is_keeper = f is keeper
                is_prot = str(f.path) in protected
                if is_keeper:
                    status, check, tags = "★ KEEP", "🔒", ("keeper",)
                elif is_prot:
                    status, check, tags = "🛡 Protected", "—", ("protected",)
                else:
                    status, check, tags = "Duplicate", "☑", ("dupe",)
                    self.selected_dupes.add(str(f.path))
                tags = tags + (("odd" if stripe % 2 else "even"),)
                when = datetime.fromtimestamp(f.mtime).strftime("%Y-%m-%d %H:%M")
                iid = f"f{stripe}"
                self._item_file[iid] = f
                tree.insert(header, "end", iid=iid,
                            values=(check, f.path.name, str(f.path.parent),
                                    human_size(f.size), when, status), tags=tags)
        self._update_delete_button()

    # ------------------------------------------------------------- name look-alikes UI
    def _lookalike_deletable(self) -> list[Path]:
        """Copies beyond the keeper in each identical-content look-alike subgroup.

        Keeper = the plain-named original (`image.jpg` over `image (1).jpg`),
        then shortest path. Protected files are never deletable.
        """
        if self.result is None:
            return []
        protected = self.result.protected
        deletable: list[Path] = []
        for group in self.result.name_lookalikes:
            for subgroup in group.identical_subgroups():
                def keeper_key(f: FileInfo):
                    original, _ext = normalize_name_for_duplicates(f.path.name)
                    stem = Path(f.path.name).stem.lower()
                    # Files needing suffix stripping are the copies, not keepers.
                    return (0 if stem == original else 1, len(str(f.path)), str(f.path))

                keeper = min(subgroup, key=keeper_key)
                for f in subgroup:
                    if f is not keeper and str(f.path) not in protected:
                        deletable.append(f.path)
        return deletable

    def _populate_name_lookalikes(self):
        tree = self.tree_names
        for item in tree.get_children():
            tree.delete(item)
        self._item_name.clear()
        if self.result is None or not self.result.name_lookalikes:
            self.lbl_names.configure(text="No copy-named look-alikes found. 🎉"
                                     if self.result else "No scan yet.")
            self.btn_delete_names.configure(state="disabled")
            return
        groups = self.result.name_lookalikes
        n_ident = sum(1 for g in groups if g.verdict == "identical")
        n_mixed = sum(1 for g in groups if g.verdict == "mixed")
        deletable = self._lookalike_deletable()
        self.lbl_names.configure(
            text=f"{len(groups)} look-alike group(s) — {n_ident} identical by hash, "
                 f"{n_mixed} mixed, {len(groups) - n_ident - n_mixed} different content "
                 f"(names alone prove nothing!)")
        self.btn_delete_names.configure(
            state="normal" if deletable and not self._busy else "disabled",
            text=f"Delete {len(deletable)} identical copies…" if deletable
            else "Delete identical copies…")
        stripe = 0
        for gi, group in enumerate(groups, 1):
            verdict = ("✔ Identical content — true duplicates" if group.verdict == "identical"
                       else "◐ Mixed — some identical, some different" if group.verdict == "mixed"
                       else "✘ Different content — check before deleting")
            header = tree.insert("", "end", iid=f"ng{gi}",
                                 values=(group.normalized_name, verdict,
                                         f"{len(group.files)} files", "", ""),
                                 tags=("group",))
            for f in group.files:
                stripe += 1
                digest = group.hashes.get(str(f.path), "")
                prot = self.result is not None and str(f.path) in self.result.protected
                status = ("🛡 Protected" if prot else
                          ("Identical content" if group.identical else "Different content"))
                tags = ((("protected",) if prot else ("dupe",))
                        + (("odd" if stripe % 2 else "even"),))
                self._item_name[f"nf{stripe}"] = f
                tree.insert(header, "end", iid=f"nf{stripe}",
                            values=(f.path.name, str(f.path.parent), human_size(f.size),
                                    (digest[:12] + "…" if digest else "— (size differs)"),
                                    status), tags=tags)

    def _delete_lookalike_identical(self):
        paths = self._lookalike_deletable()
        if not paths:
            return
        total = sum(p.stat().st_size for p in paths if p.exists())
        if self.var_dry_run.get():
            for p in paths:
                self._log(f"[dry run] would delete identical look-alike copy: {p}")
            self._messagebox.showinfo(
                "Dry run",
                f"Preview only — {len(paths)} provably-identical copies "
                f"({human_size(total)}) would be deleted; the plain-named original "
                "of each group is kept. Untick “Preview only” to really delete.")
            return
        if not self._messagebox.askyesno(
                "Delete identical copies?",
                f"Delete {len(paths)} files ({human_size(total)}) whose contents are "
                "SHA-256-identical to a kept original?\n\n"
                "On Windows they go to the Recycle Bin. Look-alikes with *different* "
                "content are never touched by this button."):
            return
        self._set_busy(True)
        self.cancel_event = threading.Event()

        def worker():
            deleted, errors = delete_files(paths, mode="recycle")
            self.events.put(("op_done", lambda: self._after_delete_names(deleted, errors)))

        threading.Thread(target=worker, daemon=True).start()
        self._log(f"Deleting {len(paths)} identical look-alike copy/copies…")

    def _after_delete_names(self, deleted, errors):
        for p in deleted:
            self._log(f"Deleted (Recycle Bin): {p}")
        for e in errors:
            self._log(f"  ! {e}")
        self.lbl_status.configure(text=f"Deleted {len(deleted)} file(s)")
        if self._messagebox.askyesno("Done", f"Deleted {len(deleted)} identical copy/copies."
                                     + (f"\n{len(errors)} failed — see Log." if errors else "")
                                     + "\nRescan to refresh the lists?"):
            self._start_scan()
        else:
            self._set_busy(False)

    def _update_delete_button(self):
        n = len(self.selected_dupes)
        size = 0
        if self.result:
            by_path = {str(f.path): f.size for g in self.result.groups for f in g.files}
            size = sum(by_path.get(p, 0) for p in self.selected_dupes)
        self.btn_delete.configure(state="normal" if n and not self._busy else "disabled")
        self.btn_delete.configure(text=f"Delete {n} selected ({human_size(size)})…"
                                  if n else "Delete selected…", )

    # ------------------------------------------------------------- open-on-double-click
    def _open_with_association(self, path):
        """Open like Explorer would: the OS association for this file type.
        (Threats-tab rows deliberately use reveal instead — see there.)"""
        if open_path(path):
            self._log(f"Opened: {path}")
        else:
            self._messagebox.showwarning(
                "Could not open", f"No longer exists, or no app is associated with it:\n{path}")

    @staticmethod
    def _event_row(tree, event):
        try:
            return tree.identify_row(event.y)
        except Exception:
            return ""

    def _open_dupe_row(self, event=None):
        f = self._item_file.get(self._event_row(self.tree_dupes, event) if event else "")
        if f is not None:
            self._open_with_association(f.path)

    def _open_name_row(self, event=None):
        f = self._item_name.get(self._event_row(self.tree_names, event) if event else "")
        if f is not None:
            self._open_with_association(f.path)

    def _open_org_row(self, event=None):
        entry = self._item_org.get(self._event_row(self.tree_org, event) if event else "")
        if entry is not None:
            target = entry.src if entry.src.exists() else entry.dst
            if target is not None:
                self._open_with_association(target)

    def _open_empty_row(self, event=None):
        tree_obj = self._item_empty.get(self._event_row(self.tree_empty, event) if event else "")
        if tree_obj is not None:
            self._open_with_association(tree_obj.path)

    def _open_protected_row(self, event=None):
        path = self._item_protected.get(
            self._event_row(self.tree_prot, event) if event else "")
        if path is not None:
            self._open_with_association(path)

    def _reveal_threat_row(self, event=None):
        """Threats are suspected malware masquerades — double-click reveals
        the file in Explorer instead of executing it."""
        finding = self._item_threat.get(
            self._event_row(self.tree_threats, event) if event else "")
        if finding is not None:
            if reveal_in_explorer(finding.path):
                self._log(f"Revealed suspected file in Explorer (not executed): {finding.path}")
            else:
                self._messagebox.showwarning("Could not reveal",
                                             f"No longer exists:\n{finding.path}")

    @staticmethod
    def _clicked_checkbox(tree, event) -> bool:
        """Single-click selection toggling lives on the ✓ column only, so a
        double-click anywhere on the row can open the file (Explorer-style).
        A double-click on ✓ toggles twice — net effect: selection unchanged."""
        if event is None:
            return True  # keyboard (Space) toggle
        try:
            return tree.identify_column(event.x) == "#1"
        except Exception:
            return False

    def _toggle_dupe_row(self, _event=None):
        if not self._clicked_checkbox(self.tree_dupes, _event):
            return
        tree = self.tree_dupes
        sel = tree.selection()
        if not sel:
            return
        iid = sel[0]
        f = self._item_file.get(iid)
        if f is None:
            return  # group header
        path = str(f.path)
        if path in self.keeper_paths:
            self._log(f"That is the keeper copy — pick a different “Keep” strategy or it stays.")
            return
        if self.result and path in self.result.protected:
            self._log(f"🛡 {f.path.name} is protected: {self.result.protected[path]}")
            return
        if path in self.selected_dupes:
            self.selected_dupes.discard(path)
            check = "☐"
        else:
            self.selected_dupes.add(path)
            check = "☑"
        vals = list(tree.item(iid, "values"))
        vals[0] = check
        tree.item(iid, values=vals)
        self._update_delete_button()

    def _select_all_dupes(self):
        if not self.result:
            return
        for iid, f in self._item_file.items():
            path = str(f.path)
            if path not in self.keeper_paths and path not in self.result.protected:
                self._sync_check(iid, True)
                self.selected_dupes.add(path)
            else:
                self._sync_check(iid, False) if path not in self.keeper_paths else None
        self._update_delete_button()

    def _select_none(self):
        for iid in self._item_file:
            self._sync_check(iid, False, keep_marker=True)
        self.selected_dupes.clear()
        self._update_delete_button()

    def _sync_check(self, iid, checked: bool, keep_marker: bool = False):
        f = self._item_file[iid]
        vals = list(self.tree_dupes.item(iid, "values"))
        path = str(f.path)
        if path in self.keeper_paths:
            vals[0] = "🔒"
        elif self.result and path in self.result.protected:
            vals[0] = "—"
        else:
            vals[0] = "☑" if checked else "☐"
        self.tree_dupes.item(iid, values=vals)

    def _delete_selected(self):
        if not self.selected_dupes or self.result is None:
            return
        paths = [Path(p) for p in self.selected_dupes]
        total = sum(p.stat().st_size for p in paths if p.exists())
        if self.var_dry_run.get():
            for p in paths:
                self._log(f"[dry run] would delete: {p}")
            self._messagebox.showinfo("Dry run",
                                      f"Preview only — {len(paths)} files ({human_size(total)}) "
                                      "would be deleted. Untick “Preview only” to really delete.")
            return
        if not self._messagebox.askyesno(
                "Delete duplicates?",
                f"Delete {len(paths)} duplicate files ({human_size(total)})?\n\n"
                "On Windows they go to the Recycle Bin, so you can restore them. "
                "The kept copy of each group stays put."):
            return
        self._set_busy(True)
        self.cancel_event = threading.Event()

        def worker():
            def progress(stage, done, total_):
                self.events.put(("progress", stage, int(done * 100 / total_) if total_ else 0))
            deleted, errors = delete_files(paths, mode="recycle")
            for p in deleted:
                progress("Deleted", deleted.index(p) + 1, len(paths))
            self.events.put(("op_done", lambda: self._after_delete(deleted, errors)))

        threading.Thread(target=worker, daemon=True).start()
        self._log(f"Deleting {len(paths)} duplicate file(s)…")

    def _after_delete(self, deleted, errors):
        for p in deleted:
            self._log(f"Deleted (Recycle Bin): {p}")
        for e in errors:
            self._log(f"  ! {e}")
        self.lbl_status.configure(text=f"Deleted {len(deleted)} file(s)")
        if self._messagebox.askyesno("Done", f"Deleted {len(deleted)} file(s)."
                                     + (f"\n{len(errors)} could not be deleted (see Log)." if errors else "")
                                     + "\nRescan to refresh the lists?"):
            self._start_scan()
        else:
            self._set_busy(False)

    # ------------------------------------------------------------- organize UI
    def _plan_to_tree(self):
        tree = self.tree_org
        for item in tree.get_children():
            tree.delete(item)
        movable = [e for e in self.plan if e.status == "Move"]
        dest = self._dest_root()
        self.lbl_org.configure(
            text=f"{len(movable)} file(s) to move into {dest}  •  "
                 f"{len(self.plan) - len(movable)} skipped (protected / already in place)")
        self.btn_apply_org.configure(state="normal" if movable and not self._busy else "disabled")
        stripe = 0
        self._item_org.clear()
        for e in self.plan:
            stripe += 1
            tags = (("odd" if stripe % 2 else "even"),) if e.status == "Move" else (("protected",),)
            status = "Move" if e.status == "Move" else f"Skip — {e.reason}"
            self._item_org[f"o{stripe}"] = e
            tree.insert("", "end", iid=f"o{stripe}",
                        values=(e.category, e.src.name,
                                str(e.dst) if e.dst else str(e.src), status), tags=tags)

    def _apply_org(self):
        if not self.plan:
            return
        dest = self._dest_root()
        movable = [e for e in self.plan if e.status == "Move"]
        if self.var_dry_run.get():
            for e in movable:
                self._log(f"[dry run] would move: {e.src} -> {e.dst}")
            self._messagebox.showinfo("Dry run",
                                      f"Preview only — {len(movable)} files would move into {dest}.\n"
                                      "Untick “Preview only” to really move them.")
            return
        if not self._messagebox.askyesno(
                "Apply organize plan?",
                f"Move {len(movable)} files into category folders under:\n{dest}\n\n"
                "Protected app/system files are skipped. An undo manifest is saved, "
                "and existing files are never overwritten (duplicates get “ (1)”, “ (2)” …)."):
            return
        self._set_busy(True)
        self.cancel_event = threading.Event()
        plan = list(self.plan)

        def worker():
            def progress(stage, done, total):
                self.events.put(("progress", stage, int(done * 100 / total) if total else 0))
            try:
                manifest, moves, errors = apply_plan(plan, dest, progress=progress,
                                                     cancel=self.cancel_event)
                self.events.put(("op_done", lambda: self._after_organize(manifest, moves, errors)))
            except ScanCancelled:
                self.events.put(("op_done", lambda: self._log("Organize cancelled.")))
            except Exception as exc:
                self.events.put(("error", f"{type(exc).__name__}: {exc}"))

        threading.Thread(target=worker, daemon=True).start()
        self._log(f"Moving {len(movable)} file(s) into {dest} …")

    def _after_organize(self, manifest, moves, errors):
        self.last_manifest = Path(manifest)
        for m in moves:
            self._log(f"Moved: {m.src} -> {m.dst}")
        for e in errors:
            self._log(f"  ! {e}")
        self.lbl_status.configure(text=f"Moved {len(moves)} file(s)")
        self._messagebox.showinfo("Done",
                                  f"Moved {len(moves)} file(s) into {self._dest_root()}."
                                  + (f"\n{len(errors)} failed — see Log." if errors else "")
                                  + f"\nUndo manifest:\n{manifest}")
        if self._messagebox.askyesno("Rescan?", "Rescan the root folder to refresh the lists?"):
            self._start_scan()
        else:
            self._set_busy(False)

    def _undo(self):
        dest = self._dest_root()
        manifest = self.last_manifest or (latest_manifest(dest) if dest else None)
        if not manifest or not Path(manifest).exists():
            self._messagebox.showinfo("Nothing to undo",
                                      "No organize manifest found for this destination yet.")
            return
        if not self._messagebox.askyesno("Undo organize?",
                                         f"Move everything back according to:\n{manifest}?"):
            return
        restored, errors = undo_manifest(manifest)
        self._log(f"Undo: restored {restored} file(s) from {manifest}")
        for e in errors:
            self._log(f"  ! {e}")
        self._messagebox.showinfo("Undo done", f"Restored {restored} file(s)."
                                  + (f"\n{len(errors)} problems — see Log." if errors else ""))
        if self.result is not None and self._messagebox.askyesno("Rescan?", "Rescan now?"):
            self._start_scan()

    # ------------------------------------------------------------- empty trees UI
    def _populate_empty(self):
        tree = self.tree_empty
        for item in tree.get_children():
            tree.delete(item)
        self._item_empty.clear()
        self.selected_empty.clear()
        if self.result is None or not self.result.empty_trees:
            self.lbl_empty.configure(
                text="No empty folder trees found. 🎉" if self.result
                else "No scan yet.")
            self.btn_delete_empty.configure(state="disabled")
            return
        trees = self.result.empty_trees
        self.lbl_empty.configure(
            text=f"{len(trees)} empty tree(s)  •  {self.result.empty_folder_count} folders total  •  "
                 "each row is a whole tree — deleting it removes every empty folder inside it"
                 "  •  double-click a folder to open it")
        stripe = 0
        for tree_obj in trees:
            stripe += 1
            prot = tree_obj.protected_reason is not None
            if prot:
                check, status = "—", f"🛡 Protected — {tree_obj.protected_reason}"
                tags = ("protected",)
            else:
                check, status = "☑", "Empty tree — safe to delete"
                tags = ("dupe",)
                self.selected_empty.add(str(tree_obj.path))
            tags = tags + (("odd" if stripe % 2 else "even"),)
            iid = f"e{stripe}"
            self._item_empty[iid] = tree_obj
            tree.insert("", "end", iid=iid,
                        values=(check, tree_obj.path.name or str(tree_obj.path),
                                str(tree_obj.path.parent), tree_obj.folder_count, status),
                        tags=tags)
        self._update_empty_button()

    def _update_empty_button(self):
        n = len(self.selected_empty)
        folders = sum(t.folder_count for t in self._item_empty.values()
                      if str(t.path) in self.selected_empty)
        self.btn_delete_empty.configure(state="normal" if n and not self._busy else "disabled")
        self.btn_delete_empty.configure(
            text=f"Delete {n} tree(s) ({folders} folders)…" if n else "Delete selected trees…")

    def _sync_empty_check(self, iid, checked=None):
        tree_obj = self._item_empty[iid]
        vals = list(self.tree_empty.item(iid, "values"))
        if tree_obj.protected_reason:
            vals[0] = "—"
        else:
            on = checked if checked is not None else (str(tree_obj.path) in self.selected_empty)
            vals[0] = "☑" if on else "☐"
        self.tree_empty.item(iid, values=vals)

    def _toggle_empty_row(self, _event=None):
        if not self._clicked_checkbox(self.tree_empty, _event):
            return
        sel = self.tree_empty.selection()
        if not sel:
            return
        tree_obj = self._item_empty.get(sel[0])
        if tree_obj is None:
            return
        if tree_obj.protected_reason:
            self._log(f"🛡 {tree_obj.path} is protected: {tree_obj.protected_reason}")
            return
        path = str(tree_obj.path)
        if path in self.selected_empty:
            self.selected_empty.discard(path)
        else:
            self.selected_empty.add(path)
        self._sync_empty_check(sel[0])
        self._update_empty_button()

    def _select_all_empty(self):
        for iid, tree_obj in self._item_empty.items():
            if not tree_obj.protected_reason:
                self.selected_empty.add(str(tree_obj.path))
                self._sync_empty_check(iid, True)
        self._update_empty_button()

    def _select_none_empty(self):
        self.selected_empty.clear()
        for iid in self._item_empty:
            self._sync_empty_check(iid, False)
        self._update_empty_button()

    def _delete_selected_empty(self):
        if not self.selected_empty or self.result is None:
            return
        chosen = [t for t in self.result.empty_trees if str(t.path) in self.selected_empty]
        folders = sum(t.folder_count for t in chosen)
        if self.var_dry_run.get():
            for t in chosen:
                self._log(f"[dry run] would delete empty tree ({t.folder_count} folder(s)): {t.path}")
            self._messagebox.showinfo(
                "Dry run",
                f"Preview only — {len(chosen)} empty tree(s) ({folders} folders) would be deleted. "
                "Untick “Preview only” to really delete them.")
            return
        if not self._messagebox.askyesno(
                "Delete empty trees?",
                f"Delete {len(chosen)} empty folder tree(s) — {folders} folders in total?\n\n"
                "These trees contain no files at all. Each tree is re-checked right before "
                "deletion, folders are removed deepest-first with rmdir only (never files), "
                "and the folder you picked as root is never deleted.\n\n"
                "Note: folder deletion is permanent (empty folders can't go to the Recycle Bin)."):
            return
        self._set_busy(True)
        self.cancel_event = threading.Event()

        def worker():
            def progress(stage, done, total):
                self.events.put(("progress", stage, int(done * 100 / total) if total else 0))
            try:
                deleted, removed, errors = delete_empty_trees(
                    chosen, progress=progress, cancel=self.cancel_event)
                self.events.put(("op_done", lambda: self._after_delete_empty(deleted, removed, errors)))
            except ScanCancelled:
                self.events.put(("op_done", lambda: self._log("Empty-tree deletion cancelled.")))
            except Exception as exc:
                self.events.put(("error", f"{type(exc).__name__}: {exc}"))

        threading.Thread(target=worker, daemon=True).start()
        self._log(f"Deleting {len(chosen)} empty tree(s) ({folders} folders)…")

    def _after_delete_empty(self, deleted, removed, errors):
        for p in deleted:
            self._log(f"Deleted empty tree: {p}")
        for e in errors:
            self._log(f"  ! {e}")
        self.lbl_status.configure(text=f"Deleted {len(deleted)} empty tree(s) — {removed} folders")
        if self._messagebox.askyesno("Done", f"Deleted {len(deleted)} empty tree(s) "
                                     f"({removed} folders)."
                                     + (f"\n{len(errors)} problem(s) — see Log." if errors else "")
                                     + "\nRescan to refresh the lists?"):
            self._start_scan()
        else:
            self._set_busy(False)

    # ------------------------------------------------------------- threats UI
    def _threat_summary_text(self, r: SystemScanResult) -> str:
        c = r.severity_counts
        return (f"{len(r.findings)} potential threat(s) — Critical {c.get('Critical', 0)} · "
                f"High {c.get('High', 0)} · Medium {c.get('Medium', 0)} · Low {c.get('Low', 0)}"
                + (" · signatures checked" if r.signatures_checked else ""))

    def _show_threat_result(self):
        r = self.threat_result
        if r is None:
            return
        self.lbl_stats.configure(
            text=f"System scan: {r.total_files:,} files  •  {r.executable_files:,} executables/binaries  •  "
                 f"{len(r.findings)} potential threats  •  "
                 f"{len(r.errors) + r.dropped_errors} walk errors  •  {r.elapsed:.1f}s")
        self.lbl_threats.configure(
            text=self._threat_summary_text(r)
            + "  •  double-click reveals in Explorer (suspects are never executed)")
        for lbl in (self.lbl_dupes, self.lbl_org, self.lbl_empty):
            lbl.configure(text="— (run a normal scan for this tab)")
        self._log(f"System scan complete: {r.total_files:,} files, {r.executable_files:,} "
                  f"executables checked, {len(r.findings)} potential threat(s), "
                  f"{len(r.errors) + r.dropped_errors} walk error(s) in {r.elapsed:.1f}s")
        for f in r.findings[:25]:
            self._log(f"  [{f.severity}] {f.path}")
        if len(r.findings) > 25:
            self._log(f"  …and {len(r.findings) - 25} more — see the Threats tab / export the report.")
        sev_tag = {"Critical": "crit", "High": "high", "Medium": "med", "Low": "lowt"}
        tree = self.tree_threats
        for item in tree.get_children():
            tree.delete(item)
        self._item_threat.clear()
        stripe = 0
        for f in r.findings:
            stripe += 1
            iid = f"t{stripe}"
            self._item_threat[iid] = f
            tree.insert("", "end", iid=iid,
                        values=(f.severity, f.name, str(f.path),
                                self._size_vs_genuine_text(f),
                                f.comparison or (f.reasons[0] if f.reasons else ""),
                                f.signer or "—"),
                        tags=(sev_tag.get(f.severity, "med"), "odd" if stripe % 2 else "even"))
        if not r.findings:
            self._log("No files mimicking system filenames were found. 🎉")

    @staticmethod
    def _size_vs_genuine_text(f: ThreatFinding) -> str:
        if f.size is None:
            return "—"
        if f.canonical_size is None:
            return human_size(f.size)
        if f.size_delta == 0:
            return f"{human_size(f.size)} = genuine"
        pct = f.size_delta * 100.0 / f.canonical_size if f.canonical_size else 0.0
        return f"{human_size(f.size)} (Δ {f.size_delta:+,} B, {pct:+.1f}%)"

    def _selected_threat(self) -> ThreatFinding | None:
        sel = self.tree_threats.selection()
        return self._item_threat.get(sel[0]) if sel else None

    def _show_threat_details(self):
        f = self._selected_threat()
        busy_off = "normal" if f and not self._busy else "disabled"
        self.btn_threat_delete.configure(state=busy_off)
        self.btn_threat_reveal.configure(state=busy_off)
        self.btn_lookup_ms.configure(state=busy_off)
        self.btn_lookup_vt.configure(
            state="normal" if f and f.sha256 and not self._busy else "disabled")
        box = self.txt_threat_details
        box.delete("1.0", "end")
        if f is None:
            return
        lines = [f"[{f.severity}] {f.path}", ""]
        lines += [f"  - {reason}" for reason in f.reasons]
        if f.comparison:
            lines.append(f"Comparison: {f.comparison}")
        if f.size is not None:
            lines.append(f"Size: {f.size:,} bytes"
                         + (f"  (genuine: {f.canonical_size:,} bytes, "
                            f"delta {f.size_delta:+,} bytes)" if f.canonical_size else ""))
        exp = expected_profile(f.name)
        if exp["publisher"].startswith("Microsoft"):
            lines.append(f"Expected (genuine system file): publisher {exp['publisher']}, "
                         f"kind {exp['kind']}")
        if f.metadata_differences:
            lines.append("Metadata differs from the genuine copy:")
            lines += [f"  - {d}" for d in f.metadata_differences]
        elif f.metadata and f.canonical_metadata:
            lines.append(f"Metadata matches genuine copy (company: "
                         f"{f.metadata.get('company', '?')})")
        elif f.canonical_metadata and not f.metadata:
            lines.append("Metadata: no version info of its own, while the genuine file "
                         f"carries company '{f.canonical_metadata.get('company', '?')}'")
        if f.canonical_path:
            lines.append(f"Genuine file should be: {f.canonical_path}")
        if f.sha256:
            lines.append(f"SHA-256: {f.sha256}")
        if f.signer:
            lines.append(f"Signature: {f.signer}")
        if f.related:
            lines.append("Same content also at:")
            lines += [f"  = {p}" for p in f.related]
        for label, url in threat_lookup_urls(f).items():
            lines.append(f"Lookup ({label}): {url}")
        box.insert("end", "\n".join(lines))

    def _open_lookup(self, kind: str):
        """Open a free web lookup in the user's browser. Only the filename or
        SHA-256 goes into the URL — the file itself is never uploaded, and
        nothing is downloaded or executed by Sieve."""
        f = self._selected_threat()
        if f is None:
            return
        url = threat_lookup_urls(f).get(kind)
        if not url:
            self._messagebox.showinfo("No hash yet",
                                      "This finding has no SHA-256 to look up. "
                                      "Re-run the system scan to compute it.")
            return
        import webbrowser
        webbrowser.open(url)
        self._log(f"Opened {kind} lookup for {f.name} (filename/hash only — no file sent)")

    def _reveal_threat(self):
        f = self._selected_threat()
        if f is None:
            return
        if reveal_in_explorer(f.path):
            self._log(f"Revealed suspected file in Explorer (not executed): {f.path}")
        else:
            self._log(f"  ! Could not reveal {f.path}")

    def _delete_threat(self):
        f = self._selected_threat()
        if f is None:
            return
        if self.var_dry_run.get():
            self._log(f"[dry run] would delete suspected file: {f.path}")
            self._messagebox.showinfo(
                "Dry run",
                f"Preview only — this suspected file would be sent to the Recycle Bin:\n{f.path}\n\n"
                "Untick “Preview only” to really delete it.")
            return
        if not self._messagebox.askyesno(
                "Delete suspected file?",
                f"Send this suspected fake system file to the Recycle Bin?\n\n{f.path}\n\n"
                f"Severity: {f.severity}\n"
                + ("\n".join(f"• {r}" for r in f.reasons[:4]))
                + "\n\nOnly this file is touched — genuine system copies elsewhere are "
                  "never deleted by this action. You can restore it from the Recycle Bin "
                  "if it turns out to be legitimate."):
            return
        self._set_busy(True)
        path, finding = f.path, f

        def worker():
            deleted, errors = delete_files([path], mode="recycle")
            self.events.put(("op_done", lambda: self._after_delete_threat(finding, deleted, errors)))

        threading.Thread(target=worker, daemon=True).start()
        self._log(f"Sending suspected file to the Recycle Bin: {path}")

    def _after_delete_threat(self, finding, deleted, errors):
        for e in errors:
            self._log(f"  ! {e}")
        if deleted:
            self._log(f"Deleted (Recycle Bin): {finding.path}")
            if self.threat_result is not None and finding in self.threat_result.findings:
                self.threat_result.findings.remove(finding)
                self.lbl_threats.configure(text=self._threat_summary_text(self.threat_result))
            for iid, f in list(self._item_threat.items()):
                if f is finding:
                    self.tree_threats.delete(iid)
                    del self._item_threat[iid]
            self.txt_threat_details.delete("1.0", "end")
            self.btn_threat_delete.configure(state="disabled")
            self.btn_threat_reveal.configure(state="disabled")
            self.btn_lookup_ms.configure(state="disabled")
            self.btn_lookup_vt.configure(state="disabled")
        self.lbl_status.configure(text="Done")

    def _copy_threat_summary(self):
        r = self.threat_result
        if r is None or not r.findings:
            self._messagebox.showinfo("Nothing to copy", "Run a system scan first.")
            return
        lines = [self._threat_summary_text(r), f"Root: {r.root}", ""]
        for f in r.findings:
            size_txt = (f" | size Δ {f.size_delta:+,} B vs genuine" if f.size_delta else "")
            lines.append(f"[{f.severity}] {f.path} — {f.comparison or f.reasons[0]}{size_txt}")
        self.root.clipboard_clear()
        self.root.clipboard_append("\n".join(lines))
        self._log("Threat summary copied to the clipboard.")

    def _export_threats(self):
        r = self.threat_result
        if r is None:
            self._messagebox.showinfo("Nothing to export", "Run a system scan first.")
            return
        chosen = self._filedialog.asksaveasfilename(
            title="Export threat report", initialfile="file-sieve-threat-report.json",
            defaultextension=".json",
            filetypes=[("JSON report", "*.json"), ("Text report", "*.txt")])
        if not chosen:
            return
        if chosen.lower().endswith(".txt"):
            lines = [self._threat_summary_text(r), f"Root: {r.root}", ""]
            for f in r.findings:
                lines += [f"[{f.severity}] {f.path}"] + [f"    - {x}" for x in f.reasons]
                if f.comparison:
                    lines.append(f"    comparison: {f.comparison}")
                if f.size is not None:
                    lines.append(f"    size: {f.size:,} B"
                                 + (f" (genuine {f.canonical_size:,} B, delta {f.size_delta:+,} B)"
                                    if f.canonical_size else ""))
                lines += [f"    metadata differs — {d}" for d in f.metadata_differences]
                if f.signer:
                    lines.append(f"    signature: {f.signer}")
                for label, url in threat_lookup_urls(f).items():
                    lines.append(f"    lookup ({label}): {url}")
            Path(chosen).write_text("\n".join(lines), encoding="utf-8")
        else:
            Path(chosen).write_text(
                json.dumps(system_result_to_dict(r), indent=2), encoding="utf-8")
        self._log(f"Threat report exported to {chosen}")

    # ------------------------------------------------------------- protected UI
    def _populate_protected(self):
        tree = self.tree_prot
        for item in tree.get_children():
            tree.delete(item)
        if not self.result:
            return
        prot_empty = [t for t in self.result.empty_trees if t.protected_reason]
        self.lbl_prot.configure(
            text=f"{len(self.result.protected)} protected file(s)"
                 + (f" + {len(prot_empty)} protected empty tree(s)" if prot_empty else "")
                 + " — Sieve will not move or delete these  •  double-click to open"
                 + ("" if self.var_protect.get() else "  (protection is currently OFF — override active!)"))
        stripe = 0
        self._item_protected.clear()
        for path, reason in sorted(self.result.protected.items()):
            self._item_protected[f"pf{stripe}"] = Path(path)
            tree.insert("", "end", iid=f"pf{stripe}", values=(path, reason),
                        tags=((("odd" if stripe % 2 else "even")), "protected"))
            stripe += 1
        for t in prot_empty:
            self._item_protected[f"pf{stripe}"] = t.path
            tree.insert("", "end", iid=f"pf{stripe}",
                        values=(f"{t.path}  (empty tree, {t.folder_count} folder(s))",
                                t.protected_reason),
                        tags=((("odd" if stripe % 2 else "even")), "protected"))
            stripe += 1
        # Folders pruned as app internals are worth a footnote in the log.
        if self.result.skipped_dirs:
            self._log(f"Note: {len(self.result.skipped_dirs)} app-internal/hidden folder(s) were pruned from the scan.")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="file-sieve",
        description="File Sieve — find duplicates and organize files by type, without breaking apps.")
    parser.add_argument("path", nargs="?", help="Root folder (omit to launch the GUI)")
    parser.add_argument("--json", metavar="FILE", help="Write a JSON report of the scan")
    parser.add_argument("--min-mb", type=float, default=0, help="Ignore files smaller than this (MB)")
    parser.add_argument("--hidden", action="store_true", help="Include hidden files/folders")
    parser.add_argument("--no-duplicates", action="store_true", help="Skip duplicate detection")
    parser.add_argument("--no-name-lookalikes", action="store_true",
                        help="Skip copy-name look-alike detection (e.g. 'image (1).jpg')")
    parser.add_argument("--no-empty", action="store_true", help="Skip empty folder tree detection")
    parser.add_argument("--delete-empty-trees", action="store_true",
                        help="Delete entire empty folder trees (needs --apply; default dry run)")
    parser.add_argument("--no-protect", action="store_true",
                        help="DANGEROUS: do not protect app/system files")
    parser.add_argument("--organize", action="store_true", help="Build an organize-by-type plan")
    parser.add_argument("--dest", metavar="DIR", help="Organize destination (default: <root>/_Organized)")
    parser.add_argument("--mode", choices=["category", "extension"], default="category",
                        help="Organize folders by category (default) or by extension")
    parser.add_argument("--apply", action="store_true", help="Actually move files (default: dry run)")
    parser.add_argument("--limit", type=int, default=0, help="Only print this many plan entries")
    parser.add_argument("--undo", action="store_true", help="Undo the last organize run into --dest")
    parser.add_argument("--system-scan", action="store_true",
                        help="Hunt the whole drive (default: system drive, C:) for executables "
                             "mimicking genuine system filenames; compares content against the "
                             "real system copies and reports potential threats")
    parser.add_argument("--no-signature-check", action="store_true",
                        help="Skip Authenticode signature verification in --system-scan")
    parser.add_argument("--lookup-urls", action="store_true",
                        help="With --system-scan, print free web lookup links per finding "
                             "(Microsoft Learn search by filename, VirusTotal by SHA-256). "
                             "Only the name/hash go into the URL — no file is uploaded")
    args = parser.parse_args(argv)

    if args.path or args.organize or args.undo or args.delete_empty_trees or args.system_scan:
        return run_cli(args)

    import tkinter as tk
    root = tk.Tk()
    FileSieveApp(root)
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
