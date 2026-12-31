# ◈ File Sieve

A lightweight (Python standard library only — nothing to install) tool that
sifts a folder tree looking for **duplicate files** and can **tidy loose
files into type folders** (`Images`, `PDFs`, `ZIPs`, `Docs`, `Audio`,
`Video`, `Code`, `Other`) — while refusing to touch files that belong to
an application, so nothing breaks.

## Run it

```
python file_sieve.py            # GUI (dark/light theme toggle, top-right)
```

or double-click `run.bat`. Python 3.10+ on Windows/macOS/Linux.

## GUI walkthrough

1. **Root folder** — pick the folder to sift (everything under it is scanned
   recursively, in a background thread with a progress bar and Cancel).
2. **Options**
   - *Find duplicate files* — size → partial-hash → full SHA-256 matching,
     so only byte-identical files are ever called duplicates.
   - *🛡 Protect apps & system files (recommended)* — see below.
   - *Include hidden files/folders*, *ignore smaller than … MB*.
   - *Keep:* which copy survives — `Newest`, `Oldest`, or `Shortest path`.
   - *Organize into:* destination folder (blank = `<root>\_Organized`),
     sorted *By category* or *By extension*.
   - *Preview only (dry run)* — **on by default**: Delete/Apply only log
     what *would* happen. Untick to really act.
3. **Duplicates tab** — groups of identical files; the keeper copy is marked
   `★ KEEP 🔒`, other copies are ticked by default. Double-click a row to
   tick/untick it, then **Delete selected…** (goes to the Recycle Bin on
   Windows, so it's undoable).
4. **Organize by type tab** — the full move plan (`from → to`) before
   anything moves. **Apply plan…** moves files (never overwriting —
   collisions become `name (1).ext`), and **Undo last organize** puts
   everything back from the saved manifest.
5. **Empty folders tab** — whole *empty trees*: subtrees containing no files
   at all, however deep (`Old\2021\a\b\c` counts as one tree). Tick trees
   and **Delete selected trees…** removes each entire tree bottom-up.
   Folders only — `rmdir`, never files — and every tree is re-verified as
   still-empty right before deletion, so a stale scan can't delete anything
   new. The root folder you picked is never deleted, folders holding only
   `.gitkeep`/hidden files aren't empty, and empty trees inside apps or
   code projects are protected like files. (Empty folders can't go to the
   Recycle Bin, so this deletion is permanent — dry-run is on by default.)
6. **🛡 Protected tab** — every file Sieve refused to touch, and why.
7. **Log tab** — everything that happened, including dry-run intentions.

## How apps are kept safe

With protection on (the default), a file is *protected* — never offered for
moving or deleting — if any of these apply:

- It's an executable/library/installer (`.exe`, `.dll`, `.so`, `.dylib`,
  `.msi`, `.jar`, `.bat`, …)
- It's an app config/lock file (`package-lock.json`, `.env`, `*.lock`, …)
  or a config named after its program (`MyApp.ini` beside `MyApp.exe`)
- It lives under a system folder (`Windows`, `Program Files`, …)
- It's inside `node_modules`, `.git`, `__pycache__`, a virtualenv, or other
  dependency/VCS/cache internals (these folders are also pruned from scans
  so hashing stays fast)
- It's inside a folder that looks like an installed/portable app:
  executables alongside libraries, a Unity `*_Data` folder, an Electron
  `resources\app.asar`, or a folder named after its own `.exe`
- It's inside a code project (`package.json`, `pyproject.toml`, `.git`,
  `*.sln`, … present in the folder or an ancestor up to the scan root)

A random photo next to a lone installer in `Downloads` is *not* protected —
only genuine app bundles are. Turn protection off only if you really mean it.

## CLI

```
python file_sieve.py C:\Photos --json dupes.json
python file_sieve.py C:\Downloads --organize --dest C:\Sorted           # dry run
python file_sieve.py C:\Downloads --organize --dest C:\Sorted --apply   # actually move
python file_sieve.py C:\Downloads --undo --dest C:\Sorted
python file_sieve.py C:\Mess --delete-empty-trees            # dry run
python file_sieve.py C:\Mess --delete-empty-trees --apply    # delete whole empty trees
python file_sieve.py C:\Mess --min-mb 1 --mode extension --no-protect   # escape hatches
```

## Tests

```
python -m unittest -v
```

Covers duplicate detection (including same-size/same-head different-middle
files), keeper strategies, every protection heuristic, organize planning
(no overwrites, protected skipped), apply + undo round-trip, deletion, and
empty-tree detection/deletion (maximal trees, `.gitkeep`/hidden blockers,
protected app/project trees, refusing trees that are no longer empty).
