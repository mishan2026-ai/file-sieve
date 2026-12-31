# ◈ File Sieve

A lightweight (Python standard library only — nothing to install) tool that
sifts a folder tree looking for **duplicate files** and can **tidy loose
files into type folders** (`Images`, `GIFs`, `PDFs`, `ZIPs`, `Docs`, `Music`,
`Voice`, `Video`, `Ebooks`, `Fonts`, `Databases`, `Disc Images`, `Code`,
`Other/<EXT>` — with source subfolders like `Images/WhatsApp`), delete whole
**empty folder trees**, and hunt an
entire drive for **fake system files** (executables mimicking `svchost.exe`
& friends) — while refusing to touch files that belong to an application,
so nothing breaks.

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
   `★ KEEP 🔒`, other copies are ticked by default. Click the **✓ column**
   (or press Space) to tick/untick a copy, then **Delete selected…** (goes
   to the Recycle Bin on Windows, so it's undoable).

   **Double-click any found file** — in Duplicates, Name look-alikes,
   Organize, Protected, and Empty-folders tabs — **opens it in its
   associated application**, exactly like double-clicking in Explorer
   (empty-tree rows open the folder). The one deliberate exception is the
   Threats tab: double-click there *reveals the suspect in Explorer*
   instead of executing it.
4. **Organize by type tab** — the full move plan (`from → to`) before
   anything moves. **Apply plan…** moves files (never overwriting —
   collisions become `name (1).ext`), and **Undo last organize** puts
   everything back from the saved manifest. Categories are fine-grained:
   `GIFs` never mix with still `Images`; songs go to `Music` (mp3/flac/…)
   while recordings/voice notes go to `Voice` (wav/amr/opus/m4a…); and
   provenance is preserved — files recognisably from **WhatsApp**
   (`…\WhatsApp\…`, `IMG-…-WA…` names), **Telegram**, **Screenshots**
   (folder or `Screenshot_…` names) or your **Camera Roll** (`DCIM`,
   `IMG_…`/`PXL_…` names) land in e.g. `Images/WhatsApp/`,
   `Images/Screenshots/`, `Voice/WhatsApp/` instead of being flattened
   together. Anything still unrecognised goes to `Other/<EXT>/` rather
   than one flat `Other/` dump. (*By extension* mode remains the purely
   mechanical alternative.)
5. **Empty folders tab** — whole *empty trees*: subtrees containing no files
   at all, however deep (`Old\2021\a\b\c` counts as one tree). Tick trees
   and **Delete selected trees…** removes each entire tree bottom-up.
   Folders only — `rmdir`, never files — and every tree is re-verified as
   still-empty right before deletion, so a stale scan can't delete anything
   new. The root folder you picked is never deleted, folders holding only
   `.gitkeep`/hidden files aren't empty, and empty trees inside apps or
   code projects are protected like files. (Empty folders can't go to the
   Recycle Bin, so this deletion is permanent — dry-run is on by default.)
6. **⚠ Threats tab** (with *🛡 Hunt fake system files (whole drive)* ticked) —
   a whole-drive search for executables mimicking genuine Windows system
   files. See “Fake-system-file hunt” below.
7. **🛡 Protected tab** — every file Sieve refused to touch, and why.
8. **Log tab** — everything that happened, including dry-run intentions.

## How duplicate detection decides uniqueness

A file is only ever called a duplicate when its **bytes are identical** to
another file's — names, timestamps and folder locations are irrelevant.
Three stages keep it fast on huge trees:

1. **Group by exact size.** Files with a unique size are unique, full stop —
   never opened.
2. **Partial hash.** For files ≤256 KB the whole file is SHA-256-hashed
   directly; larger files are hashed over their first + last 64 KB, which
   splits almost every same-size group cheaply.
3. **Full SHA-256** of the survivors. Only full-hash collisions are reported
   as duplicate groups (one copy is the keeper; the rest are duplicates).

Consequences, by design: two files differing by a single byte are *unique*,
however similar they look; two files with identical content under different
names *are* duplicates; metadata differences (timestamps, author) don't
count either way. Zero-byte files all hash identically and group together.
Near-duplicates (recompressed photos, edited documents) are **not** detected
— that would need perceptual hashing, a different tool. `--min-mb` excludes
small files from grouping entirely.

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

## Fake-system-file hunt (whole drive)

Tick **🛡 Hunt fake system files (whole drive)** (the root becomes `C:\`) and
press *Sift files*, or run `python file_sieve.py --system-scan` (add
`--json report.json` to save it; `--no-signature-check` skips verification).
It walks the entire drive collecting only executables/libraries, then flags
**potential threats** — files mimicking valid system filenames:

- **Exact-name impostors:** `svchost.exe`, `lsass.exe`, `kernel32.dll`, …
  anywhere other than their genuine homes (`Windows\System32`, `SysWOW64`,
  `explorer.exe` in `Windows\`, Defender folders, …). Critical processes in
  user-writable folders (`Downloads`, `%TEMP%`, `%APPDATA%`, `ProgramData`, …)
  rate **Critical**.
- **Typosquats:** one/two-edit misspellings (`scvhost.exe`, `exploer.exe`),
  leetspeak (`svch0st.exe`), and homoglyph spellings (Cyrillic/Greek
  look-alike letters), plus invisible Unicode direction-control (RTLO)
  filename tricks.
- **Deceptive double extensions:** `invoice.pdf.exe`, `photo.jpg.scr`.

Every suspect is **compared against the genuine copies found on the same
drive**: SHA-256 identical → “planted copy of the real binary”; different →
“impostor binary”. Identical bytes under *different* filenames (renamed
copies) are linked too. Finally, flagged files (and the canonical critical
binaries, so a *replaced* real `lsass.exe` shows up as tampering) get an
**Authenticode signature check** via PowerShell; unsigned/invalid results
escalate severity.

Each finding also reports **file-size differences** (suspect vs genuine copy,
in bytes and %) and **Windows version-metadata differences** — CompanyName,
FileDescription, FileVersion, InternalName, OriginalFilename, ProductName,
Copyright — read from the file's version resource and diffed field-by-field
against the genuine system copy on this machine (a suspect whose CompanyName
isn't “Microsoft Corporation”, or which has no version info at all, is called
out and escalated). Reports (CLI, JSON and text export) carry `size`,
`canonical_size`, `size_delta`, `metadata`/`canonical_metadata`/
`metadata_differences`, and an `expected` profile (publisher, canonical
locations, kind).

**Lookups:** the Threats tab has *Microsoft Learn ↗* (official Microsoft
documentation search for the filename) and *VirusTotal by hash ↗* (free
SHA-256 lookup) buttons for the selected file, and the CLI gains
`--lookup-urls` to print the same links. Opening one sends only the
filename/hash in the URL to that site in your own browser — Sieve never
uploads file contents, downloads anything, or needs an API key/account.

False-positive guards: Windows' component stores (`WinSxS`, `DriverStore`,
`servicing`, `assembly`, `WindowsApps`, `Microsoft.NET\Framework*`) and
genuine system directories are never flagged by location; bundled runtime
DLLs (`vcruntime140.dll`, `api-ms-win-*`, …) only flag in user-writable
places; real dotted components (`Windows.Data.Pdf.dll`) and look-alike
System32 residents (`win32k.sys`) are left alone.

A finding is a file *mimicking* a system name — investigate, don't panic.
From the GUI Threats tab you can **Reveal in Explorer**, **Export** the
report (JSON/text), **Copy summary**, or send a suspect to the Recycle Bin
(dry-run rules apply). A full-drive run takes a while and logs expected
permission errors for protected corners of the drive.

## CLI

```
python file_sieve.py C:\Photos --json dupes.json
python file_sieve.py C:\Downloads --organize --dest C:\Sorted           # dry run
python file_sieve.py C:\Downloads --organize --dest C:\Sorted --apply   # actually move
python file_sieve.py C:\Downloads --undo --dest C:\Sorted
python file_sieve.py C:\Mess --delete-empty-trees            # dry run
python file_sieve.py C:\Mess --delete-empty-trees --apply    # delete whole empty trees
python file_sieve.py --system-scan --json threats.json       # hunt fake system files on C:
python file_sieve.py D:\ --system-scan --no-signature-check  # same, on D:, faster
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
protected app/project trees, refusing trees that are no longer empty), and
fake-system-file detection (impostors vs planted identical copies, typosquat/
leetspeak/homoglyph names, double extensions, WinSxS whitelisting), and
size/metadata comparison + lookup URLs (including reading a real
`kernel32.dll` version resource).
