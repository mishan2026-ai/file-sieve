import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import file_sieve as fs


class SieveCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def write(self, rel, data=b"data"):
        p = self.root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        return p


class TestDuplicates(SieveCase):
    def test_finds_byte_identical_across_folders(self):
        self.write("a/photo.jpg", b"same-bytes" * 100)
        self.write("b/copy of photo.jpg", b"same-bytes" * 100)
        self.write("c/other.jpg", b"different!" * 100)
        self.write("a/unique.txt", b"lonely")

        r = fs.scan_root(self.root)
        self.assertEqual(len(r.groups), 1)
        self.assertEqual(len(r.groups[0].files), 2)
        self.assertTrue(all(f.path.name.endswith("photo.jpg") for f in r.groups[0].files))

    def test_same_size_different_content_not_duplicate(self):
        self.write("x.bin", b"A" * 5000)
        self.write("y.bin", b"B" * 5000)
        r = fs.scan_root(self.root)
        self.assertEqual(r.groups, [])

    def test_large_files_use_full_hash_not_just_head(self):
        # Same size, same head+tail, different middle -> NOT duplicates.
        head, tail = b"H" * 70_000, b"T" * 70_000
        self.write("big1.dat", head + b"M1" * 1000 + tail)
        self.write("big2.dat", head + b"M2" * 1000 + tail)
        r = fs.scan_root(self.root)
        self.assertEqual(r.groups, [])

    def test_zero_byte_files_group_but_min_size_filters(self):
        self.write("e1.txt", b"")
        self.write("e2.txt", b"")
        self.assertEqual(len(fs.scan_root(self.root).groups), 1)
        self.assertEqual(fs.scan_root(self.root, min_size=1).groups, [])

    def test_keeper_strategies(self):
        import os, time
        old = self.write("old.txt", b"dup")
        new = self.write("sub/newer.txt", b"dup")
        os.utime(old, (1_000_000, 1_000_000))
        os.utime(new, (2_000_000, 2_000_000))
        files = [fs.FileInfo(old, 3, old.stat().st_mtime),
                 fs.FileInfo(new, 3, new.stat().st_mtime)]
        self.assertEqual(fs.pick_keeper(files, "Newest").path, new)
        self.assertEqual(fs.pick_keeper(files, "Oldest").path, old)
        self.assertEqual(fs.pick_keeper(files, "Shortest path").path, old)


class TestProtection(SieveCase):
    def test_executables_and_libraries_protected(self):
        exe = self.write("Downloads/setup.exe", b"MZ")
        dll = self.write("Downloads/helper.dll", b"x")
        p = fs.Protector(self.root)
        self.assertIsNotNone(p.check(exe))
        self.assertIsNotNone(p.check(dll))

    def test_installed_app_folder_protected(self):
        # MyApp\MyApp.exe + MyApp.dll + a data file belonging to the app
        self.write("MyApp/MyApp.exe", b"MZ")
        self.write("MyApp/MyApp.dll", b"x")
        data = self.write("MyApp/settings.ini", b"[x]")
        p = fs.Protector(self.root)
        self.assertIn("Application folder", p.check(data))

    def test_random_file_beside_a_lone_installer_is_not_protected(self):
        self.write("Downloads/setup.exe", b"MZ")
        photo = self.write("Downloads/holiday.jpg", b"jpg")
        p = fs.Protector(self.root / "Downloads")
        self.assertIsNone(p.check(photo))

    def test_dependency_and_vcs_dirs_protected_and_pruned(self):
        self.write("proj/node_modules/react/index.js", b"js")
        self.write("proj/.git/config", b"git")
        self.write("proj/index.js", b"js")
        r = fs.scan_root(self.root)
        scanned = {f.path.name for f in r.files}
        self.assertIn("index.js", scanned)          # app source (project -> protected, still listed)
        self.assertTrue(any("node_modules" in d for d in r.skipped_dirs))

    def test_project_folder_protected(self):
        self.write("proj/package.json", b"{}")
        src = self.write("proj/src/logo.png", b"png")
        p = fs.Protector(self.root)
        self.assertIsNotNone(p.check(src))

    def test_system_path_protected(self):
        fake = self.root / "Windows" / "System32" / "kernel32.dll"
        fake.parent.mkdir(parents=True)
        fake.write_bytes(b"x")
        # outside scan root, so check directly:
        p = fs.Protector(self.root)
        self.assertIsNotNone(p.check(fake))


class TestOrganize(SieveCase):
    def test_categories(self):
        self.assertEqual(fs.category_for(Path("a.pdf")), "PDFs")
        self.assertEqual(fs.category_for(Path("a.ZIP")), "ZIPs")
        self.assertEqual(fs.category_for(Path("a.tar.gz")), "ZIPs")
        self.assertEqual(fs.category_for(Path("pic.PNG")), "Images")
        self.assertEqual(fs.category_for(Path("notes.docx")), "Docs")
        self.assertEqual(fs.category_for(Path("song.mp3")), "Music")
        self.assertEqual(fs.category_for(Path("note.wav")), "Voice")     # not with the songs
        self.assertEqual(fs.category_for(Path("memo.amr")), "Voice")
        self.assertEqual(fs.category_for(Path("voice.opus")), "Voice")
        self.assertEqual(fs.category_for(Path("anim.gif")), "GIFs")      # not with still photos
        self.assertEqual(fs.category_for(Path("book.epub")), "Ebooks")
        self.assertEqual(fs.category_for(Path("font.ttf")), "Fonts")
        self.assertEqual(fs.category_for(Path("data.sqlite")), "Databases")
        self.assertEqual(fs.category_for(Path("ubuntu.iso")), "Disc Images")
        self.assertEqual(fs.category_for(Path("mystery.xyz")), "Other")

    def test_organize_folder_sources_and_other(self):
        cases = [
            # (src, expected folder) — provenance is preserved, not flattened
            (self.root / "WhatsApp/Media/WhatsApp Images/IMG-20240101-WA0001.jpg", "Images/WhatsApp"),
            (self.root / "elsewhere/VID-20240202-WA0007.mp4", "Video/WhatsApp"),
            (self.root / "WhatsApp/Media/WhatsApp Voice Notes/PTT-20240101.opus", "Voice/WhatsApp"),
            (self.root / "Telegram/Telegram Audio/song.mp3", "Music/Telegram"),
            (self.root / "DCIM/Camera/IMG_1234.JPG", "Images/Camera Roll"),
            (self.root / "Pictures/Screenshots/Screenshot (3).png", "Images/Screenshots"),
            (self.root / "random/Screenshot_2024-01-01.png", "Images/Screenshots"),
            (self.root / "anywhere/PXL_20240101.jpg", "Images/Camera Roll"),
            (self.root / "random/photo.jpg", "Images"),                 # no source -> plain category
            (self.root / "random/mystery.xyz", "Other/XYZ"),            # Other split by extension
            (self.root / "random/noext", "Other/NO_EXT"),
            (self.root / "x/anim.gif", "GIFs"),
            (self.root / "Voice Recorder/recording.wav", "Voice"),      # voice context, no app source
            (self.root / "WhatsApp/Media/WhatsApp Voice Notes/note.mp3", "Voice/WhatsApp"),
        ]
        for src, expected in cases:
            self.assertEqual(fs.organize_folder(src), expected, src)
        # Extension mode stays purely mechanical.
        self.assertEqual(fs.organize_folder(self.root / "WhatsApp/x.jpg", mode="extension"), "JPG")

    def test_plan_uses_source_subfolders(self):
        wa = self.write("WhatsApp/Media/WhatsApp Images/IMG-20240101-WA0001.jpg", b"wa")
        shot = self.write("Pictures/Screenshots/Screenshot (1).png", b"ss")
        mystery = self.write("random/mystery.xyz", b"?")
        dest = self.root / "Sorted"
        files = [fs.FileInfo(f, f.stat().st_size, f.stat().st_mtime) for f in (wa, shot, mystery)]
        plan = fs.build_plan(files, dest)
        by_src = {str(e.src): e.dst for e in plan}
        self.assertEqual(by_src[str(wa)], dest / "Images" / "WhatsApp" / "IMG-20240101-WA0001.jpg")
        self.assertEqual(by_src[str(shot)], dest / "Images" / "Screenshots" / "Screenshot (1).png")
        self.assertEqual(by_src[str(mystery)], dest / "Other" / "XYZ" / "mystery.xyz")

    def test_plan_skips_protected_and_never_overwrites(self):
        keep = self.write("a/report.pdf", b"1")
        dupe_name = self.write("b/report.pdf", b"2")
        app_bat = self.write("tool/run.bat", b"echo hi")
        dest = self.root / "_Organized"
        dest.mkdir()
        (dest / "PDFs").mkdir()
        (dest / "PDFs" / "report.pdf").write_bytes(b"existing")

        files = [fs.FileInfo(f, f.stat().st_size, f.stat().st_mtime)
                 for f in (keep, dupe_name, app_bat)]
        protected = {str(app_bat): "script"}
        plan = fs.build_plan(files, dest, protected=protected)
        by_src = {str(e.src): e for e in plan}
        self.assertEqual(by_src[str(app_bat)].status, "Skip")
        dsts = {str(e.dst) for e in plan if e.dst}
        self.assertEqual(len(dsts), 2)
        self.assertTrue(any("report (1).pdf" in d for d in dsts))
        self.assertTrue(any("report (2).pdf" in d for d in dsts))

    def test_apply_and_undo_roundtrip(self):
        pic = self.write("messy/pic.png", b"pngdata")
        doc = self.write("messy/readme.txt", b"text")
        dest = self.root / "Sorted"
        files = [fs.FileInfo(f, f.stat().st_size, f.stat().st_mtime) for f in (pic, doc)]
        plan = fs.build_plan(files, dest)
        manifest, moves, errors = fs.apply_plan(plan, dest)
        self.assertEqual(errors, [])
        self.assertEqual(len(moves), 2)
        self.assertTrue((dest / "Images" / "pic.png").exists())
        self.assertTrue((dest / "Docs" / "readme.txt").exists())
        self.assertTrue(manifest.exists())
        self.assertIsNotNone(fs.latest_manifest(dest))

        restored, errors = fs.undo_manifest(manifest)
        self.assertEqual(restored, 2)
        self.assertEqual(errors, [])
        self.assertTrue(pic.exists() and doc.exists())
        self.assertFalse((dest / "Images" / "pic.png").exists())


class TestEmptyTrees(SieveCase):
    def mkdirs(self, *rels):
        for rel in rels:
            (self.root / rel).mkdir(parents=True, exist_ok=True)

    def test_nested_empty_tree_reported_as_one_maximal_tree(self):
        self.mkdirs("A/B/C", "E")
        self.write("D/file.txt", b"x")
        r = fs.scan_root(self.root)
        by_path = {str(t.path): t for t in r.empty_trees}
        self.assertEqual(len(r.empty_trees), 2)
        self.assertEqual(by_path[str(self.root / "A")].folder_count, 3)  # A, B, C
        self.assertEqual(by_path[str(self.root / "E")].folder_count, 1)
        self.assertEqual(r.empty_folder_count, 4)
        self.assertNotIn(str(self.root), by_path)  # root itself never proposed

    def test_empty_branch_beside_file_branch(self):
        self.mkdirs("X/empty1/empty2")
        self.write("X/file.txt", b"x")
        r = fs.scan_root(self.root)
        self.assertEqual(len(r.empty_trees), 1)
        self.assertEqual(r.empty_trees[0].path, self.root / "X" / "empty1")
        self.assertEqual(r.empty_trees[0].folder_count, 2)

    def test_gitkeep_and_hidden_files_make_folder_non_empty(self):
        self.mkdirs("keep", "hider")
        self.write("keep/.gitkeep", b"")
        self.write("hider/.secret", b"x")  # hidden file: skipped from scan, still content
        r = fs.scan_root(self.root)
        self.assertEqual(r.empty_trees, [])

    def test_folder_holding_only_pruned_app_internals_is_not_empty(self):
        self.mkdirs("onlynm/node_modules/pkg")
        r = fs.scan_root(self.root)
        self.assertEqual(r.empty_trees, [])

    def test_empty_root_yields_nothing_and_find_empty_off(self):
        r = fs.scan_root(self.root)  # completely empty root
        self.assertEqual(r.empty_trees, [])
        self.mkdirs("A/B")
        r2 = fs.scan_root(self.root, find_empty=False)
        self.assertEqual(r2.empty_trees, [])

    def test_protected_empty_trees_inside_project_and_app(self):
        self.write("proj/package.json", b"{}")
        self.mkdirs("proj/assets/empty")
        self.write("MyApp/MyApp.exe", b"MZ")
        self.write("MyApp/MyApp.dll", b"x")
        self.mkdirs("MyApp/cache/tmp")
        r = fs.scan_root(self.root)
        by_path = {t.path.name: t for t in r.empty_trees}
        self.assertIsNotNone(by_path["assets"].protected_reason)
        self.assertIn("project", by_path["assets"].protected_reason.lower())
        self.assertIsNotNone(by_path["cache"].protected_reason)
        self.assertEqual(by_path["cache"].folder_count, 2)

    def test_delete_entire_empty_tree_bottom_up(self):
        self.mkdirs("A/B/C", "E")
        self.write("D/file.txt", b"x")
        r = fs.scan_root(self.root)
        deleted, removed, errors = fs.delete_empty_trees(r.empty_trees)
        self.assertEqual(errors, [])
        self.assertEqual(removed, 4)
        self.assertEqual({str(p) for p in deleted},
                         {str(self.root / "A"), str(self.root / "E")})
        self.assertFalse((self.root / "A").exists())
        self.assertFalse((self.root / "E").exists())
        self.assertTrue((self.root / "D" / "file.txt").exists())
        self.assertTrue(self.root.exists())  # scan root untouched

    def test_delete_refuses_tree_that_is_no_longer_empty(self):
        self.mkdirs("A/B")
        r = fs.scan_root(self.root)
        self.write("A/B/newfile.txt", b"appeared after the scan")
        deleted, removed, errors = fs.delete_empty_trees(r.empty_trees)
        self.assertEqual(deleted, [])
        self.assertEqual(removed, 0)
        self.assertTrue(errors and "no longer empty" in errors[0])
        self.assertTrue((self.root / "A" / "B" / "newfile.txt").exists())


class TestSystemThreats(SieveCase):
    def setUp(self):
        super().setUp()
        w = self.root / "Windows"
        # Genuine system files at their canonical locations.
        self.real_svchost = self.write("Windows/System32/svchost.exe", b"REAL-SVCHOST-BYTES")
        self.real_svchost32 = self.write("Windows/SysWOW64/svchost.exe", b"REAL-32BIT-SVCHOST")
        self.real_lsass = self.write("Windows/System32/lsass.exe", b"REAL-LSASS-BYTES")
        self.real_notepad = self.write("Windows/System32/notepad.exe", b"REAL-NOTEPAD")
        self.write("Windows/System32/kernel32.dll", b"REAL-KERNEL32")
        self.write("Windows/explorer.exe", b"REAL-EXPLORER")

    def names(self, result):
        return {str(f.path): f for f in result.findings}

    def test_planted_impostor_vs_planted_identical_copy(self):
        evil = self.write("Users/bob/Downloads/svchost.exe", b"EVIL-PAYLOAD!")
        planted_copy = self.write("Users/bob/AppData/Local/Temp/svchost.exe", b"REAL-SVCHOST-BYTES")
        r = fs.scan_system_drive(self.root, verify_signatures=False)
        by = self.names(r)
        self.assertIn(str(evil), by)
        self.assertEqual(by[str(evil)].severity, "Critical")
        self.assertIn("DIFFERS", by[str(evil)].comparison)
        self.assertIn(str(planted_copy), by)
        self.assertIn("Byte-identical", by[str(planted_copy)].comparison)
        # Canonical copies themselves are not findings.
        self.assertNotIn(str(self.real_svchost), by)
        self.assertNotIn(str(self.real_svchost32), by)

    def test_typosquats_leetspeak_and_double_extension(self):
        typo = self.write("Users/bob/Desktop/scvhost.exe", b"x")          # transposition
        leet = self.write("Users/bob/Downloads/svch0st.exe", b"x")        # 0 for o
        cyr = self.write("Users/bob/Downloads/lsаss.exe", b"x")     # Cyrillic а
        dbl = self.write("Users/bob/Downloads/invoice.pdf.exe", b"x")
        r = fs.scan_system_drive(self.root, verify_signatures=False)
        by = self.names(r)
        for p in (typo, leet, cyr, dbl):
            self.assertIn(str(p), by, p)
            self.assertGreaterEqual(fs.SEVERITY_RANK[by[str(p)].severity], 3)  # High+
        self.assertTrue(any("double extension" in r_ for r_ in by[str(dbl)].reasons))

    def test_notepad_impostor_and_bundled_dll_context(self):
        fake_np = self.write("Users/bob/Downloads/notepad.exe", b"FAKE-NOTEPAD")
        bundled = self.write("Program Files/SomeApp/kernel32.dll", b"BUNDLED")
        winsxs = self.write("Windows/WinSxS/amd64_x/kernel32.dll", b"WINSXS-COPY")
        unknown = self.write("Users/bob/Downloads/totally-unknown.exe", b"?")
        r = fs.scan_system_drive(self.root, verify_signatures=False)
        by = self.names(r)
        self.assertIn(str(fake_np), by)
        self.assertIn("DIFFERS", by[str(fake_np)].comparison)
        self.assertIn(str(bundled), by)                     # core DLL out of place
        # Medium by location, escalated to High because its content differs
        # from the genuine System32 kernel32.dll.
        self.assertEqual(by[str(bundled)].severity, "High")
        self.assertIn("DIFFERS", by[str(bundled)].comparison)
        self.assertNotIn(str(winsxs), by)                   # component store: legit
        self.assertNotIn(str(unknown), by)                  # unknown name alone is not mimicry

    def test_renamed_copy_group_links_to_system_name(self):
        # Same bytes as the real lsass, but planted under a loader name in Downloads.
        payload = self.write("Users/bob/Downloads/updater.exe", b"REAL-LSASS-BYTES")
        fake = self.write("Users/bob/Downloads/lsass.exe", b"REAL-LSASS-BYTES")
        r = fs.scan_system_drive(self.root, verify_signatures=False)
        by = self.names(r)
        self.assertIn(str(fake), by)
        self.assertIn(str(payload), by[str(fake)].related)

    def test_redistributable_only_flagged_when_user_writable(self):
        bundled = self.write("Program Files/SomeApp/vcruntime140.dll", b"VC-RUNTIME")
        stray = self.write("Users/bob/Downloads/vcruntime140.dll", b"VC-RUNTIME")
        r = fs.scan_system_drive(self.root, verify_signatures=False)
        by = self.names(r)
        self.assertNotIn(str(bundled), by)
        self.assertIn(str(stray), by)

    def test_size_and_size_delta_reported(self):
        evil = self.write("Users/bob/Downloads/svchost.exe", b"EVIL-PAYLOAD!")       # 13 B
        same = self.write("Users/bob/AppData/Local/Temp/svchost.exe", b"REAL-SVCHOST-BYTES")  # 18 B == genuine
        r = fs.scan_system_drive(self.root, verify_signatures=False)
        by = self.names(r)
        self.assertEqual(by[str(evil)].size, 13)
        self.assertEqual(by[str(evil)].canonical_size, 18)
        self.assertEqual(by[str(evil)].size_delta, -5)
        self.assertEqual(by[str(same)].size_delta, 0)
        payload = fs.system_result_to_dict(r)
        entry = next(e for e in payload["findings"] if e["path"] == str(evil))
        self.assertEqual(entry["size_delta"], -5)
        self.assertEqual(entry["expected"]["publisher"], "Microsoft Corporation")
        self.assertIn("microsoft_learn", entry["lookup_urls"])

    def test_metadata_differences_pure(self):
        suspect = {"company": "Evil LLC", "description": "Totally legit",
                   "file_version": "9.9.9.9"}
        genuine = {"company": "Microsoft Corporation", "description": "Host Process for Windows Services",
                   "file_version": "9.9.9.9", "internal_name": "svchost"}
        diffs = fs._metadata_differences(suspect, genuine)
        joined = "\n".join(diffs)
        self.assertIn("Company: this file 'Evil LLC' vs genuine 'Microsoft Corporation'", joined)
        self.assertIn("Internal name: this file '(none)' vs genuine 'svchost'", joined)
        self.assertEqual(len(diffs), 3)  # company, description, internal name — version matches

    def test_lookup_urls(self):
        f = fs.ThreatFinding(path=Path("C:/Users/bob/Downloads/svch0st.exe"),
                             name="svch0st.exe", sha256="abc123")
        urls = fs.threat_lookup_urls(f)
        self.assertIn("learn.microsoft.com", urls["microsoft_learn"])
        self.assertIn("svch0st.exe", urls["microsoft_learn"])
        self.assertTrue(urls["virustotal_by_sha256"].endswith("/abc123"))
        f2 = fs.ThreatFinding(path=Path("x.exe"), name="x.exe")
        self.assertNotIn("virustotal_by_sha256", fs.threat_lookup_urls(f2))
        prof = fs.expected_profile("svchost.exe")
        self.assertEqual(prof["publisher"], "Microsoft Corporation")
        self.assertIn("{W}\\System32", prof["canonical_locations"])

    @unittest.skipUnless(fs.os.name == "nt", "Windows version resources only")
    def test_real_system_file_metadata(self):
        kernel32 = Path(fs.os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "kernel32.dll"
        if not kernel32.is_file():
            self.skipTest("kernel32.dll not found")
        meta = fs.get_file_metadata(kernel32)
        self.assertIn("microsoft", meta.get("company", "").lower())
        self.assertTrue(meta.get("description"))
        # A text file has no version resource.
        txt = self.write("plain.txt", b"hello")
        self.assertEqual(fs.get_file_metadata(txt), {})

    def test_defender_programdata_platform_is_canonical(self):
        # Modern Defender stores versioned platform copies under ProgramData.
        plat = self.write("ProgramData/Microsoft/Windows Defender/Platform/4.18/MsMpEng.exe", b"DEFENDER")
        plat2 = self.write("ProgramData/Microsoft/Windows Defender/Platform/4.18/X86/MpCmdRun.exe", b"DEFENDER2")
        r = fs.scan_system_drive(self.root, verify_signatures=False)
        by = self.names(r)
        self.assertNotIn(str(plat), by)
        self.assertNotIn(str(plat2), by)

    def test_defender_platform_canonical_from_programdata_root(self):
        # Scanning rooted at the ProgramData folder itself (not the drive
        # root) must still recognise Defender platform copies as canonical.
        plat = self.write("ProgramData/Microsoft/Windows Defender/Platform/4.18/MsMpEng.exe", b"DEFENDER")
        r = fs.scan_system_drive(self.root / "ProgramData", verify_signatures=False)
        by = self.names(r)
        self.assertNotIn(str(plat), by)

    def test_syswow64_explorer_and_regedit_are_canonical(self):
        wow_exp = self.write("Windows/SysWOW64/explorer.exe", b"WOW64-EXPLORER-STUB")
        wow_reg = self.write("Windows/SysWOW64/regedit.exe", b"WOW64-REGEDIT-STUB")
        r = fs.scan_system_drive(self.root, verify_signatures=False)
        by = self.names(r)
        self.assertNotIn(str(wow_exp), by)
        self.assertNotIn(str(wow_reg), by)

    def test_dotted_dll_names_are_not_double_extensions(self):
        lib = self.write("Program Files/App/Ionic.Zip.dll", b"ZIPLIB")
        doclib = self.write("Windows/WinSxS/pkg/Microsoft.Ceres.Docx.dll", b"DOCXLIB")
        r = fs.scan_system_drive(self.root, verify_signatures=False)
        by = self.names(r)
        self.assertNotIn(str(lib), by)
        self.assertNotIn(str(doclib), by)

    def test_short_and_cross_suffix_typosquats_ignored(self):
        # ls.exe (GNU ls) vs lsm.exe, cmp.exe vs cmd.exe (3-letter stems),
        # comhost.dll vs conhost.exe (cross-suffix) — ordinary legit tools.
        for name in ("ls.exe", "cmp.exe", "comhost.dll"):
            self.write(f"Users/bob/Downloads/{name}", b"TOOL")
        self.write("Program Files/Git/usr/bin/ls.exe", b"GNU-LS")
        r = fs.scan_system_drive(self.root, verify_signatures=False)
        by = self.names(r)
        for name in ("ls.exe", "cmp.exe", "comhost.dll"):
            self.assertFalse(any(k.endswith(name) for k in by), name)

    def test_redistributable_hash_differ_does_not_escalate(self):
        self.write("Windows/System32/vcruntime140.dll", b"REAL-VC-RUNTIME")
        stray = self.write("Users/bob/Downloads/vcruntime140.dll", b"OLDER-VC")
        bundled_dbg = self.write("Program Files/SomeApp/dbghelp.dll", b"OLD-DBGHELP")
        r = fs.scan_system_drive(self.root, verify_signatures=False)
        by = self.names(r)
        self.assertIn(str(stray), by)
        self.assertEqual(by[str(stray)].severity, "Medium")  # not escalated to High/Critical
        self.assertNotIn(str(bundled_dbg), by)  # dbghelp is redistributed inside apps

    def test_genuine_bundled_copy_predicate(self):
        f = fs.ThreatFinding(path=Path("C:/ProgramData/Vendor/Setup/vcruntime140.dll"),
                             name="vcruntime140.dll", severity="Medium",
                             signer="Valid — CN=Microsoft Corporation, O=Microsoft Corporation",
                             metadata={"company": "Microsoft Corporation"})
        self.assertTrue(fs._is_genuine_bundled_copy(f, download_like=False))
        self.assertFalse(fs._is_genuine_bundled_copy(f, download_like=True))
        unsigned = fs.ThreatFinding(path=f.path, name="vcruntime140.dll",
                                    signer="NotSigned", metadata={"company": "Microsoft Corporation"})
        self.assertFalse(fs._is_genuine_bundled_copy(unsigned, download_like=False))
        crit = fs.ThreatFinding(path=Path("C:/Users/bob/Downloads/svchost.exe"), name="svchost.exe",
                                signer="Valid — CN=Microsoft Corporation",
                                metadata={"company": "Microsoft Corporation"})
        self.assertFalse(fs._is_genuine_bundled_copy(crit, download_like=False))
        f.metadata = {}
        self.assertFalse(fs._is_genuine_bundled_copy(f, download_like=False))

    def test_check_signatures_unavailable_is_safe(self):
        # On non-Windows / without PowerShell this must return {} gracefully.
        result = fs.check_signatures([str(self.real_svchost)])
        self.assertIsInstance(result, dict)


class TestNameLookalikes(SieveCase):
    def test_normalize_strips_only_copy_suffixes(self):
        n = fs.normalize_name_for_duplicates
        self.assertEqual(n("imageMe1 (1).jpg"), ("imageme1", ".jpg"))
        self.assertEqual(n("imageMe1 (1) (2).jpg"), ("imageme1", ".jpg"))
        self.assertEqual(n("report - Copy.pdf"), ("report", ".pdf"))
        self.assertEqual(n("Copy of report.pdf"), ("report", ".pdf"))
        self.assertEqual(n("song_copy.mp3"), ("song", ".mp3"))
        self.assertEqual(n("archive.tar.gz"), ("archive", ".tar.gz"))
        # Trailing digits are part of the name — different photos stay different.
        self.assertEqual(n("photo1.jpg"), ("photo1", ".jpg"))
        self.assertEqual(n("photo2.jpg"), ("photo2", ".jpg"))

    def test_identical_copy_named_files_proven_by_hash(self):
        self.write("Downloads/imageMe1.jpg", b"same-picture-bytes")
        self.write("Downloads/imageMe1 (1).jpg", b"same-picture-bytes")
        files = [fs.FileInfo(p, p.stat().st_size, p.stat().st_mtime)
                 for p in (self.root / "Downloads").iterdir()]
        groups = fs.detect_name_lookalikes(files)
        self.assertEqual(len(groups), 1)
        self.assertTrue(groups[0].identical)
        self.assertEqual(groups[0].normalized_name, "imageme1.jpg")
        self.assertEqual(len(groups[0].identical_subgroups()[0]), 2)

    def test_lookalike_names_but_different_content(self):
        self.write("a/photo.jpg", b"AAAA1111")
        self.write("b/photo (1).jpg", b"BBBB2222")   # same size, different bytes
        self.write("c/photo (2).jpg", b"short")      # different size again
        r = fs.scan_root(self.root)
        self.assertEqual(len(r.name_lookalikes), 1)
        g = r.name_lookalikes[0]
        self.assertEqual(g.verdict, "different")
        self.assertFalse(g.identical)
        # Not a duplicate group either — content differs, hashes prove it.
        self.assertEqual(r.groups, [])

    def test_mixed_group_some_identical_some_different(self):
        self.write("Downloads/imageMe1.jpg", b"identical-photo-bytes")
        self.write("Downloads/imageMe1 (1).jpg", b"identical-photo-bytes")
        self.write("Pictures/imageMe1 (2).jpg", b"edited-different-crop")  # same length, diff bytes
        r = fs.scan_root(self.root)
        self.assertEqual(len(r.name_lookalikes), 1)
        g = r.name_lookalikes[0]
        self.assertEqual(g.verdict, "mixed")
        subs = g.identical_subgroups()
        self.assertEqual(len(subs), 1)
        self.assertEqual(len(subs[0]), 2)

    def test_unrelated_numbered_names_not_grouped(self):
        self.write("photo1.jpg", b"one")
        self.write("photo2.jpg", b"two")
        self.write("photo10.jpg", b"ten")
        r = fs.scan_root(self.root)
        self.assertEqual(r.name_lookalikes, [])

    def test_scan_integration_and_opt_out(self):
        self.write("x/report.pdf", b"data")
        self.write("y/report - Copy.pdf", b"data")
        r = fs.scan_root(self.root)
        self.assertEqual(len(r.name_lookalikes), 1)
        self.assertTrue(r.name_lookalikes[0].identical)
        r2 = fs.scan_root(self.root, find_name_lookalikes=False)
        self.assertEqual(r2.name_lookalikes, [])


class TestOpenPath(SieveCase):
    def test_missing_path_returns_false_without_launching(self):
        missing = self.root / "gone.txt"
        with mock.patch.object(os, "startfile", create=True) as starter:
            self.assertFalse(fs.open_path(missing))
            self.assertFalse(fs.open_path(missing, reveal=True))
            starter.assert_not_called()

    @unittest.skipUnless(os.name == "nt", "os.startfile is Windows-only")
    def test_open_uses_shell_association(self):
        f = self.write("notes.txt", b"hello")
        with mock.patch.object(os, "startfile", create=True) as starter:
            self.assertTrue(fs.open_path(f))
            starter.assert_called_once_with(str(f))

    @unittest.skipUnless(os.name == "nt", "Explorer /select is Windows-only")
    def test_reveal_uses_explorer_select(self):
        f = self.write("suspect.exe", b"MZ")
        with mock.patch("subprocess.Popen") as popen:
            self.assertTrue(fs.open_path(f, reveal=True))
            args = popen.call_args[0][0]
            self.assertEqual(args[0], "explorer")
            self.assertTrue(args[1].startswith("/select,"))


class TestDelete(SieveCase):
    def test_permanent_delete(self):
        f = self.write("gone.txt", b"x")
        deleted, errors = fs.delete_files([f], mode="permanent")
        self.assertEqual(deleted, [f])
        self.assertEqual(errors, [])
        self.assertFalse(f.exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
