# Revenant: Deleted Browser History Recovery

Revenant is a forensic tool that recovers browser history a suspect has deleted from Google Chrome (and other Chromium browsers such as Brave and Edge) on macOS, Windows and Linux. It finds every browser profile on the computer by itself, acquires each one in a forensically sound way, finds traces of deleted visits in several places, cross-checks them, and produces an HTML report with a timeline, recovered search terms, file hashes and a chain-of-custody log.

It can also run from a USB drive: plug it into the suspect computer, double-click the launcher, and all evidence and reports are written to the drive.

## The problem

Suspects often delete incriminating entries from their browser history or clear it completely. The obvious approach, carving deleted rows out of Chrome's `History` SQLite database, no longer works: our tests on Chrome 158 showed that Chrome overwrites deleted rows with zeros (SQLite `secure_delete`) and truncates the journal. Zero bytes of the deleted entries remain in `History`.

Deleting history does not clean everything, though. Revenant recovers deleted visits from the places deletion misses, and it still carves SQLite free space for databases where that works.

## Where deleted history survives

| Source | What Revenant gets from it | Survives "delete entry" | Survives "clear history" |
|---|---|---|---|
| Disk cache (`Cache_Data`), macOS/Linux "simple" format and Windows "blockfile" format | URL, page title, HTTP status, fetch time | Yes | Yes (unless cache also cleared) |
| Session files (`Sessions/`) | URL, title, time, how it was opened (typed/link) | Yes | Partly (current tabs) |
| SQLite free space | Full rows: URL, title, visit time, visit records | Only if the app does not use secure_delete | Same |
| Rollback journal / WAL | Older copies of database pages | Yes if present | Yes if present |
| Favicons, Top Sites, Shortcuts | URLs, typed text | Sometimes | Rarely |

## How it works

0. **Discovery** (`discover.py`): finds every Chrome, Brave, Edge and Chromium profile for every user account it can read, on macOS, Windows and Linux. It reads each browser's `Local State` file for the profile names and the last-used profile, and locates each profile's disk cache.
1. **Acquisition** (`revenant/acquire.py`): copies the profile files and the disk cache as raw bytes. Sources are never opened with SQLite, because opening a database can replay or delete its journal and destroy evidence. Every file is SHA-256 hashed before copying, after copying, and again at the source afterwards. Copies are set read-only, and `case.json` plus `chain_of_custody.txt` are written.
2. **Live history** (`live_dbs.py`): reads the copied `History` with SQLite in immutable read-only mode (urls, visits, search terms, downloads).
3. **SQLite carver** (`sqlite_carver.py`, written from the file format spec): scans freelist pages, unallocated space, freeblocks (rebuilding overwritten headers), deleted index entries, journal pages and WAL frames for byte sequences that form valid records matching each table's schema. It discards rows identical to live rows, and reports whether free space is zero-filled (secure_delete detection).
4. **Session parser** (`snss.py`): decodes SNSS navigation records.
5. **Cache parsers**: `chrome_cache.py` decodes the "simple" cache used on macOS and Linux; `chrome_blockfile.py` decodes the "blockfile" cache used on Windows (index hash table, `data_N` block files, external `f_XXXXXX` files) and also checks unallocated blocks for deleted entries. Both decompress gzip/deflate/brotli bodies and extract page titles.
6. **Correlation** (`correlate.py`): groups every observation by URL. Anything not in live history is marked **Deleted**, with a confidence level: High if carved from History or seen in two or more independent sources. It also builds a timeline and extracts search terms from URLs.
7. **Report** (`report.py`): `report.html` plus `recovered_urls.csv`, `timeline.csv` and `findings.json`.

## Usage

Needs Python 3.8+ on macOS, Windows or Linux (or use the USB kit, which needs no Python). No installation needed: Revenant uses only the standard library. `pip install brotli` adds titles for brotli-compressed pages.

**Quit the browser first.** The easiest way is to let Revenant find and process every profile itself:

```bash
python3 -m revenant collect --case cases/case001 --case-id CASE-001 --examiner "Your Name"
```

Open `cases/case001/index.html`. It lists every profile found (browser, user, profile name, last activity, deleted URLs recovered) and links to each profile's report. Run with `sudo` on macOS/Linux, or as administrator on Windows, to include other user accounts.

To see what is on the machine without collecting anything:

```bash
python3 -m revenant profiles
```

To process one specific profile:

```bash
python3 -m revenant scan --profile "$HOME/Library/Application Support/Google/Chrome/Default" --case cases/case002 --case-id CASE-002 --examiner "Your Name"
```

Other commands:

```bash
python3 -m revenant acquire --profile PROFILE --case DIR --case-id ID --examiner NAME
```

```bash
python3 -m revenant analyze --case DIR
```

```bash
python3 -m revenant carve some_database.sqlite
```

The disk cache is found automatically (on macOS Chrome keeps it in `~/Library/Caches/Google/Chrome/<profile>`). Use `--cache` to point at it manually.

## USB collection kit

`tools/build_usb.py` builds `dist/Revenant_USB/`, a folder you copy to an exFAT-formatted USB drive:

| File | Purpose |
|---|---|
| `Revenant.command` | double-click on macOS (runs a stand-alone app, no Python needed, Intel and Apple Silicon) |
| `Revenant.bat` | double-click on Windows (bundled portable Python, nothing installed); "Run as administrator" includes every user |
| `Revenant.sh` | Linux (uses the system `python3`) |
| `README_USB.txt` | step-by-step instructions for the examiner |
| `KIT_SHA256.txt` | SHA-256 of every kit file, to verify the tool before use |
| `cases/` | evidence and reports are written here |

On the suspect computer the kit runs `collect`. Everything it writes, including temporary files, goes to `cases/<computer>_<date>_<time>/` on the drive. Nothing is installed or written to the suspect's disk. The macOS app is built in PyInstaller "folder" mode on purpose: single-file mode unpacks itself into the computer's temp folder, which would leave traces. Each run records the computer name, OS, account and admin rights, timestamps, and a SHA-256 of the tool's own code in `collection.json` and `collection_log.txt`.

### Using it on a computer you are examining

On the Mac being examined, open the USB drive and **double-click `Revenant.command`**. It opens Terminal, reads that Mac's browsers using Terminal's Full Disk Access, and writes every result (evidence copies, hashes, reports) to the `cases` folder on the USB drive. Nothing is installed on the examined Mac.

For this to read the browser folders, that Mac's **Terminal must have Full Disk Access** (System Settings > Privacy & Security > Full Disk Access > Terminal). If it does not, every profile is reported as "access denied" and the launcher says so. Granting it needs an administrator on that Mac.

If macOS refuses to open the launcher ("cannot be opened because it is from an unidentified developer"), right-click `Revenant.command` and choose **Open** once; the launcher clears the Gatekeeper quarantine flag from the kit so the bundled collector runs.

Why not auto-run on insertion? macOS does not run anything from a drive by itself; that would require installing a trigger on the examined Mac, with admin rights, which also alters the evidence. The double-click launcher is the portable, install-nothing way to run on any Mac.

### Optional: auto-collect on insertion (only on a Mac you control)

This is **not** for examined machines - it installs a trigger on the Mac it runs on and needs admin there. Use it only to turn your own forensic workstation into a drop point. macOS has no "autorun" from USB (Apple removed it deliberately), so the only way to react to insertion is a one-time `launchd` trigger installed with an administrator password.

Run once, on a Mac you are authorised to use, from the kit's `autorun` folder:

```bash
bash "autorun/install_autorun.command"
```

It installs a `StartOnMount` LaunchDaemon (`com.revenant.autocollect.plist`). `launchd` runs `on_mount.sh` on every volume mount; the script checks for the drive's `.revenant_usb` marker and, only if present, runs `collect` onto that drive. Other disks are ignored, and a 90-second debounce avoids double runs. It also copies the collector to `/Library/Application Support/Revenant/` so a fixed path can be granted Full Disk Access.

**One manual step:** grant Full Disk Access to `/Library/Application Support/Revenant/app/revenant` (System Settings > Privacy & Security > Full Disk Access). Without it, macOS blocks reading the browser folders and the reports come back empty. The installer opens the pane for you.

Remove it later with `bash "autorun/uninstall_autorun.command"`. Activity is logged at `/Library/Application Support/Revenant/autorun.log`. Use this only on machines you are authorised to examine: it is for your own forensic workstation, not for covertly collecting from arbitrary computers (which macOS blocks in any case).

To build it (needs a Python 3.12 venv in `build/venv` with `pyinstaller` and `brotli`, plus the Windows embeddable Python zip in `build/downloads/`):

```bash
build/venv/bin/python tools/build_usb.py
```

## Demo and testing

`tools/simulate_suspect.py` drives a real Chrome (throwaway profile, headless) through a fictional case, "Operation Paper Trail": an engineer leaks design files and then deletes the incriminating history. It writes `ground_truth.json` so results can be scored. It uses only the standard library.

```bash
python3 tools/simulate_suspect.py --out demo_suspect --mode delete-entries
```

```bash
python3 -m revenant scan --profile demo_suspect/chrome-user-data/Default --case cases/demo --case-id PT-001 --examiner "Your Name"
```

```bash
python3 tools/evaluate.py --case cases/demo --truth demo_suspect/ground_truth.json
```

Add `--show` to watch Chrome browse, or use `--mode clear-history` for the "Clear browsing data" scenario (`--mode clear-all` also clears the cache). Other options:

- `--profile-directory "Profile 2"` adds a second profile to the same Chrome, to test multi-profile collection.
- `--cache-backend blockfile` makes Chrome write its cache in the Windows format, so the Windows parser can be tested with real Chrome output on a Mac.

`tools/validate_carver.py` tests the SQLite carver on databases with Chrome's real schema and a random set of deleted rows.

### Results

End to end on Chrome 158 (`tools/evaluate.py`), all collected in one `collect` run, and again from the packaged USB kit:

| Scenario | Cache format | Deleted by suspect | Recovered | With title and time | False positives |
|---|---|---|---|---|---|
| Individual entries deleted | macOS (simple) | 8 | 8 (100%) | 8 | 0 |
| All history cleared | Windows (blockfile) | 13 | 13 (100%) | 13 | 0 |
| History **and** cache cleared | Windows (blockfile) | 13 | 13 (100%), from session files | 0 titles, 13 times | 0 |

What the tests showed about the Windows cache: clearing the cache for "All time" makes Chrome delete and recreate the cache files. Clearing a shorter range deletes entries one at a time, and Chrome overwrites their blocks with zeros. Either way deleted cache entries do not survive. Deleted History rows behave the same way (secure_delete). In both cases the session files still held every page.

SQLite carver (`tools/validate_carver.py`, 400 rows, 100 deleted, seed 7). The journal result depends on the SQLite version that wrote the database, because newer SQLite copies fewer old pages into the journal:

| Database condition | Recall | False positives |
|---|---|---|
| secure_delete off (SQLite default) | 85% | 1 |
| secure_delete on (Chrome) | 0%, detected and reported | 0 |
| WAL mode (Safari/Firefox style) | 100% | 1 |
| secure_delete on, journal left on disk | 100% (SQLite 3.45 / 3.51), 55% (SQLite 3.54) | 0 |

## Project layout

```
revenant/
  __main__.py      command-line interface
  discover.py      finds every browser profile (macOS / Windows / Linux, all users)
  collect.py       collects every profile in one run, summary page, USB mode
  acquire.py       hashing, read-only copy, chain of custody
  live_dbs.py      live History and side databases
  sqlite_carver.py deleted-record carver and secure_delete detector
  snss.py          session file parser
  chrome_cache.py  disk cache parser (simple format: macOS / Linux)
  chrome_blockfile.py  disk cache parser (blockfile format: Windows)
  correlate.py     merges sources, confidence, timeline, search terms
  report.py        HTML / CSV / JSON output
tools/
  build_usb.py         builds the USB collection kit (dist/Revenant_USB)
  autorun/             optional launchd trigger to collect on drive insertion (macOS)
  simulate_suspect.py  builds a test suspect profile with real Chrome
  evaluate.py          scores a case against ground truth
  validate_carver.py   carver accuracy test
samples/              an example case and report
```

## Limitations

- If the suspect also clears "Cached images and files", the cache evidence is gone.
- Newer Chrome versions also write encrypted session files (`Sessions_Encrypted`). They are listed but not decrypted, because that needs the user's Keychain key.
- A URL missing from history is usually deleted, but it can also be a page Chrome never added to history (for example a redirect). Medium and low confidence items should be corroborated.
- Windows support has been tested with real Chrome writing the Windows cache format on a Mac, and with Windows path handling, but not yet on a physical Windows PC. Test the USB kit on a Windows machine before relying on it.
- On Windows, a running browser can lock files. Files that cannot be copied are listed in the log, the report and the chain of custody as "not copied". Close the browser if the case allows.
- On macOS the terminal needs Full Disk Access to read browser folders, which an administrator has to grant on the target Mac.
- Safari and Firefox history files are not parsed directly yet. The carver works on any SQLite file, so `revenant carve` can still be run on them.

## Syllabus mapping

- **Unit I:** evidence identification (automatic discovery of every profile and user), live acquisition from removable media, hashing, chain of custody, documentation.
- **Unit II:** read-only acquisition (software write protection), evidence integrity, data recovery and carving.
- **Unit III:** file system and on-disk format analysis (SQLite pages, freelists, journals).
- **Unit IV:** browser artefacts, anti-forensics (history deletion, secure delete).
- **Unit V:** reconstructing user activity into a timeline.
