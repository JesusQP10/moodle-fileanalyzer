# File Analyzer (Moodle) — Documentation
**What it is**: `local_fileanalyzer` (Moodle local plugin)  
**Version**: 1.0.0 (`$plugin->version = 2026041300`)  
**Requirements**: Moodle \(≥ 2024100700\) · PHP 8.1+  
**License**: GNU GPL v3 or later  

---

## Table of contents

- 1. [Summary](#1-summary)
- 2. [Goal and scope](#2-goal-and-scope)
- 3. [High-level architecture](#3-high-level-architecture)
  - 3.1. [End-to-end flow](#31-end-to-end-flow)
  - 3.2. [Taxonomy: status and threat level](#32-taxonomy-status-and-threat-level)
- 4. [Installation](#4-installation)
- 5. [Configuration](#5-configuration)
- 6. [Data model (Database)](#6-data-model-database)
- 7. [Capabilities (roles/permissions)](#7-capabilities-rolespermissions)
- 8. [Events and observers](#8-events-and-observers)
- 9. [Scan orchestrator: `scanner`](#9-scan-orchestrator-scanner)
  - 9.1. [Engine selection](#91-engine-selection)
  - 9.2. [Scan on upload (`scan_file`)](#92-scan-on-upload-scan_file)
  - 9.3. [Path scan (`scan_file_path`)](#93-path-scan-scan_file_path)
  - 9.4. [Quarantine and notifications](#94-quarantine-and-notifications)
- 10. [Scan engines](#10-scan-engines)
  - 10.1. [`scan_engine_interface`](#101-scan_engine_interface)
  - 10.2. [`signature_engine` (signatures)](#102-signature_engine-signatures)
  - 10.3. [`heuristic_engine` (heuristics)](#103-heuristic_engine-heuristics)
  - 10.4. [`entropy_engine` (entropy)](#104-entropy_engine-entropy)
  - 10.5. [`clamav_engine` (ClamAV)](#105-clamav_engine-clamav)
  - 10.6. [`virustotal_engine` (VirusTotal hash lookup)](#106-virustotal_engine-virustotal-hash-lookup)
- 11. [Scheduled and ad-hoc tasks](#11-scheduled-and-ad-hoc-tasks)
- 12. [External API (AJAX): `external`](#12-external-api-ajax-external)
- 13. [Administration UI](#13-administration-ui)
  - 13.1. [Dashboard (`index.php`)](#131-dashboard-indexphp)
  - 13.2. [Scan list (`scans.php`)](#132-scan-list-scansphp)
  - 13.3. [Detail (`detail.php`)](#133-detail-detailphp)
  - 13.4. [Quarantine (`quarantine.php`)](#134-quarantine-quarantinephp)
  - 13.5. [Custom signatures (`signatures.php`)](#135-custom-signatures-signaturesphp)
- 14. [Privacy (GDPR)](#14-privacy-gdpr)
- 15. [Localization (languages)](#15-localization-languages)
- 16. [Extension points and maintenance](#16-extension-points-and-maintenance)

---

## 1. Summary

`local_fileanalyzer` is a security plugin for Moodle that **inspects uploaded files** (e.g., assignments, resources, attachments) using multiple analysis “engines”: signatures, heuristics, entropy, ClamAV, and VirusTotal (by hash).

In short, the plugin:
- **Scans** the file.
- **Stores a record** of the result in its own database tables.
- If enabled, it can **quarantine** suspicious items and **send email alerts** when malware is detected.

---

## 2. Goal and scope

- **Goal**: reduce the risk of malicious files entering Moodle (webshells, backdoors, disguised executables, malicious macros, phishing HTML, etc.).
- **What it covers**:
  - **Automatic scanning** when users upload files.
  - **Nightly batch scanning** to cover cases that were not scanned for any reason.
  - **History and admin screens** to review results and take action.
- **What it does NOT cover**:
  - **VirusTotal does not upload files**: it only queries reputation using the **SHA-256 hash**.
  - Releasing from quarantine **only changes the record state**. If the physical file was deleted, it **does not reconstruct it** (Moodle stores files as `stored_file`, and this plugin does not recreate them).

---

## 3. High-level architecture

### 3.1. End-to-end flow

Think of it as a chain of steps “when a user uploads a file”.

1. **Moodle fires events** when files are uploaded:
   - `\core\event\draft_file_added`
   - `\core\event\assessable_uploaded`
2. The plugin listens to those events (observers in `db/events.php`) and calls:
   - `\local_fileanalyzer\observer::file_uploaded()`
   - `\local_fileanalyzer\observer::assessable_uploaded()`
3. The observer creates/uses the orchestrator:
   - `\local_fileanalyzer\scanner`
4. `scanner` does the heavy lifting:
   - applies filters (max size, extensions, recent-hash cache),
   - copies the file to a temp location and runs available engines,
   - consolidates the final result,
   - stores it in `local_fileanalyzer_scans`,
   - and if enabled: automatic quarantine and notification.
5. You manage everything via:
   - admin pages that query tables and render reports,
   - AJAX services (`db/services.php`) that expose stats/lists and quarantine/release actions.

### 3.2. Taxonomy: status and threat level

The plugin summarizes results with **two fields**:

- **Status** (`status`) = “final classification”:
  - `pending` (reserved for future flows; in this code the record is stored already resolved)
  - `clean`
  - `suspicious`
  - `malware`
  - `error`
- **Threat level** (`threatlevel`) = “severity” (`0..4`):
  - 0 = none, 1 = low, 2 = medium, 3 = high, 4 = critical

Quick rule used by `scanner`:
- If any engine returns `malware`, the global result becomes `malware`.
- If there is no `malware` but at least one `suspicious`, the global result becomes `suspicious`.
- `error` only “wins” if everything else was `clean` (e.g., one engine failed but no detections were found).

---

## 4. Installation

Typical Moodle steps:

1. Copy the plugin folder to: `{moodle_root}/local/fileanalyzer/`
2. Log in as admin and go to **Site administration → Notifications** (Moodle detects the plugin and installs the DB).
3. Configure it in **Site administration → Plugins → Local plugins → File Analyzer**.

Post-install: `local/fileanalyzer/db/install.php` initializes default values via `set_config(...)`.

---

## 5. Configuration

All options are declared in `local/fileanalyzer/settings.php` and stored as `get_config('local_fileanalyzer', '<key>')`.

- **General**
  - `autoscan` (bool): scan on upload.
  - `autoquarantine` (bool): auto-quarantine if global threat level ≥ 3.
  - `maxfilesize` (int MB): 0 = no limit; if exceeded, it is recorded as `error`.
  - `scan_extensions` (text): CSV list of extensions to scan. Empty = scan all.
- **Engines**
  - `heuristic_enabled` (bool)
  - `entropy_enabled` (bool)
- **ClamAV**
  - `clamav_enabled` (bool)
  - `clamav_path` (text): path to the binary (must be executable).
- **VirusTotal**
  - `virustotal_enabled` (bool)
  - `virustotal_apikey` (secret)
- **Notifications**
  - `notification_enabled` (bool)
  - `notification_recipients` (CSV emails)
- **Quarantine**
  - `quarantine_days` (int): retention; 0 disables cleanup.

Suggestions:
- **Enable** `autoscan`.
- If ClamAV is installed on the server, **enable** `clamav_enabled` and verify `clamav_path`.
- Keep `autoquarantine` off at first while testing; enable it after confirming you are not getting false positives.

![Plugin settings screen (settings.php)](./capturas/07-settings.png)

*Figure 1 — Plugin configuration in Moodle: general options, engines, and integrations (ClamAV/VirusTotal).*

---

## 6. Data model (Database)

Definition in `local/fileanalyzer/db/install.xml`:

### 6.1. `local_fileanalyzer_scans`

Stores **one record per scan** (one final result per analyzed file).

- Key fields:
  - `contenthash` (Moodle SHA1 `files.contenthash`)
  - `filename`, `filepath`, `filesize`, `mimetype`
  - `userid`, `courseid`
  - `status`, `threatlevel`
  - `threats_found` (JSON)
  - `scan_engines` (JSON with engine-by-engine results)
  - `quarantined` (0/1)
  - `scan_duration` (seconds)
  - `timecreated`, `timescanned`

### 6.2. `local_fileanalyzer_quarantine`

Stores **quarantined items** (for traceability: what happened, when, and who did it).

- `scanid` (FK to scans)
- original `stored_file` data (component, filearea, itemid, contextid)
- `quarantined_by`
- `released` + `released_by` + `timereleased`

> Important: this table does **not** store the “isolated file” itself. It stores the **record** (evidence) and, if a `stored_file` exists, the plugin attempts to delete the original file when quarantining.

### 6.3. `local_fileanalyzer_signatures`

Database of **custom signatures**:

- `name`
- `pattern`
- `pattern_type` (`hex` or `regex`)
- `category`, `severity`
- `enabled`
- timestamps

---

## 7. Capabilities (roles/permissions)

Declared in `local/fileanalyzer/db/access.php`:

- `local/fileanalyzer:viewreports`: view dashboard/reports.
- `local/fileanalyzer:managequarantine`: manage quarantine.
- `local/fileanalyzer:configure`: configure the plugin.
- `local/fileanalyzer:managesignatures`: manage custom signatures.
- `local/fileanalyzer:manualscan`: trigger manual scan.

Used in code:
- Main UI requires `viewreports`.
- `quarantine.php` and quarantine/release actions require `managequarantine`.
- `signatures.php` requires `managesignatures`.

---

## 8. Events and observers

### 8.1. Observer registration (`local/fileanalyzer/db/events.php`)

Two core events (high priority `9999`) are used to scan shortly after upload:

- `\core\event\draft_file_added` → `observer::file_uploaded`
- `\core\event\assessable_uploaded` → `observer::assessable_uploaded`

### 8.2. Implementation (`local/fileanalyzer/classes/observer.php`)

#### `observer::file_uploaded(\core\event\draft_file_added $event)`

What it does:
- checks whether `autoscan` is enabled,
- extracts `userid` and `itemid` (from `$event->other`),
- finds files in `user/draft/<itemid>` using `get_file_storage()->get_area_files(...)`,
- for each real `stored_file` (not a “directory”): creates a `scanner` and calls `scan_file($file, $userid)`,
- on failure, catches the exception and calls `debugging(...)` under `DEBUG_DEVELOPER`.

#### `observer::assessable_uploaded(\core\event\assessable_uploaded $event)`

What it does:
- checks `autoscan`,
- reads `pathnamehashes` and fetches each file via `get_file_storage()->get_file_by_hash($hash)`,
- reuses a single `scanner` instance (avoids creating many objects),
- tries to infer `courseid` from the event `contextid`.

---

## 9. Scan orchestrator: `scanner`

File: `local/fileanalyzer/classes/scanner.php`  
Role: coordinate engines, consolidate the final result, store it in the DB, and run post-actions (quarantine / notify).

### 9.1. Engine selection

In `__construct()`, all engines are registered:

- `signature_engine`
- `heuristic_engine`
- `entropy_engine`
- `clamav_engine`
- `virustotal_engine`

Then `get_available_engines()` filters by `is_available()` (depends on configuration and system availability).

### 9.2. Scan on upload (`scan_file`)

Signature:
- `scan_file(\stored_file $file, ?int $userid = null, ?int $courseid = null): object`

Main steps:

1. **Read metadata** from the `stored_file`: `contenthash`, `filename`, `mimetype`, `filesize`.
2. **Size limit**: `maxfilesize` (MB). If exceeded:
   - insert a record with `status = 'error'` and `scan_engines = []`.
3. **Recent-hash cache** (avoid duplicate work):
   - looks up a scan with the same `contenthash` and `timescanned > now - 3600`.
   - if found, returns that record without rescanning.
4. **Copy to temp**:
   - `tempnam(sys_get_temp_dir(), 'mfa_')`
   - `copy_content_to($tmpfile)`
5. **Extension filter**:
   - if the extension is not in `scan_extensions`, mark as `clean` and store as “skipped” in `scan_engines`.
6. **Run engines**:
   - iterate over `get_available_engines()`
   - each engine returns `scan_result` and the result is consolidated:
     - `threats_found`: accumulated array,
     - `scan_engines`: per-engine results (`to_array()`),
     - `threatlevel`: maximum,
     - `status`: worst status.
   - if an engine throws, store a synthetic “error” result for that engine.
7. **Persist** to `local_fileanalyzer_scans`.
8. **Post-actions**:
   - Auto-quarantine if `threatlevel >= 3` and `autoquarantine` enabled.
   - Email if `status == 'malware'` and `notification_enabled` enabled.

### 9.3. Path scan (`scan_file_path`)

Signature:
- `scan_file_path(string $filepath, string $filename, string $mimetype, int $userid = 0, ?int $courseid = null): object`

Typical usage: ad-hoc tasks or manual flows (does not depend on `stored_file`).

Notes:
- uses `sha1_file($filepath)` as `contenthash` (here it represents the OS file hash, not necessarily `mdl_files`).
- does not apply extension filtering nor 1-hour caching (unlike `scan_file`).

### 9.4. Quarantine and notifications

#### `quarantine_file(object $scanrecord, ?\stored_file $file = null): void`

- Inserts a record in `local_fileanalyzer_quarantine` with traceability (if `stored_file` is available).
- Sets `local_fileanalyzer_scans.quarantined = 1`.
- If a `stored_file` is provided, attempts to **delete the file** (`$file->delete()`).
- Fires the event `\local_fileanalyzer\event\file_quarantined`.

#### `release_from_quarantine(int $quarantineid): void`

- Marks the quarantine entry as released and updates `local_fileanalyzer_scans.quarantined = 0`.
- Does not “revive” the file if it was deleted. This is an **administrative** release of the record/state.

#### `send_threat_notification(object $scanrecord): void`

- Reads `notification_recipients` and emails each recipient using `email_to_user(...)`.
- Email body includes: scan id, hash, level, date, and threat names.

---

## 10. Scan engines

### 10.1. `scan_engine_interface`

File: `local/fileanalyzer/classes/engine/scan_engine_interface.php`

Engine contract:

- `get_name(): string` identifier (e.g., `signature`, `clamav`).
- `is_available(): bool` whether it should run (config + prerequisites).
- `scan(string $filepath, string $filename, string $mimetype): scan_result` runs analysis.

The return type `scan_result` is defined in `local/fileanalyzer/classes/scan_result.php` and serialized with `to_array()` to store as JSON in the DB.

### 10.2. `signature_engine` (signatures)

File: `local/fileanalyzer/classes/engine/signature_engine.php`

Simple idea:
- “always available” engine (`is_available() => true`)
- combines:
  - **built-in** signatures (`BUILTIN_SIGNATURES`): regex patterns and “magic bytes” in hex,
  - **custom** signatures from DB (`local_fileanalyzer_signatures`).

Key details:
- reads full file into memory: `file_get_contents($filepath)`.
- for performance, limits regex scanning to the first 1MB:
  - `$scancontent = substr($content, 0, 1048576)`
- for “magic bytes”, converts first 4KB to hex:
  - `$hexhead = bin2hex(substr($content, 0, 4096))`

Final classification:
- no matches → `clean`
- max severity ≥ 3 → `malware`
- matches with severity < 3 → `suspicious`

Threat structure emitted:
- `name`, `category`, `severity`, `source` (`builtin` or `database`), optionally `signature_id`.

### 10.3. `heuristic_engine` (heuristics)

File: `local/fileanalyzer/classes/engine/heuristic_engine.php`

Idea:
- computes a **score** by adding “suspicious signals”.
- thresholds:
  - `THRESHOLD_SUSPICIOUS = 30`
  - `THRESHOLD_MALWARE = 70`

Main heuristics:
- extension vs MIME mismatch + magic-byte validation (e.g., `.jpg` but starts with `MZ` or `PK`).
- “bait” double extension (e.g., `document.pdf.exe`).
- obfuscation indicators:
  - high base64 density,
  - excessive concatenation,
  - extremely long lines.
- dangerous strings:
  - network access,
  - arbitrary write based on user input,
  - error suppression,
  - `preg_replace` with `/e` modifier (legacy critical pattern).
- ZIP inspection (if `ZipArchive` exists):
  - executables inside the ZIP,
  - path traversal in entries (`../`).
- null-byte injection in filename.

Result:
- score ≥ 70 → `malware` and level 4
- score ≥ 30 → `suspicious` and level \(\ge 2\)
- else → `clean`

Includes metadata:
- `heuristic_score`, `details`, `thresholds`.

### 10.4. `entropy_engine` (entropy)

File: `local/fileanalyzer/classes/engine/entropy_engine.php`

Purpose:
- detect **highly random** content (typical of packed/encrypted/obfuscated payloads) using Shannon entropy, mainly for script-like files.

Behavior:
- skips formats where high entropy is expected (zip/jpg/pdf/docx/exe/…).
- computes:
  - global entropy,
  - entropy per 4KB chunk and ratio of “high” chunks.

Thresholds (for extensions considered “script”):
- `SCRIPT_ENTROPY_SUSPICIOUS = 6.0` → `suspicious` level 2
- `SCRIPT_ENTROPY_PACKED = 7.2` → `malware` level 3

Additionally:
- if high-entropy chunk ratio suggests an embedded blob, emits `Entropy.EmbeddedBlob`.

### 10.5. `clamav_engine` (ClamAV)

File: `local/fileanalyzer/classes/engine/clamav_engine.php`

Availability:
- requires `clamav_enabled` and that `clamav_path` exists and is executable (`is_executable`).

Execution:
- runs the binary with `exec()`:
  - `clamscan --no-summary <file>`
- interprets return codes:
  - 0: clean
  - 1: malware (extract threat name from output)
  - 2: error

Maps ClamAV threat names to the plugin taxonomy (`trojan`, `worm`, `ransomware`, etc.) using text heuristics.

### 10.6. `virustotal_engine` (VirusTotal hash lookup)

File: `local/fileanalyzer/classes/engine/virustotal_engine.php`

Availability:
- `virustotal_enabled` and non-empty `virustotal_apikey`.

Privacy:
- **Does NOT** upload the file. Computes `SHA-256` locally and queries:
  - `https://www.virustotal.com/api/v3/files/<sha256>`

Results:
- HTTP 404: unknown hash → treated as `clean`.
- HTTP != 200: `error`.
- if there are detections:
  - `malicious >= 10` → `malware` level 4
  - `malicious >= 3` → `malware` level 3
  - `malicious >= 1` or `suspicious >= 2` → `suspicious` level 2

Metadata:
- `hash`, `vt_stats`, `detections` (up to 10), `vt_link`.

---

## 11. Scheduled and ad-hoc tasks

### 11.1. Task registration (`local/fileanalyzer/db/tasks.php`)

- `\local_fileanalyzer\task\scheduled_scan`
  - every day at 03:00
- `\local_fileanalyzer\task\cleanup_quarantine`
  - Sundays at 04:30

### 11.2. `scheduled_scan` (nightly)

File: `local/fileanalyzer/classes/task/scheduled_scan.php`

- selects up to 200 recent files (last 24h) from `mdl_files` that **do not yet** have a scan record by `contenthash`.
- tries to infer `courseid` via context.
- scans using `scanner::scan_file()`.
- logs progress with `mtrace()`.

### 11.3. `cleanup_quarantine` (retention)

File: `local/fileanalyzer/classes/task/cleanup_quarantine.php`

- reads `quarantine_days`.
- if 0: cleanup disabled.
- else: deletes `released=0` quarantine entries older than the threshold.

### 11.4. `adhoc_scan` (asynchronous)

File: `local/fileanalyzer/classes/task/adhoc_scan.php`

- receives `fileid` in `custom_data`.
- loads `stored_file` by id and scans it.
- useful to defer scanning in performance-sensitive scenarios.

---

## 12. External API (AJAX): `external`

File: `local/fileanalyzer/classes/external.php`  
Registration: `local/fileanalyzer/db/services.php`

Exposed functions (AJAX):

- `local_fileanalyzer_get_dashboard_stats`
  - class: `\local_fileanalyzer\external`
  - method: `get_dashboard_stats`
  - capability: `local/fileanalyzer:viewreports`
- `local_fileanalyzer_get_recent_scans`
  - `get_recent_scans(limit, offset, status)`
  - capability: `viewreports`
- `local_fileanalyzer_quarantine_file`
  - `quarantine_file(scanid)`
  - capability: `managequarantine`
- `local_fileanalyzer_release_file`
  - `release_file(quarantineid)`
  - capability: `managequarantine`

Security pattern applied:
- `validate_context(context_system::instance())`
- `require_capability(...)`
- parameter validation via `validate_parameters(...)`.

---

## 13. Administration UI

All pages require `require_login()` and operate in `context_system`.

### 13.1. Dashboard (`index.php`)

Responsibilities:
- computes KPIs via queries to `local_fileanalyzer_scans` and `local_fileanalyzer_quarantine`.
- shows active engines by calling `scanner->get_available_engines()`.
- lists recent threats and recent scans.

![Plugin dashboard (KPIs and recent threats)](./capturas/01-dashboard.png)

*Figure 2 — Dashboard: main KPIs, active engines, and the recent threats/scans table.*

### 13.2. Scan list (`scans.php`)

- supports filters:
  - `status` (clean/suspicious/malware/error)
  - `page`, `perpage`
- queries with `count_records_select` + `get_records_select`.
- uses `paging_bar` for pagination.

![Scan list with filters and detail access](./capturas/02-scans.png)

*Figure 3 — Scan list: status filters (clean/suspicious/malware/error), table, and per-row link to the detail page.*

### 13.3. Detail (`detail.php`)

- loads `local_fileanalyzer_scans` record by `id`.
- decodes JSON:
  - `threats_found`
  - `scan_engines`
- displays:
  - file metadata,
  - summary (status, level, duration, quarantine),
  - threats,
  - engine-by-engine results (metadata and specific threats).

Actions (with `sesskey`):
- `action=quarantine` (requires `managequarantine`)
- `action=release` (requires `managequarantine` and an active quarantine entry)

![Scan detail (clean example)](./capturas/03-detail-clean.png)

*Figure 4 — Detail (clean): file metadata, result summary, and engine breakdown.*

![Scan detail (detection example)](./capturas/04-detail-malware.png)

*Figure 5 — Detail (malware): status/level, threats list, and engine-by-engine results.*

### 13.4. Quarantine (`quarantine.php`)

- requires `local/fileanalyzer:managequarantine`.
- queries join `local_fileanalyzer_quarantine` + `local_fileanalyzer_scans`.
- actions:
  - `release` → `scanner->release_from_quarantine($qid)`
  - `delete` → deletes quarantine record (does not touch scan record)

![Quarantine list with actions](./capturas/05-quarantine.png)

*Figure 6 — Quarantine: isolated items list and available actions (Release/Delete).*

### 13.5. Custom signatures (`signatures.php`)

- requires `local/fileanalyzer:managesignatures`.
- allows:
  - **add**: inserts signature; validates regex with `preg_match` to avoid invalid patterns.
  - **toggle**: enable/disable
  - **delete**

![Custom signatures management](./capturas/06-signatures.png)

*Figure 7 — Custom signatures: create form and signatures table (enable/disable, delete).*

---

## 14. Privacy (GDPR)

File: `classes/privacy/provider.php`

Implements:
- `\core_privacy\local\metadata\provider`
- `\core_privacy\local\request\core_userlist_provider`
- `\core_privacy\local\request\plugin\provider`

Metadata declaration:
- declares storage in `local_fileanalyzer_scans` (hash, filename, userid, status, timecreated).

Export:
- exports user records in system context.

Deletion:
- supports deleting per user or per user list.
- `delete_data_for_all_users_in_context` deletes scans and quarantine entries in system context.

---

## 15. Localization (languages)

Files:
- `lang/en/local_fileanalyzer.php`
- `lang/es/local_fileanalyzer.php`

They contain:
- page/action names,
- settings texts,
- engine/category names,
- messages and confirmations.

---

## 16. Extension points and maintenance

### 16.1. Add a new engine

1. Create a class in `classes/engine/` implementing `scan_engine_interface`.
2. Implement:
   - `get_name()` (unique id)
   - `is_available()` (config/prereqs)
   - `scan()` (returns `scan_result`)
3. Register the engine in `scanner::__construct()` using `register_engine(new <engine>())`.
4. (Optional) expose setting(s) in `settings.php` and strings in `lang/*`.

### 16.2. Interpreting results

Consumers (UI/API) should read:
- `local_fileanalyzer_scans.threats_found` (JSON array)
- `local_fileanalyzer_scans.scan_engines` (JSON array with `scan_result::to_array()` structure or a synthetic error object)

Typical threat structure:

- `name`: human identifier (e.g., `PHP.WebShell.C99`)
- `category`: `webshell|backdoor|trojan|worm|ransomware|miner|phishing|exploit|dropper|generic`
- `severity`: `1..4`
- `source`: `builtin|database|heuristic|entropy|clamav|virustotal`
- `detail` (optional): explanatory text.

### 16.3. Operational considerations

- **Performance**:
  - engines read content in memory; large files may be expensive.
  - `signature_engine` limits regex to 1MB to avoid performance degradation.
  - `scanner` caches by hash for 1 hour.
- **Quarantine**:
  - if a `stored_file` is passed to `quarantine_file`, it tries to delete it physically.
  - “release” in the UI only changes state; it does not restore the binary.
- **Security**:
  - sensitive actions use `sesskey` + `require_capability`.
  - VirusTotal: review privacy/compliance policies (even though only the hash is sent).

---

## Appendix A. Mini glossary

- **engine**: a “module” that analyzes a file (e.g., ClamAV, heuristics, signatures).
- **`stored_file`**: Moodle object representing a file stored in Moodle’s internal file system.
- **`contenthash`**: hash used by Moodle to identify file content (in `mdl_files`).
- **hash cache**: if the same file (same hash) was scanned recently, reuse the result.
- **quarantine**: mark/record a file as dangerous and (if possible) delete the original so it cannot be used.

