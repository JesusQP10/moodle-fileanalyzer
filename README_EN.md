# 🛡️ File Analyzer | Malware Scanner for Moodle

![Moodle](https://img.shields.io/badge/Moodle-5.0+-orange.svg)
![PHP](https://img.shields.io/badge/PHP-8.1+-blue.svg)
![License](https://img.shields.io/badge/License-GPL_v3-green.svg)
![Status](https://img.shields.io/badge/Status-Active-success.svg)

**Language / Idioma:** **English** · [Español](README.md)

**File Analyzer** (`local_fileanalyzer`) is a Moodle local security plugin designed to intercept, analyze, and block malicious files at upload time.

It implements an orchestrator that evaluates files using multiple analysis engines: **custom signatures, advanced heuristics, entropy scoring, native ClamAV integration, and hash reputation via the VirusTotal API.**

📖 **Full documentation:** [Español (ES)](DOCUMENTACION.md) | [English (EN)](DOCUMENTACION_EN.md)

---

## ⚡ Key Features

### 🔍 Analysis & Detection

- **Automatic Scanning:** Hooks Moodle core events (`draft_file_added`, `assessable_uploaded`) to scan files in real time.
- **Multi-Engine Architecture:** Combines static analysis, heuristics, and threat intelligence (CTI).
- **Active Quarantine:** Ability to isolate and delete the malicious `stored_file` (when applicable), with **release** or **delete** actions.

### 📊 Administration & Telemetry

- **Security Dashboard:** KPIs, engine status, and recent threats monitoring.
- **Detailed Auditing:** Paginated scan history, status filters, and per-engine detection breakdown.
- **Signature Manager:** Built-in DB to deploy custom signatures (Regex/Hex) for environment-specific threats.

### 🛡️ Operations & Compliance

- **Early Alerts:** Email notifications on critical malware detections (optional).
- **Privacy by Design (GDPR):** Implementation in `local/fileanalyzer/classes/privacy/provider.php`.

---

## ⚙️ Analysis Engines

The orchestrator distributes load across the following engines (configurable from the admin UI):

| Engine | Detection Methodology | Availability |
|:---|:---|:---|
| **Signature** | Pattern matching (Hex/Regex) using *built-in* signatures and DB entries. | Always On |
| **Heuristic** | Score-based anomalies: MIME/ext mismatch, double extensions, obfuscation, ZIP inspection. | Configurable |
| **Entropy** | Shannon entropy to detect packed/encrypted payloads in scripts. | Configurable |
| **ClamAV** | System-level integration with `clamscan/clamdscan`. | Requires server binary |
| **VirusTotal** | Reputation lookup by **SHA-256** hash (privacy: does not upload the file). | Requires API key |

---

## 🚀 Installation & Deployment

1. Copy the plugin folder from this repo into your Moodle instance:

```bash
cp -r local/fileanalyzer /path/to/moodle/local/
```

2. Log in as admin and go to **Site administration → Notifications** to run the installation.
3. Configure parameters and API keys in **Site administration → Plugins → Local plugins → File Analyzer**.
4. Open the dashboard:
   - `https://YOUR_MOODLE/local/fileanalyzer/index.php`

---

## 🧪 Test Samples

The `local/fileanalyzer/test-samples/` directory includes benign files designed to trigger specific alerts (simulated phishing HTML, typical obfuscation strings) without being a real risk.

Upload them with `autoscan` enabled to validate data ingestion and UI behavior (Dashboard, list, detail, and Quarantine).

---

## 📸 Screenshots

Screenshots used in the documentation live in `capturas/`.

![Dashboard](./capturas/01-dashboard.png)

![Scan list](./capturas/02-scans.png)

---

## 📂 Directory Layout

```text
fileanalyzer/
├── capturas/                       # Documentation images
├── local/
│   └── fileanalyzer/               # Plugin ready to copy into Moodle
│       ├── classes/                # Core logic: engines/orchestrator/observers/GDPR
│       ├── db/                     # XML schema, capabilities, events and services
│       ├── lang/                   # i18n (ES/EN)
│       ├── test-samples/           # Benign samples for engine validation
│       └── *.php                   # UI and plugin metadata
├── DOCUMENTACION.md                # Full documentation (ES)
├── DOCUMENTACION_EN.md             # Full documentation (EN)
└── README_EN.md
```

---

## 💻 System Requirements

- **Moodle:** 5.0+ / 5.1.x (requires build `2024100700` or newer)
- **PHP:** 8.1+
- **Database:** PostgreSQL, MySQL, or MariaDB

---

## Disclaimer

This project is for educational/research purposes. While it implements real detection techniques, it does not replace an EDR solution, a system-level antivirus, or a dedicated incident response team (DFIR).

