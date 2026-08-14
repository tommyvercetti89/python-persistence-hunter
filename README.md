# Persistence Hunter

Automated Windows Persistence Mechanism Triage Tool

Persistence Hunter is a modular, read-only Python utility designed to inspect, detect, and analyze autostart and persistence mechanisms across the Windows operating system. It maps identified entries to MITRE ATT&CK techniques, performs heuristic risk scoring, and validates executable existence on disk.

---

## Key Features

- **Read-Only Operations:** Does not modify the Windows Registry, alter system services, or delete files.
- **Zero External Dependencies:** Built entirely with the Python Standard Library (`winreg`, `ctypes`, `subprocess`, `tkinter`).
- **Modern 680x680 GUI & CLI Support:** Features a Segoe UI dark theme desktop interface as well as a headless terminal execution mode.
- **Heuristic Threat Engine:** Analyzes obfuscation patterns (encoded PowerShell, hidden windows, download cradles), suspicious paths (`%TEMP%`, `Public`), and orphaned registry artifacts.
- **Structured Export:** Generates standardized JSON triage reports.

---

## Evaluated Persistence Locations (MITRE ATT&CK)

| Category | MITRE ID | Description |
| :--- | :--- | :--- |
| **Registry Run Keys** | `T1547.001` | `HKCU`/`HKLM` `CurrentVersion\Run`, `RunOnce`, and `WOW6432Node` keys |
| **Winlogon & Shell** | `T1547.004` | Non-standard `Winlogon\Shell` and `Winlogon\Userinit` modifications |
| **Startup Folders** | `T1547.001` | User and system startup directories, `.lnk` shortcuts, scripts (`.vbs`, `.bat`, `.ps1`) |
| **Scheduled Tasks** | `T1053.005` | Custom/third-party tasks executing from user directories or via script interpreters |
| **Windows Services** | `T1543.003` | Services pointing to non-standard or arbitrary user directory paths |
| **DLL Injection Keys** | `T1546.010` | `AppInit_DLLs` registry registration keys |

---

## Installation & Execution

### Prerequisites
- Windows 10 / Windows 11 / Windows Server
- Python 3.8+

### Running the Desktop GUI (Default)
```bash
python persistence_hunter.py
```

### Running in Headless / CLI Mode
```bash
python persistence_hunter.py --cli
```

---

## Standalone Binary Compilation (Nuitka)

To compile the application into a standalone Windows `.exe` without Python runtime dependencies:

```bash
pip install nuitka
nuitka --standalone --onefile --windows-console-mode=disable --output-filename=PersistenceHunter.exe persistence_hunter.py
```

---

## Architecture Overview

```
├── persistence_hunter.py       # Main entry point (GUI / CLI dispatcher)
├── core/
│   ├── models.py               # Data structures (PersistenceEntry, RiskLevel)
│   ├── heuristics.py          # Threat scoring, path expansion, regex engine
│   ├── registry_scanner.py    # Windows Registry scanner
│   ├── startup_scanner.py     # Startup folder and .lnk resolution scanner
│   ├── tasks_scanner.py       # Scheduled tasks parser (schtasks CSV)
│   ├── services_scanner.py    # Direct registry services auditor
│   └── hunter_engine.py       # Multi-module coordinator
└── gui/
    └── app.py                 # 680x680 Tkinter interface
```

---

## License
MIT License.
