"""
Windows startup folders and shortcut (.lnk) resolution scanner.
"""

import os
import uuid
import subprocess
from typing import List, Optional
from core.models import PersistenceEntry, Category, RiskLevel
from core.heuristics import analyze_threat

def resolve_shortcut(lnk_path: str) -> Optional[str]:
    """
    Safely resolves Windows .lnk shortcut target path without shell command injection vulnerability.
    """
    try:
        # Parameterized argument passing to prevent arbitrary command execution from malicious shortcut filenames
        ps_script = "$w = New-Object -ComObject WScript.Shell; $s = $w.CreateShortcut($args[0]); Write-Output $s.TargetPath"
        res = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ps_script, lnk_path],
            capture_output=True,
            text=True,
            timeout=5,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
        )
        target = res.stdout.strip()
        if target:
            return target
    except Exception:
        pass
    return lnk_path

def scan_startup_folders() -> List[PersistenceEntry]:
    entries = []
    user_appdata = os.environ.get("APPDATA", "")
    program_data = os.environ.get("PROGRAMDATA", r"C:\ProgramData")
    
    startup_paths = []
    if user_appdata:
        startup_paths.append((
            os.path.join(user_appdata, r"Microsoft\Windows\Start Menu\Programs\Startup"),
            "User Startup Folder"
        ))
    if program_data:
        startup_paths.append((
            os.path.join(program_data, r"Microsoft\Windows\Start Menu\Programs\Startup"),
            "System Startup Folder"
        ))
        
    for folder, label in startup_paths:
        if not os.path.exists(folder):
            continue
            
        try:
            for item in os.listdir(folder):
                if item.lower() in ["desktop.ini"]:
                    continue
                    
                full_item_path = os.path.join(folder, item)
                ext = os.path.splitext(item)[1].lower()
                
                target_path = full_item_path
                raw_cmd = full_item_path
                
                if ext == ".lnk":
                    resolved = resolve_shortcut(full_item_path)
                    if resolved and resolved != full_item_path:
                        target_path = resolved
                        raw_cmd = f"{item} -> {resolved}"
                        
                risk, reasons, file_path, exists = analyze_threat(item, target_path)
                
                if ext in [".vbs", ".bat", ".cmd", ".ps1", ".hta", ".js", ".wsf"]:
                    if risk == RiskLevel.CLEAN:
                        risk = RiskLevel.SUSPICIOUS
                    reasons.insert(0, f"Direct executable script file ({ext}) residing in startup folder.")
                
                entries.append(PersistenceEntry(
                    id=str(uuid.uuid4())[:8],
                    name=item,
                    category=Category.STARTUP,
                    source_location=f"{label} ({item})",
                    raw_command=raw_cmd,
                    resolved_path=target_path,
                    file_exists=exists if target_path != full_item_path else os.path.exists(full_item_path),
                    risk_level=risk,
                    risk_reasons=reasons,
                    mitre_id="T1547.001"
                ))
        except (PermissionError, FileNotFoundError, OSError):
            continue
            
    return entries
