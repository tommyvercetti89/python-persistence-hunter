"""
Read-only Windows Registry persistence scanner.
"""

import winreg
import uuid
from typing import List
from core.models import PersistenceEntry, Category, RiskLevel
from core.heuristics import analyze_threat

REGISTRY_TARGETS = [
    (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKCU\\...\\Run", Category.REGISTRY_RUN, "T1547.001"),
    (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKCU\\...\\RunOnce", Category.REGISTRY_RUN, "T1547.001"),
    (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKLM\\...\\Run", Category.REGISTRY_RUN, "T1547.001"),
    (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKLM\\...\\RunOnce", Category.REGISTRY_RUN, "T1547.001"),
    (winreg.HKEY_LOCAL_MACHINE, r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "HKLM\\WOW6432Node\\...\\Run", Category.REGISTRY_RUN, "T1547.001"),
    (winreg.HKEY_LOCAL_MACHINE, r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce", "HKLM\\WOW6432Node\\...\\RunOnce", Category.REGISTRY_RUN, "T1547.001"),
    (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", "HKCU Policies\\Explorer\\Run", Category.REGISTRY_RUN, "T1547.001"),
    (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", "HKLM Policies\\Explorer\\Run", Category.REGISTRY_RUN, "T1547.001"),
]

WINLOGON_TARGETS = [
    (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon", "HKLM Winlogon", Category.WINLOGON, "T1547.004"),
    (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon", "HKCU Winlogon", Category.WINLOGON, "T1547.004"),
]

APPINIT_TARGETS = [
    (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows NT\CurrentVersion\Windows", "AppInit_DLLs", Category.WINLOGON, "T1546.010"),
    (winreg.HKEY_LOCAL_MACHINE, r"Software\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows", "WOW64 AppInit_DLLs", Category.WINLOGON, "T1546.010"),
]

def scan_registry() -> List[PersistenceEntry]:
    entries = []
    
    # 1. Run and RunOnce keys
    for hive, subkey, label, cat, mitre in REGISTRY_TARGETS:
        try:
            with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ) as key:
                num_values = winreg.QueryInfoKey(key)[1]
                for i in range(num_values):
                    val_name, val_data, _ = winreg.EnumValue(key, i)
                    if not val_data or not isinstance(val_data, str):
                        continue
                        
                    risk, reasons, file_path, exists = analyze_threat(val_name, val_data)
                    
                    entries.append(PersistenceEntry(
                        id=str(uuid.uuid4())[:8],
                        name=val_name or "(Default)",
                        category=cat,
                        source_location=f"{label} -> {val_name}",
                        raw_command=val_data,
                        resolved_path=file_path,
                        file_exists=exists,
                        risk_level=risk,
                        risk_reasons=reasons,
                        mitre_id=mitre
                    ))
        except (FileNotFoundError, PermissionError, OSError):
            continue
            
    # 2. Winlogon keys
    for hive, subkey, label, cat, mitre in WINLOGON_TARGETS:
        try:
            with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ) as key:
                for val_name in ["Shell", "Userinit", "Taskman"]:
                    try:
                        val_data, _ = winreg.QueryValueEx(key, val_name)
                        if val_data and isinstance(val_data, str):
                            is_shell = (val_name.lower() == "shell")
                            is_userinit = (val_name.lower() == "userinit")
                            
                            risk, reasons, file_path, exists = analyze_threat(
                                val_name, val_data, 
                                is_winlogon_shell=is_shell, 
                                is_winlogon_userinit=is_userinit
                            )
                            
                            entries.append(PersistenceEntry(
                                id=str(uuid.uuid4())[:8],
                                name=f"{label} ({val_name})",
                                category=cat,
                                source_location=f"{label} -> {val_name}",
                                raw_command=val_data,
                                resolved_path=file_path,
                                file_exists=exists,
                                risk_level=risk,
                                risk_reasons=reasons,
                                mitre_id=mitre
                            ))
                    except FileNotFoundError:
                        continue
        except (FileNotFoundError, PermissionError, OSError):
            continue

    # 3. AppInit_DLLs keys
    for hive, subkey, label, cat, mitre in APPINIT_TARGETS:
        try:
            with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ) as key:
                try:
                    val_data, _ = winreg.QueryValueEx(key, "AppInit_DLLs")
                    if val_data and isinstance(val_data, str) and val_data.strip():
                        entries.append(PersistenceEntry(
                            id=str(uuid.uuid4())[:8],
                            name=f"{label} (AppInit_DLLs)",
                            category=cat,
                            source_location=f"{label} -> AppInit_DLLs",
                            raw_command=val_data,
                            resolved_path=val_data.strip(),
                            file_exists=False,
                            risk_level=RiskLevel.HIGH,
                            risk_reasons=["AppInit_DLLs dynamic library injection key populated."],
                            mitre_id=mitre
                        ))
                except FileNotFoundError:
                    pass
        except (FileNotFoundError, PermissionError, OSError):
            continue
            
    return entries
