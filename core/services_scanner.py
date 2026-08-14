"""
Windows Services persistence scanner via direct Registry access.
"""

import winreg
import uuid
import os
from typing import List
from core.models import PersistenceEntry, Category, RiskLevel
from core.heuristics import analyze_threat, extract_file_path

SERVICES_KEY_PATH = r"SYSTEM\CurrentControlSet\Services"

def scan_services() -> List[PersistenceEntry]:
    entries = []
    
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, SERVICES_KEY_PATH, 0, winreg.KEY_READ) as services_key:
            num_subkeys = winreg.QueryInfoKey(services_key)[0]
            
            for i in range(num_subkeys):
                try:
                    svc_name = winreg.EnumKey(services_key, i)
                    with winreg.OpenKey(services_key, svc_name, 0, winreg.KEY_READ) as svc_key:
                        try:
                            image_path, _ = winreg.QueryValueEx(svc_key, "ImagePath")
                        except FileNotFoundError:
                            continue
                            
                        if not image_path or not isinstance(image_path, str):
                            continue
                            
                        try:
                            start_type, _ = winreg.QueryValueEx(svc_key, "Start")
                        except FileNotFoundError:
                            start_type = 3
                            
                        try:
                            display_name, _ = winreg.QueryValueEx(svc_key, "DisplayName")
                        except FileNotFoundError:
                            display_name = svc_name
                            
                        clean_image_path = image_path.replace(r"\??\\", "").replace(r"\??", "")
                        file_path, _ = extract_file_path(clean_image_path)
                        path_lower = (file_path or clean_image_path).lower()
                        
                        is_user_location = any(loc in path_lower for loc in ["\\users\\", "\\appdata\\", "\\temp\\", "\\public\\", "\\perflogs\\"])
                        is_non_standard = not (
                            path_lower.startswith(os.environ.get("SystemRoot", r"C:\Windows").lower()) or
                            path_lower.startswith(os.environ.get("ProgramFiles", r"C:\Program Files").lower()) or
                            path_lower.startswith(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)").lower()) or
                            "windows defender" in path_lower or
                            "microsoft\\windows defender" in path_lower
                        )
                        
                        if not is_user_location and not is_non_standard and start_type != 2:
                            continue
                            
                        risk, reasons, resolved_fp, exists = analyze_threat(display_name, clean_image_path)
                        
                        if is_user_location:
                            risk = RiskLevel.HIGH
                            reasons.insert(0, "Service binary executes from user directory (Users/AppData/Temp).")
                            
                        if is_non_standard and risk == RiskLevel.CLEAN:
                            risk = RiskLevel.SUSPICIOUS
                            reasons = [f"Service binary resides outside standard Windows/Program Files directories: {file_path}"]
                            
                        if risk == RiskLevel.CLEAN and not is_user_location:
                            continue

                        entries.append(PersistenceEntry(
                            id=str(uuid.uuid4())[:8],
                            name=str(display_name),
                            category=Category.SERVICE,
                            source_location=f"Service: {svc_name} (Start: {start_type})",
                            raw_command=clean_image_path,
                            resolved_path=resolved_fp,
                            file_exists=exists,
                            risk_level=risk,
                            risk_reasons=reasons,
                            mitre_id="T1543.003"
                        ))
                except (PermissionError, FileNotFoundError, OSError):
                    continue
    except (PermissionError, FileNotFoundError, OSError):
        pass
        
    return entries
