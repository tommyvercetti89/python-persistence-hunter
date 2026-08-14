"""
Windows Scheduled Tasks persistence scanner.
"""

import csv
import io
import os
import uuid
import subprocess
from typing import List
from core.models import PersistenceEntry, Category, RiskLevel
from core.heuristics import analyze_threat

def scan_scheduled_tasks() -> List[PersistenceEntry]:
    entries = []
    
    try:
        result = subprocess.run(
            ["schtasks.exe", "/query", "/fo", "CSV", "/v"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="ignore",
            timeout=15,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
        )
        
        if result.returncode != 0 or not result.stdout.strip():
            return entries

        csv_reader = csv.DictReader(io.StringIO(result.stdout))
        
        for row in csv_reader:
            task_name = row.get("TaskName", "") or row.get("Görev Adı", "")
            task_to_run = row.get("Task To Run", "") or row.get("Çalıştırılacak Görev", "")
            
            if not task_to_run or task_to_run.lower() in ["n/a", "yok", "", "task to run", "çalıştırılacak görev"]:
                continue
                
            if task_name.lower().strip() in ["taskname", "task name", "görev adı", "görevadı"]:
                continue
                
            task_lower = task_to_run.lower()
            name_lower = task_name.lower()
            
            is_suspicious_engine = any(kw in task_lower for kw in [
                "powershell", "cmd.exe", "mshta", "cscript", "wscript", "rundll32", "regsvr32", "bitsadmin"
            ])
            is_user_dir = any(kw in task_lower for kw in ["\\users\\", "\\appdata\\", "\\temp\\", "\\programdata\\"])
            
            if name_lower.startswith(r"\microsoft\windows") and not is_suspicious_engine and not is_user_dir:
                continue

            risk, reasons, file_path, exists = analyze_threat(task_name, task_to_run)
            
            if risk == RiskLevel.CLEAN and not name_lower.startswith(r"\microsoft"):
                reasons = ["Third-party or custom scheduled task."]
            
            clean_name = task_name.strip().lstrip("\\")
            
            entries.append(PersistenceEntry(
                id=str(uuid.uuid4())[:8],
                name=clean_name if clean_name else "Unknown Task",
                category=Category.SCHEDULED_TASK,
                source_location=f"Task: {task_name}",
                raw_command=task_to_run,
                resolved_path=file_path,
                file_exists=exists,
                risk_level=risk,
                risk_reasons=reasons,
                mitre_id="T1053.005"
            ))
            
    except Exception:
        pass
        
    return entries
