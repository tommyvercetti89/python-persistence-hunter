"""
Main coordination engine orchestrating persistence scanner modules.
"""

from typing import List, Callable, Optional, Dict
from core.models import PersistenceEntry, RiskLevel
from core.registry_scanner import scan_registry
from core.startup_scanner import scan_startup_folders
from core.tasks_scanner import scan_scheduled_tasks
from core.services_scanner import scan_services

class HunterEngine:
    def __init__(self):
        self.entries: List[PersistenceEntry] = []
        
    def run_full_scan(self, progress_callback: Optional[Callable[[str, int], None]] = None) -> List[PersistenceEntry]:
        all_results: List[PersistenceEntry] = []
        
        # 1. Registry
        if progress_callback:
            progress_callback("Scanning Registry (Run/RunOnce & Winlogon)...", 20)
        reg_entries = scan_registry()
        all_results.extend(reg_entries)
        
        # 2. Startup Folders
        if progress_callback:
            progress_callback("Scanning Startup folders and shortcuts...", 45)
        startup_entries = scan_startup_folders()
        all_results.extend(startup_entries)
        
        # 3. Scheduled Tasks
        if progress_callback:
            progress_callback("Analyzing Scheduled Tasks...", 75)
        tasks_entries = scan_scheduled_tasks()
        all_results.extend(tasks_entries)
        
        # 4. Windows Services
        if progress_callback:
            progress_callback("Inspecting Windows Services...", 90)
        service_entries = scan_services()
        all_results.extend(service_entries)
        
        # Sort by severity (HIGH -> SUSPICIOUS -> DEAD -> CLEAN)
        priority_order = {
            RiskLevel.HIGH: 0,
            RiskLevel.SUSPICIOUS: 1,
            RiskLevel.DEAD: 2,
            RiskLevel.CLEAN: 3
        }
        all_results.sort(key=lambda x: priority_order.get(x.risk_level, 99))
        self.entries = all_results
        
        if progress_callback:
            progress_callback("Scan completed successfully.", 100)
            
        return self.entries

    def get_statistics(self) -> Dict[str, int]:
        return {
            "total": len(self.entries),
            "high": sum(1 for e in self.entries if e.risk_level == RiskLevel.HIGH),
            "suspicious": sum(1 for e in self.entries if e.risk_level == RiskLevel.SUSPICIOUS),
            "clean": sum(1 for e in self.entries if e.risk_level == RiskLevel.CLEAN),
            "dead": sum(1 for e in self.entries if e.risk_level == RiskLevel.DEAD)
        }
