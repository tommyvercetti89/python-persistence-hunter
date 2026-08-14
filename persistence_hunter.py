"""
Persistence Hunter - Entry Point
Supports modern GUI mode (default) and headless CLI mode (--cli).
"""

import sys
import os

if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from core.hunter_engine import HunterEngine
from core.models import RiskLevel

def run_cli_mode():
    print("=" * 70)
    print("PERSISTENCE HUNTER - Windows Persistence Triage Tool")
    print("=" * 70)
    print("[*] Scanning persistence mechanisms (Read-Only)...")
    
    engine = HunterEngine()
    
    def on_progress(msg, pct):
        print(f"[{pct}%] {msg}")
        
    entries = engine.run_full_scan(progress_callback=on_progress)
    stats = engine.get_statistics()
    
    print("\n" + "=" * 70)
    print("SCAN SUMMARY:")
    print(f"   Total Entries : {stats['total']}")
    print(f"   High Threats  : {stats['high']}")
    print(f"   Suspicious    : {stats['suspicious']}")
    print(f"   Clean / Normal: {stats['clean']}")
    print(f"   Dead Entries  : {stats['dead']}")
    print("=" * 70 + "\n")
    
    threats = [e for e in entries if e.risk_level in [RiskLevel.HIGH, RiskLevel.SUSPICIOUS, RiskLevel.DEAD]]
    
    if not threats:
        print("[+] No anomalies or suspicious persistence mechanisms detected.")
    else:
        print(f"[*] {len(threats)} ENTRIES REQUIRING ATTENTION:\n")
        for idx, t in enumerate(threats, 1):
            print(f"[{idx}] [{t.risk_level.label}] - {t.name}")
            print(f"    Category : {t.category.value} ({t.mitre_id})")
            print(f"    Location : {t.source_location}")
            print(f"    Command  : {t.raw_command}")
            if t.risk_reasons:
                print(f"    Reasons  : {', '.join(t.risk_reasons)}")
            print("-" * 70)

def main():
    if "--cli" in sys.argv or "-c" in sys.argv:
        run_cli_mode()
    else:
        try:
            from gui.app import run_app
            run_app()
        except Exception as e:
            print(f"[!] Failed to initialize GUI: {e}")
            print("[*] Falling back to CLI mode...")
            run_cli_mode()

if __name__ == "__main__":
    main()
