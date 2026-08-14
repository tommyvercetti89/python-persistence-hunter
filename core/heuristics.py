"""
Heuristic threat analysis engine for persistence mechanism evaluation.
"""

import os
import re
from typing import Tuple, List, Optional
from core.models import RiskLevel

KNOWN_SAFE_DIRS = [
    os.environ.get("SystemRoot", r"C:\Windows").lower(),
    os.environ.get("ProgramFiles", r"C:\Program Files").lower(),
    os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)").lower(),
    os.environ.get("ProgramData", r"C:\ProgramData").lower() + r"\microsoft",
    r"c:\programdata\microsoft\windows defender",
]

HIGH_RISK_DIR_PATTERNS = [
    r"\\appdata\\local\\temp",
    r"\\temp\\",
    r"\\users\\public",
    r"\\perflogs",
    r"\\windows\\temp",
    r"\\users\\[^\\]+\\downloads",
]

OBFUSCATION_PATTERNS = [
    (r"(-enc|-encodedcommand)\b", "Base64 encoded PowerShell command detected.", RiskLevel.HIGH),
    (r"(-w\s+hidden|-windowstyle\s+hidden)\b", "Hidden window flag (-WindowStyle Hidden) detected.", RiskLevel.HIGH),
    (r"(downloadstring|webclient|invoke-webrequest|curl\s+-s|bitsadmin)\b", "Remote file download / cradle detected.", RiskLevel.HIGH),
    (r"(iex\b|invoke-expression)\b", "Dynamic code execution primitive (IEX) detected.", RiskLevel.HIGH),
    (r"(-nop|-noprofile)\b", "PowerShell profile bypass (-NoProfile) flag.", RiskLevel.SUSPICIOUS),
    (r"(-ep\s+bypass|-executionpolicy\s+bypass)\b", "Execution policy bypass flag detected.", RiskLevel.SUSPICIOUS),
    (r"(cmd\.exe\s+/c|powershell\.exe\s+-c)\b", "Direct inline shell command execution.", RiskLevel.SUSPICIOUS),
    (r"\b(mshta|cscript|wscript|regsvr32)\.exe\b", "Script host or registration utility execution.", RiskLevel.SUSPICIOUS),
]

TRUSTED_APPDATA_PUBLISHERS = [
    "discord", "spotify", "telegram desktop", "slack", "microsoft\\teams",
    "bravesoftware", "google\\chrome", "githubdesktop", "jetbrains", "zoom",
    "google\\googleupdater", "google"
]

def extract_file_path(command_line: str) -> Tuple[Optional[str], str]:
    if not command_line:
        return None, ""
    
    clean_cmd = os.path.expandvars(command_line.strip()).rstrip(",").strip()
    
    # Strip leading slash before drive letters (e.g. \C:\ -> C:\)
    if len(clean_cmd) > 3 and clean_cmd[0] in [r"\\", "/", "\\"] and clean_cmd[1].isalpha() and clean_cmd[2] == ":":
        clean_cmd = clean_cmd[1:]
        
    clean_lower = clean_cmd.lower()
    sys_root = os.environ.get("SystemRoot", r"C:\Windows")
    if clean_lower.startswith(r"\systemroot"):
        clean_cmd = sys_root + clean_cmd[11:]
    elif clean_lower.startswith("system32\\") or clean_lower.startswith("system32/"):
        clean_cmd = os.path.join(sys_root, clean_cmd)
    elif clean_cmd.startswith(r"\??\\"):
        clean_cmd = clean_cmd[4:]
    elif not os.path.isabs(clean_cmd) and not clean_cmd.startswith('"'):
        candidate = os.path.join(sys_root, clean_cmd)
        if os.path.exists(candidate):
            clean_cmd = candidate
    
    # Handle quoted paths
    quoted_match = re.match(r'^"([^"]+)"\s*(.*)$', clean_cmd)
    if quoted_match:
        return quoted_match.group(1).strip().rstrip(",").strip(), quoted_match.group(2).strip()
    
    # Handle unquoted paths with recognized executable extensions
    parts = clean_cmd.split()
    if not parts:
        return None, ""
        
    first_part = parts[0].strip().rstrip(",")
    if any(first_part.lower().endswith(ext) for ext in ['.exe', '.bat', '.cmd', '.vbs', '.ps1', '.dll', '.sys', '.scr']):
        return first_part, " ".join(parts[1:]).strip()

    current_attempt = ""
    for i, part in enumerate(parts):
        current_attempt = f"{current_attempt} {part}".strip() if current_attempt else part
        clean_attempt = current_attempt.split(",")[0].strip()
        if any(clean_attempt.lower().endswith(ext) for ext in ['.exe', '.bat', '.cmd', '.vbs', '.ps1', '.dll', '.sys', '.scr']):
            args = " ".join(parts[i+1:]).strip()
            return clean_attempt, args
            
    return parts[0].split(",")[0].strip(), " ".join(parts[1:]).strip()

def analyze_threat(name: str, command_line: str, is_winlogon_shell: bool = False, is_winlogon_userinit: bool = False) -> Tuple[RiskLevel, List[str], Optional[str], bool]:
    reasons = []
    file_path, args = extract_file_path(command_line)
    
    # Winlogon checks
    if is_winlogon_shell:
        cmd_lower = command_line.strip().lower()
        if cmd_lower != "explorer.exe":
            reasons.append(f"Winlogon 'Shell' modified from default explorer.exe: '{command_line}'")
            return RiskLevel.HIGH, reasons, file_path, bool(file_path and os.path.exists(file_path))
        else:
            return RiskLevel.CLEAN, ["Default Windows Explorer shell."], file_path, True
            
    if is_winlogon_userinit:
        cmd_lower = command_line.strip().lower()
        if "userinit.exe" in cmd_lower and len(cmd_lower.replace("c:\\windows\\system32\\userinit.exe,", "").strip()) > 0:
            reasons.append("Winlogon 'Userinit' key contains appended secondary executable.")
            return RiskLevel.HIGH, reasons, file_path, bool(file_path and os.path.exists(file_path))

    # Obfuscation and suspicious arguments check
    cmd_lower = command_line.lower()
    highest_risk = RiskLevel.CLEAN

    for pattern, desc, risk in OBFUSCATION_PATTERNS:
        if re.search(pattern, cmd_lower, re.IGNORECASE):
            reasons.append(desc)
            if risk == RiskLevel.HIGH or highest_risk != RiskLevel.HIGH:
                highest_risk = risk

    # Disk existence check
    file_exists = False
    if file_path:
        expanded_path = os.path.expandvars(file_path)
        if os.path.exists(expanded_path):
            file_exists = True
            file_path = expanded_path
        else:
            system32_candidate = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", file_path)
            if os.path.exists(system32_candidate):
                file_exists = True
                file_path = system32_candidate
            else:
                file_exists = False
                
    if file_path and not file_exists and not any(kw in file_path.lower() for kw in ["http", "powershell", "cmd"]):
        reasons.append("Dead entry: Referenced executable path does not exist on disk.")
        return RiskLevel.DEAD, reasons, file_path, False

    # Directory and path heuristics
    if file_path:
        path_lower = file_path.lower()
        
        for high_pattern in HIGH_RISK_DIR_PATTERNS:
            if re.search(high_pattern, path_lower):
                reasons.append(f"Executing from high-risk temporary / shared path: {file_path}")
                highest_risk = RiskLevel.HIGH
                break
                
        if "\\appdata\\" in path_lower:
            is_trusted = any(pub in path_lower for pub in TRUSTED_APPDATA_PUBLISHERS)
            if not is_trusted and highest_risk == RiskLevel.CLEAN:
                reasons.append("Third-party executable originating from user AppData directory.")
                highest_risk = RiskLevel.SUSPICIOUS

    if not reasons:
        reasons.append("Standard system or verified program directory entry.")
        highest_risk = RiskLevel.CLEAN

    return highest_risk, reasons, file_path, file_exists
