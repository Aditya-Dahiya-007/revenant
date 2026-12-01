import os
import hashlib
import datetime
from typing import List, Dict, Any

SEVERITY_WEIGHTS = {
    "CRITICAL": 10,
    "HIGH": 6,
    "MEDIUM": 3,
    "LOW": 1
}

def compute_sha256(filepath: str) -> str:
    """Compute the SHA256 hash of a file."""
    sha256_hash = hashlib.sha256()
    try:
        if not os.path.exists(filepath):
            return ""
        with open(filepath, "rb") as f:
            for byte_block in iter(lambda: f.read(4096), b""):
                sha256_hash.update(byte_block)
        return sha256_hash.hexdigest()
    except Exception:
        return ""

def calculate_risk(threats: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Calculate the risk score and risk level based on the list of threats."""
    critical = sum(1 for t in threats if t.get("severity") == "CRITICAL")
    high = sum(1 for t in threats if t.get("severity") == "HIGH")
    medium = sum(1 for t in threats if t.get("severity") == "MEDIUM")
    low = sum(1 for t in threats if t.get("severity") == "LOW")
    
    score = (critical * 10) + (high * 6) + (medium * 3) + (low * 1)
    
    if score == 0:
        level = "SAFE"
    elif critical > 0 or score >= 10:
        level = "CRITICAL"
    elif high > 0 or score >= 6:
        level = "HIGH"
    elif medium > 0 or score >= 3:
        level = "MEDIUM"
    else:
        level = "LOW"
        
    return {
        "score": score,
        "level": level,
        "critical": critical,
        "high": high,
        "medium": medium,
        "low": low
    }

# ----------------------------------------------------------------------
# Threat Intelligence Integration
# ----------------------------------------------------------------------
import json

def query_threat_intel(sha256_hash: str) -> Dict[str, Any]:
    """
    Simulates querying an external Threat Intelligence platform (like VirusTotal or MISP).
    Reads from a local JSON database. Returns intel data if a match is found.
    """
    intel_db_path = os.path.join(os.path.dirname(__file__), "threat_intel_db.json")
    if not os.path.exists(intel_db_path):
        return {"hit": False}
        
    try:
        with open(intel_db_path, "r") as f:
            db = json.load(f)
            
        if sha256_hash in db:
            hit = db[sha256_hash]
            hit["hit"] = True
            return hit
    except Exception:
        pass
        
    return {"hit": False}

# ----------------------------------------------------------------------
# MITRE ATT&CK Mappings
# ----------------------------------------------------------------------
# This maps our internal threat categories/names to standard MITRE techniques
MITRE_MAPPING = {
    "JavaScript": "T1059.007 - JavaScript",
    "Embedded VBA Macro (vbaProject.bin)": "T1059.005 - VBScript",
    "Excel 4.0 (XLM) Macro Sheet": "T1059 - Command and Scripting Interpreter",
    "Embedded OLE Object": "T1566.001 - Spearphishing Attachment",
    "Active Formula": "T1059 - Command and Scripting Interpreter",
    "URI": "T1566 - Phishing",
    "Suspicious Formula Execution Trigger": "T1059 - Command and Scripting Interpreter",
    "External Reference Links": "T1105 - Ingress Tool Transfer",
    "Document Auto-Open JavaScript": "T1059.007 - JavaScript",
    "Suspicious Nested Archive": "T1027 - Obfuscated Files or Information"
}

def map_threat_to_mitre(threat_category: str, threat_name: str) -> str:
    """Attempts to find the closest MITRE ATT&CK technique for a given threat."""
    # Try exact name match first
    if threat_name in MITRE_MAPPING:
        return MITRE_MAPPING[threat_name]
    # Fallback to broad category match
    if threat_category in MITRE_MAPPING:
        return MITRE_MAPPING[threat_category]
    return "T1059 - Command and Scripting Interpreter"  # Generic fallback for active content

def get_magic_mime(file_path):
    import mimetypes
    mime, _ = mimetypes.guess_type(file_path)
    
    with open(file_path, 'rb') as f:
        header = f.read(4).hex().upper()
        
    if header.startswith('25504446'): return 'application/pdf'
    if header.startswith('504B0304'): return mime or 'application/zip' # zip/docx/xlsx
    if header.startswith('D0CF11E0'): return mime or 'application/vnd.ms-office'
    if header.startswith('FFD8FF'): return 'image/jpeg'
    if header.startswith('89504E47'): return 'image/png'
    if header.startswith('47494638'): return 'image/gif'
    
    return mime or 'application/octet-stream'

def extract_strings_from_file(file_path, min_len=4):
    """Extracts printable ASCII strings from a binary file."""
    import re
    try:
        with open(file_path, 'rb') as f:
            data = f.read()
        strings = re.findall(b'[ -~]{%d,}' % min_len, data)
        return ' '.join([s.decode('ascii') for s in strings])
    except Exception:
        return ""
