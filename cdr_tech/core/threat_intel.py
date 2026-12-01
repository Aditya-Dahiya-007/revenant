import os
import json
from typing import Dict, Any

# Local MITRE ATT&CK Dictionary mapping strings to technique IDs
MITRE_MAPPING = {
    "JavaScript": "T1059.007",
    "VBScript": "T1059.005",
    "Embedded VBA Macro (vbaProject.bin)": "T1059.005",
    "Macro": "T1059.005",
    "Excel 4.0": "T1059",
    "Embedded Object": "T1566.001",
    "Executable": "T1204",
    "OpenAction": "T1566",
    "URI": "T1566",
    "External Link": "T1105",
    "PowerShell": "T1059.001",
    "Base64": "T1140",
    "Password Protected": "T1027",
    "Nested Archive": "T1027",
    "Zip Bomb": "T1499",
    "Metadata Abuse": "T1027",
    "Malformed Header": "T1027",
    "Polyglot": "T1027"
}

def map_threat_to_mitre(threat_category: str, threat_name: str) -> str:
    """Attempts to find the closest MITRE ATT&CK technique for a given threat."""
    # Check exact/partial matches in name or category
    for key, mitre_id in MITRE_MAPPING.items():
        if key.lower() in threat_name.lower() or key.lower() in threat_category.lower():
            return mitre_id
    return "T1059"  # Generic fallback for active execution

def query_threat_intel(sha256_hash: str) -> Dict[str, Any]:
    """
    Queries an offline Threat Intelligence platform without any internet calls.
    Reads from a local JSON database (known_hashes.json).
    """
    intel_db_path = os.path.join(os.path.dirname(__file__), "known_hashes.json")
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
