import sqlite3
from typing import List, Dict, Any
from core.database import get_connection

class DetectionEngine:
    """
    Detection Engine Layer
    Correlates IOCs across previous scans and aggregates threat findings.
    """
    
    @staticmethod
    def correlate_iocs(iocs: List[Dict[str, str]], current_scan_id: str) -> Dict[str, Any]:
        """
        Checks if any of the provided IOCs have been seen in previous scans.
        Returns correlation metrics.
        """
        if not iocs:
            return {"previously_seen_iocs": 0, "related_scans": []}
            
        conn = get_connection()
        cursor = conn.cursor()
        
        related_scans = set()
        seen_count = 0
        
        for ioc in iocs:
            ioc_value = ioc.get("value")
            
            # Find the ioc_id for this value
            cursor.execute("SELECT ioc_id FROM iocs WHERE ioc_value = ?", (ioc_value,))
            row = cursor.fetchone()
            
            if row:
                ioc_id = row['ioc_id']
                # Get all scan_ids that have this ioc_id, excluding the current scan
                cursor.execute("SELECT scan_id FROM scan_iocs WHERE ioc_id = ? AND scan_id != ?", (ioc_id, current_scan_id))
                scans = cursor.fetchall()
                if scans:
                    seen_count += 1
                    for s in scans:
                        related_scans.add(s['scan_id'])
                        
        conn.close()
        
        return {
            "previously_seen_iocs": seen_count,
            "related_scans": list(related_scans)
        }
        
    @staticmethod
    def aggregate_threats(static_threats: List[Dict], yara_matches: List[Dict], ioc_correlations: Dict[str, Any]) -> str:
        """
        Calculates an overall risk level based on static analysis, YARA, and correlations.
        """
        # Baseline Risk
        risk_level = "SAFE"
        score = 0
        
        if static_threats:
            score += 30
            
        for match in yara_matches:
            severity = match.get('meta', {}).get('severity', 'LOW').upper()
            if severity == 'CRITICAL':
                score += 100
            elif severity == 'HIGH':
                score += 75
            elif severity == 'MEDIUM':
                score += 50
            else:
                score += 25
                
        # Correlation weight
        if ioc_correlations.get("previously_seen_iocs", 0) > 0:
            score += 20 * ioc_correlations["previously_seen_iocs"]
            
        # Determine level
        if score >= 100:
            risk_level = "CRITICAL"
        elif score >= 70:
            risk_level = "HIGH"
        elif score >= 40:
            risk_level = "MEDIUM"
        elif score > 0:
            risk_level = "LOW"
            
        return risk_level
