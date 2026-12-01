import json
from typing import List, Dict, Any

class ThreatAnalysisEngine:
    """
    100% Offline Rule-based AI Engine.
    Evaluates detected threats, calculates a dynamic risk score, 
    provides XAI (Explainable AI) reasoning, and generates recommendations.
    """
    
    @staticmethod
    def analyze_payload(threats: List[Dict[str, Any]], file_type: str) -> Dict[str, Any]:
        if not threats:
            return {
                "ai_summary": "The file was deeply analyzed by the heuristic engine. No active scripts, executable binaries, or anomalous structures were detected. The file is considered benign.",
                "reasons": [],
                "recommendation": "SAFE - Deliver file.",
                "ai_risk_level": "SAFE",
                "ai_risk_score": 0.0
            }
            
        score = 0.0
        reasons = []
        has_execution = False
        has_phishing = False
        has_evasion = False
        
        for t in threats:
            name = t.get("name", "")
            cat = t.get("category", "")
            severity = t.get("severity", "LOW")
            
            # Base severity scoring
            if severity == "CRITICAL":
                score += 10.0
                reasons.append(f"Critical threat identified: {name}")
            elif cat in ["Executable", "Macro", "Embedded Object", "Compression"]:
                score += 4.5
                reasons.append(f"Critical threat identified: {name}")
            elif severity == "HIGH" or cat in ["Scripting", "Encoded Payload", "External Link", "Encryption"]:
                score += 3.0
                reasons.append(f"High-risk component detected: {name}")
            elif severity == "MEDIUM" or cat in ["Metadata", "Suspicious Appended Data"]:
                score += 2.0
                reasons.append(f"Suspicious anomaly observed: {name}")
            else:
                score += 1.0
                reasons.append(f"Low-level anomaly: {name}")

            # Intent analysis
            if any(k in name for k in ["JavaScript", "VBA", "XLM", "Active Formula", "PowerShell", "Executable"]):
                has_execution = True
                
            if any(k in name for k in ["URI", "External Link", "Remote Template"]):
                has_phishing = True
                
            if any(k in name for k in ["Nested", "Obfuscated", "Password", "Zip Bomb", "Base64"]):
                has_evasion = True
                
        # Synergistic scoring (Combining multiple techniques raises the score significantly)
        if has_execution and has_phishing:
            score += 2.5
            reasons.append("Multi-stage attack pattern: Local execution combined with external network triggers.")
        if has_evasion and has_execution:
            score += 2.0
            reasons.append("Defense evasion combined with execution logic indicates high likelihood of targeted malware.")
            
        # Add a baseline confidence booster if multiple indicators exist
        if len(threats) > 2:
            score += 1.5
            reasons.append(f"Multiple suspicious indicators ({len(threats)}) increased confidence.")
            
        # Cap score at 10.0
        score = min(10.0, round(score, 1))
        
        # Severity Mapping
        if score >= 9.0:
            severity_str = "CRITICAL"
            recommendation = "CRITICAL - Block, Quarantine, and Notify analyst."
        elif score >= 7.0:
            severity_str = "HIGH"
            recommendation = "HIGH - Quarantine."
        elif score >= 4.0:
            severity_str = "MEDIUM"
            recommendation = "MEDIUM - Sanitize before release."
        else:
            severity_str = "LOW"
            recommendation = "LOW - Review manually."
            
        ai_summary = f"This {file_type.upper().replace('.', '')} file attempts anomalous behavior matching known malware delivery techniques."
        if has_execution:
            ai_summary = "This file attempts automatic execution through embedded scripts or active content. Such behavior matches malware delivery techniques frequently observed in phishing campaigns."

        return {
            "ai_summary": ai_summary,
            "reasons": list(set(reasons)),
            "recommendation": recommendation,
            "ai_risk_level": severity_str,
            "ai_risk_score": score
        }
