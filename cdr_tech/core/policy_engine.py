from typing import Dict, Any, List
from core.database import get_connection

class PolicyEngine:
    """
    Policy Engine Layer
    Evaluates scan results against configured policies to determine the final action.
    Actions: REJECT, QUARANTINE, WARN, AUTO_SANITIZE, ALLOW
    """

    @staticmethod
    def get_active_policies() -> List[Dict[str, Any]]:
        conn = get_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM policies WHERE enabled = 1 ORDER BY priority ASC")
        policies = [dict(row) for row in cursor.fetchall()]
        conn.close()
        return policies

    @staticmethod
    def evaluate(risk_level: str, file_ext: str, yara_matches: List[Dict], ioc_correlations: Dict[str, Any]) -> str:
        """
        Evaluates the current file metadata against active policies.
        Returns the highest-priority action to take.
        """
        policies = PolicyEngine.get_active_policies()
        
        # Default action if no policy matches
        final_action = "ALLOW"
        
        for policy in policies:
            cond_type = policy['condition_type']
            cond_value = policy['condition_value']
            
            match = False
            
            if cond_type == 'any':
                match = True
            elif cond_type == 'risk_level' and risk_level == cond_value:
                match = True
            elif cond_type == 'file_ext' and file_ext == cond_value:
                match = True
            elif cond_type == 'yara_rule':
                if any(m.get('rule') == cond_value for m in yara_matches):
                    match = True
            elif cond_type == 'seen_iocs_gt' and ioc_correlations.get('previously_seen_iocs', 0) > int(cond_value):
                match = True
                
            if match:
                final_action = policy['action']
                break # Since policies are sorted by priority ASC (1 is highest), first match wins.
                
        return final_action
