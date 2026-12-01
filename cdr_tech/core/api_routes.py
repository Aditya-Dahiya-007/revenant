from flask import Blueprint, jsonify, request
from core.database import get_connection

api_bp = Blueprint('api', __name__, url_prefix='/api/v1')

@api_bp.route('/stats', methods=['GET'])
def get_stats():
    """Returns general platform statistics."""
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM scans")
    scans = [dict(row) for row in cursor.fetchall()]
    
    cursor.execute("SELECT COUNT(*) as total FROM iocs")
    iocs_count = cursor.fetchone()['total']
    
    cursor.execute("SELECT COUNT(*) as total FROM yara_matches")
    yara_count = cursor.fetchone()['total']
    
    conn.close()
    
    return jsonify({
        "status": "success",
        "data": {
            "total_scans": len(scans),
            "total_iocs": iocs_count,
            "total_yara_matches": yara_count,
            "scans": scans
        }
    })

@api_bp.route('/scans', methods=['GET'])
def list_scans():
    """Lists recent scans."""
    limit = request.args.get('limit', 50, type=int)
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT scan_id, evidence_id, original_filename, status, risk_level, upload_time_ms FROM scans ORDER BY upload_time_ms DESC LIMIT ?", (limit,))
    scans = [dict(row) for row in cursor.fetchall()]
    conn.close()
    return jsonify({"status": "success", "data": scans})

@api_bp.route('/policies', methods=['GET'])
def list_policies():
    """Lists all policies."""
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM policies ORDER BY priority ASC")
    policies = [dict(row) for row in cursor.fetchall()]
    conn.close()
    return jsonify({"status": "success", "data": policies})

@api_bp.route('/policies', methods=['POST'])
def create_policy():
    """Creates a new policy."""
    data = request.json
    if not data or not all(k in data for k in ("policy_id", "name", "condition_type", "condition_value", "action", "priority", "enabled")):
        return jsonify({"status": "error", "message": "Missing required fields"}), 400
        
    conn = get_connection()
    cursor = conn.cursor()
    try:
        cursor.execute('''
        INSERT INTO policies (policy_id, name, condition_type, condition_value, action, priority, enabled)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        ''', (data['policy_id'], data['name'], data['condition_type'], data['condition_value'], data['action'], data['priority'], data['enabled']))
        conn.commit()
    except Exception as e:
        conn.close()
        return jsonify({"status": "error", "message": str(e)}), 500
        
    conn.close()
    return jsonify({"status": "success", "message": "Policy created"}), 201
    
@api_bp.route('/policies/<policy_id>', methods=['DELETE'])
def delete_policy(policy_id):
    """Deletes a policy."""
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM policies WHERE policy_id = ?", (policy_id,))
    conn.commit()
    conn.close()
    return jsonify({"status": "success", "message": "Policy deleted"})
