import sqlite3
import os
import uuid
from datetime import datetime
from typing import Dict, Any, List

DB_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'core', 'cdr_database.db')

def get_connection():
    """Returns a SQLite connection."""
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    """Initializes the database schema for Milestone 1."""
    conn = get_connection()
    cursor = conn.cursor()
    
    # Scans Table
    cursor.execute('''
    CREATE TABLE IF NOT EXISTS scans (
        scan_id TEXT PRIMARY KEY,
        evidence_id TEXT,
        case_id TEXT,
        original_filename TEXT,
        stored_filename TEXT,
        display_name TEXT,
        file_extension TEXT,
        mime_type TEXT,
        original_sha256 TEXT,
        sanitized_sha256 TEXT,
        file_size INTEGER,
        risk_level TEXT,
        integrity_status TEXT,
        status TEXT,
        upload_time_ms INTEGER,
        static_analysis_time_ms INTEGER,
        yara_time_ms INTEGER,
        ioc_time_ms INTEGER,
        ai_time_ms INTEGER,
        cdr_time_ms INTEGER,
        total_scan_time_ms INTEGER,
        upload_timestamp TEXT,
        processing_timestamp TEXT
    )
    ''')
    
    # Audit Logs Table
    cursor.execute('''
    CREATE TABLE IF NOT EXISTS audit_logs (
        log_id TEXT PRIMARY KEY,
        scan_id TEXT,
        evidence_id TEXT,
        timestamp TEXT,
        actor TEXT,
        action TEXT,
        status TEXT,
        duration_ms INTEGER,
        notes TEXT,
        FOREIGN KEY (scan_id) REFERENCES scans(scan_id)
    )
    ''')
    
    # IOCs Table
    cursor.execute('''
    CREATE TABLE IF NOT EXISTS iocs (
        ioc_id TEXT PRIMARY KEY,
        ioc_type TEXT,
        ioc_value TEXT UNIQUE,
        first_seen TEXT,
        last_seen TEXT
    )
    ''')
    
    # Scan IOCs Mapping Table
    cursor.execute('''
    CREATE TABLE IF NOT EXISTS scan_iocs (
        mapping_id TEXT PRIMARY KEY,
        scan_id TEXT,
        ioc_id TEXT,
        FOREIGN KEY (scan_id) REFERENCES scans(scan_id),
        FOREIGN KEY (ioc_id) REFERENCES iocs(ioc_id)
    )
    ''')
    
    # YARA Matches Table
    cursor.execute('''
    CREATE TABLE IF NOT EXISTS yara_matches (
        match_id TEXT PRIMARY KEY,
        scan_id TEXT,
        rule_name TEXT,
        namespace TEXT,
        severity TEXT,
        tags TEXT,
        description TEXT,
        FOREIGN KEY (scan_id) REFERENCES scans(scan_id)
    )
    ''')
    
    # Policies Table
    cursor.execute('''
    CREATE TABLE IF NOT EXISTS policies (
        policy_id TEXT PRIMARY KEY,
        name TEXT,
        condition_type TEXT,
        condition_value TEXT,
        action TEXT,
        priority INTEGER,
        enabled BOOLEAN
    )
    ''')
    
    # Insert default policies if table is empty
    cursor.execute("SELECT COUNT(*) FROM policies")
    if cursor.fetchone()[0] == 0:
        cursor.execute('''
        INSERT INTO policies (policy_id, name, condition_type, condition_value, action, priority, enabled)
        VALUES 
        ('pol-1', 'Reject Critical Risk', 'risk_level', 'CRITICAL', 'REJECT', 1, 1),
        ('pol-2', 'Quarantine High Risk', 'risk_level', 'HIGH', 'QUARANTINE', 2, 1),
        ('pol-3', 'Warn Medium Risk', 'risk_level', 'MEDIUM', 'WARN', 3, 1),
        ('pol-4', 'Auto-Sanitize Everything', 'any', '*', 'AUTO_SANITIZE', 99, 1)
        ''')
    
    # Artifacts Table
    cursor.execute('''
    CREATE TABLE IF NOT EXISTS artifacts (
        artifact_id TEXT PRIMARY KEY,
        scan_id TEXT,
        artifact_type TEXT,
        details TEXT,
        FOREIGN KEY (scan_id) REFERENCES scans(scan_id)
    )
    ''')
    
    conn.commit()
    conn.close()

def generate_evidence_id() -> str:
    """Generates a human-readable Evidence ID (e.g. CDR-EV-2026-000001)."""
    conn = get_connection()
    cursor = conn.cursor()
    
    year = datetime.utcnow().year
    prefix = f"CDR-EV-{year}-"
    
    cursor.execute("SELECT evidence_id FROM scans WHERE evidence_id LIKE ? ORDER BY evidence_id DESC LIMIT 1", (f"{prefix}%",))
    row = cursor.fetchone()
    
    if row:
        last_id = row['evidence_id']
        try:
            last_num = int(last_id.split('-')[-1])
            new_num = last_num + 1
        except:
            new_num = 1
    else:
        new_num = 1
        
    conn.close()
    return f"{prefix}{new_num:06d}"

def log_audit_event(scan_id: str, action: str, evidence_id: str = "", actor: str = "SYSTEM", status: str = "SUCCESS", duration_ms: int = 0, notes: str = ""):
    """Appends an event to the audit log."""
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute('''
    INSERT INTO audit_logs (log_id, scan_id, evidence_id, timestamp, actor, action, status, duration_ms, notes)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    ''', (str(uuid.uuid4()), scan_id, evidence_id, datetime.utcnow().isoformat() + "Z", actor, action, status, duration_ms, notes))
    conn.commit()
    conn.close()

def create_scan_record(scan_id: str, evidence_id: str, original_filename: str, stored_filename: str, original_sha256: str, file_extension: str, mime_type: str = "application/octet-stream", file_size: int = 0, status: str = "QUEUED"):
    """Creates a new scan record."""
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute('''
    INSERT INTO scans (scan_id, evidence_id, original_filename, stored_filename, display_name, file_extension, original_sha256, mime_type, file_size, status, upload_timestamp)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ''', (scan_id, evidence_id, original_filename, stored_filename, original_filename, file_extension, original_sha256, mime_type, file_size, status, datetime.utcnow().isoformat() + "Z"))
    conn.commit()
    conn.close()

def save_extracted_iocs(scan_id: str, iocs: List[Dict[str, str]]):
    """Saves extracted IOCs and maps them to the scan."""
    if not iocs:
        return
        
    conn = get_connection()
    cursor = conn.cursor()
    now_ts = datetime.utcnow().isoformat() + "Z"
    
    for ioc in iocs:
        ioc_type = ioc['type']
        ioc_value = ioc['value']
        
        # Insert or update the IOC table
        cursor.execute("SELECT ioc_id FROM iocs WHERE ioc_value = ?", (ioc_value,))
        row = cursor.fetchone()
        
        if row:
            ioc_id = row['ioc_id']
            cursor.execute("UPDATE iocs SET last_seen = ? WHERE ioc_id = ?", (now_ts, ioc_id))
        else:
            ioc_id = str(uuid.uuid4())
            cursor.execute('''
            INSERT INTO iocs (ioc_id, ioc_type, ioc_value, first_seen, last_seen)
            VALUES (?, ?, ?, ?, ?)
            ''', (ioc_id, ioc_type, ioc_value, now_ts, now_ts))
            
        # Map to the scan
        cursor.execute("SELECT 1 FROM scan_iocs WHERE scan_id = ? AND ioc_id = ?", (scan_id, ioc_id))
        if not cursor.fetchone():
            cursor.execute('''
            INSERT INTO scan_iocs (mapping_id, scan_id, ioc_id)
            VALUES (?, ?, ?)
            ''', (str(uuid.uuid4()), scan_id, ioc_id))
            
    conn.commit()
    conn.close()

def save_yara_matches(scan_id: str, matches: List[Dict[str, Any]]):
    """Saves YARA scan results to the database."""
    if not matches:
        return
        
    conn = get_connection()
    cursor = conn.cursor()
    
    for m in matches:
        tags = ",".join(m.get('tags', []))
        cursor.execute('''
        INSERT INTO yara_matches (match_id, scan_id, rule_name, namespace, severity, tags, description)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        ''', (str(uuid.uuid4()), scan_id, m.get('rule'), m.get('namespace', ''), 
              m.get('meta', {}).get('severity', 'LOW'), tags, m.get('meta', {}).get('description', '')))
              
    conn.commit()
    conn.close()

def update_scan_record(scan_id: str, updates: Dict[str, Any]):
    """Updates an existing scan record with new values (e.g. after processing)."""
    if not updates:
        return
        
    conn = get_connection()
    cursor = conn.cursor()
    
    set_clause = ", ".join([f"{k} = ?" for k in updates.keys()])
    values = list(updates.values())
    values.append(scan_id)
    
    cursor.execute(f"UPDATE scans SET {set_clause} WHERE scan_id = ?", values)
    conn.commit()
    conn.close()

# Initialize the schema on module load
init_db()
