import sys
import os
import json
import subprocess
import datetime
import shutil
from flask import Flask, render_template, request, redirect, url_for, send_from_directory, jsonify
import uuid

# Core module import for common utilities
from core.threat_intel import query_threat_intel, map_threat_to_mitre
from core.ai_analyzer import ThreatAnalysisEngine
from core.database import create_scan_record, update_scan_record, log_audit_event, generate_evidence_id, save_extracted_iocs, save_yara_matches, get_connection
from core.ioc_extractor import IOCExtractor
from core.yara_scanner import YaraScanner
from core.detection_engine import DetectionEngine
from core.policy_engine import PolicyEngine
from core.api_routes import api_bp

yara_scanner = YaraScanner()
from core.config import Config
from core.common import get_magic_mime, compute_sha256, extract_strings_from_file
import time


app = Flask(__name__)
app.register_blueprint(api_bp)

@app.template_filter('basename')
def basename_filter(path):
    return os.path.basename(path)

@app.template_filter('ext')
def ext_filter(path):
    return os.path.splitext(path)[1].upper().replace('.', '')
app.config.from_object(Config)  # 50 MB (Requirement 3)

# Ensure directories exist
for folder in [app.config['UPLOAD_FOLDER'], app.config['OUTPUT_FOLDER'], 
               app.config['QUARANTINE_FOLDER'], app.config['REPORT_FOLDER']]:
    os.makedirs(folder, exist_ok=True)

ENGINE_MAP = {
    '.pdf': 'core/pdf_cdr.py',
    '.xlsx': 'core/xlsx_cdr.py',
    '.xlsm': 'core/xlsx_cdr.py',
    '.zip': 'core/zip_cdr.py',
    '.docx': 'core/docx_cdr.py',
    '.txt': 'core/text_cdr.py',
    '.jpg': 'core/image_cdr.py',
    '.jpeg': 'core/image_cdr.py',
    '.png': 'core/image_cdr.py',
    '.gif': 'core/image_cdr.py'
}

def enrich_report_data(report_data, file_type, orig_hash, extracted_iocs=None, yara_matches=None, scan_id=None):
    """Enriches the report data with MITRE mappings, AI analysis, and Threat Intel."""
    threats = report_data.get("threats", [])
    mitre_tactics = []
    
    if extracted_iocs:
        threats.append({
            "name": "Suspicious Indicators (IOCs)",
            "category": "Metadata",
            "severity": "MEDIUM",
            "description": f"Found {len(extracted_iocs)} suspicious network indicator(s) embedded in the file."
        })
    
    # Pre-inject Threat Intel and YARA into the 'threats' list so the AI Analyzer and Detection Engine see them!
    intel = query_threat_intel(orig_hash)
    if intel and intel.get("hit"):
        threats.append({
            "name": "Threat Intelligence DB Match",
            "category": "External Link", # Forces HIGH/CRITICAL in AI Engine
            "severity": intel.get("risk_level", "HIGH"),
            "description": f"Known Malware Family: {intel.get('campaign', 'Unknown')}"
        })
        
    if yara_matches:
        for m in yara_matches:
            threats.append({
                "name": m.get("rule", "YARA Match"),
                "category": "Executable", # Forces HIGH/CRITICAL in AI Engine
                "severity": m.get("meta", {}).get("severity", "HIGH").upper(),
                "description": m.get("meta", {}).get("description", "YARA Rule Match")
            })
    
    # Ensure no duplicates if we appended multiple times in different loops
    seen_threats = set()
    unique_threats = []
    for t in threats:
        key = f"{t.get('name')}-{t.get('severity')}"
        if key not in seen_threats:
            seen_threats.add(key)
            unique_threats.append(t)
    threats = unique_threats
    report_data["threats"] = threats

    for t in threats:
        t_mitre = map_threat_to_mitre(t.get("category", ""), t.get("name", ""))
        t["mitre_tactic"] = t_mitre
        mitre_tactics.append(t_mitre)
        
    ai_insights = ThreatAnalysisEngine.analyze_payload(threats, file_type)
    
    report_data["ai_insights"] = ai_insights
    report_data["threat_intel"] = intel
    
    # Overwrite risk level with AI context
    if "threat_summary" not in report_data:
        report_data["threat_summary"] = {}
    report_data["threat_summary"]["risk_level"] = ai_insights["ai_risk_level"]
    # Version metadata
    if "report_metadata" not in report_data:
        report_data["report_metadata"] = {}
        
    report_data["report_metadata"].update({
        "schema_version": Config.SCHEMA_VERSION,
        "engine_version": Config.ENGINE_VERSION,
        "pipeline_version": Config.PIPELINE_VERSION,
        "mode": Config.MODE,
        "platform": Config.PLATFORM_NAME,
        "report_format": Config.REPORT_FORMAT,
        "generated_at": datetime.datetime.utcnow().isoformat() + "Z"
    })
    
    if extracted_iocs:
        report_data["iocs"] = extracted_iocs
        
    if extracted_iocs:
        report_data["iocs"] = extracted_iocs
        
    if yara_matches:
        report_data["yara_matches"] = yara_matches
        
    if scan_id:
        correlation = DetectionEngine.correlate_iocs(extracted_iocs or [], scan_id)
        report_data["correlation"] = correlation
        
        # Override risk level with the dedicated DetectionEngine logic if possible
        overall_risk = DetectionEngine.aggregate_threats(threats, yara_matches or [], correlation)
        risk_levels = {"SAFE": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
        if intel and intel.get("hit"):
            intel_risk = intel.get("risk_level", "HIGH")
            if risk_levels.get(intel_risk, 0) > risk_levels.get(overall_risk, 0):
                overall_risk = intel_risk
        # Use the highest between AI and Detection Engine
        ai_risk = report_data["threat_summary"]["risk_level"]
        if risk_levels.get(overall_risk, 0) > risk_levels.get(ai_risk, 0):
            report_data["threat_summary"]["risk_level"] = overall_risk
    
    return report_data, mitre_tactics, ai_insights, intel

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/scan', methods=['POST'])
def scan():
    scan_start_time = time.time()
    if 'file' not in request.files:
        return redirect(url_for('index'))
    file = request.files['file']
    if not file or file.filename == '':
        return redirect(url_for('index'))
        
    ext = os.path.splitext(file.filename)[1].lower()
    if ext not in ENGINE_MAP:
        return render_template('error.html', message="Unsupported file format uploaded.")
        
    # Generate UUIDs for tracking
    scan_id = str(uuid.uuid4())
    evidence_id = generate_evidence_id()
    
    input_path = os.path.join(app.config['UPLOAD_FOLDER'], f"{scan_id}_{file.filename}")
    output_path = os.path.join(app.config['OUTPUT_FOLDER'], f"clean_{scan_id}_{file.filename}")
    file.save(input_path)
    
    upload_time_ms = int((time.time() - scan_start_time) * 1000)
    orig_hash = compute_sha256(input_path)
    
    create_scan_record(scan_id, evidence_id, file.filename, f"{scan_id}_{file.filename}", orig_hash, ext, file.content_type, os.path.getsize(input_path))
    
    # -------------------------------------------------------------
    # 1. FAST-FAIL PIPELINE (IOC -> YARA -> DETECT -> POLICY BLOCK)
    # -------------------------------------------------------------
    
    # IOC Extraction
    ioc_start = time.time()
    raw_strings = extract_strings_from_file(input_path)
    extracted_iocs = IOCExtractor.extract_all(raw_strings)
    save_extracted_iocs(scan_id, extracted_iocs)
    ioc_time_ms = int((time.time() - ioc_start) * 1000)
    log_audit_event(scan_id, "IOC_EXTRACTION", evidence_id, "SYSTEM", "SUCCESS", ioc_time_ms, f"Found {len(extracted_iocs)} IOCs")
    
    # YARA Scanning
    yara_start = time.time()
    y_matches = yara_scanner.scan_file(input_path)
    save_yara_matches(scan_id, y_matches)
    yara_time_ms = int((time.time() - yara_start) * 1000)
    log_audit_event(scan_id, "YARA_SCAN", evidence_id, "SYSTEM", "SUCCESS", yara_time_ms, f"Found {len(y_matches)} YARA matches")
    
    # Preliminary Risk Assessment (Without Static/CDR yet)
    correlation_data = DetectionEngine.correlate_iocs(extracted_iocs, scan_id)
    preliminary_risk = DetectionEngine.aggregate_threats([], y_matches or [], correlation_data)
    
    # Treat Intel hits
    intel = query_threat_intel(orig_hash)
    risk_levels = {"SAFE": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
    if intel and intel.get("hit"):
        intel_risk = intel.get("risk_level", "HIGH")
        if risk_levels.get(intel_risk, 0) > risk_levels.get(preliminary_risk, 0):
            preliminary_risk = intel_risk
            
    # Policy Enforcement (Fast-Fail)
    preliminary_policy_action = PolicyEngine.evaluate(preliminary_risk, ext, y_matches, correlation_data)
    
    if preliminary_policy_action == "REJECT":
        log_audit_event(scan_id, "POLICY_ENFORCEMENT", evidence_id, "SYSTEM", "BLOCKED", 0, "File rejected by policy on ingress.")
        update_scan_record(scan_id, {"status": "FAILED", "risk_level": preliminary_risk})
        
        # Build a dummy report to render results.html
        report_data = {
            "input_file": {
                "path": file.filename,
                "size_bytes": os.path.getsize(input_path),
                "format": ext.upper().replace('.', ''),
                "sha256": orig_hash
            },
            "threat_summary": {
                "risk_level": preliminary_risk,
                "total_threats": len(y_matches) + len(extracted_iocs),
                "risk_score": 100
            },
            "threats": [],
            "policy_action": "REJECT",
            "report_metadata": {
                "scan_id": scan_id,
                "evidence_id": evidence_id
            },
            "output_file": {
                "status": "Blocked",
                "reason": "Fast-fail policy enforcement on ingress."
            }
        }
        
        for m in y_matches:
            report_data["threats"].append({
                "name": m.get("rule"),
                "severity": m.get("meta", {}).get("severity", "HIGH").upper(),
                "type": "YARA Match",
                "description": m.get("meta", {}).get("description", "YARA Rule Match")
            })
            
        report_data, mitre_tactics, ai_insights, intel = enrich_report_data(report_data, ext, orig_hash, extracted_iocs, y_matches, scan_id)
        if intel and intel.get("hit"):
            report_data["threat_intelligence"] = intel
            intel_risk = intel.get("risk_level", "HIGH")
            overall_risk = report_data["threat_summary"]["risk_level"]
            if risk_levels.get(intel_risk, 0) > risk_levels.get(overall_risk, 0):
                report_data["threat_summary"]["risk_level"] = intel_risk
                
        
        return render_template('results.html', report=report_data, orig_hash=orig_hash)
    
    # -------------------------------------------------------------
    # 2. CDR RECONSTRUCTION (Expensive Operations)
    # -------------------------------------------------------------
    engine = ENGINE_MAP[ext]
    static_start_time = time.time()
    
    if ext in ['.xlsx', '.xlsm', '.docx', '.docm']:
        # Quarantine logic handling for office files if CDR returns 2
        result = subprocess.run([sys.executable, engine, input_path, output_path], capture_output=True, text=True)

        if result.returncode == 2:
            # Need to invoke quarantine
            quarantine_path = os.path.join(app.config['QUARANTINE_FOLDER'], f"{scan_id}_{file.filename}")
            shutil.copy2(input_path, quarantine_path)
            
            report_name = f"{os.path.splitext(f'{scan_id}_{file.filename}')[0]}_cdr_report.json"
            report_path = os.path.join(app.config['REPORT_FOLDER'], report_name)
            
            if not os.path.exists(report_path):
                return render_template('error.html', message="Quarantine trigger failed: Missing report.")
                
            with open(report_path, 'r') as f:
                report_data = json.load(f)
                
            report_data, mitre_tactics, ai_insights, _ = enrich_report_data(report_data, ext, orig_hash, extracted_iocs, y_matches, scan_id)
            if intel and intel.get("hit"):
                report_data["threat_intelligence"] = intel
                intel_risk = intel.get("risk_level", "HIGH")
                overall_risk = report_data["threat_summary"]["risk_level"]
                if risk_levels.get(intel_risk, 0) > risk_levels.get(overall_risk, 0):
                    report_data["threat_summary"]["risk_level"] = intel_risk
                    
            
            update_scan_record(scan_id, {
                "risk_level": report_data["threat_summary"]["risk_level"],
                "processing_timestamp": datetime.datetime.now(datetime.UTC).isoformat()
            })
            
            q_info_path = os.path.join(app.config['QUARANTINE_FOLDER'], f"{scan_id}.info")
            with open(q_info_path, 'w') as qf:
                json.dump({
                    "scan_id": scan_id,
                    "filename": file.filename,
                    "sha256": orig_hash,
                    "file_type": ext.upper().replace('.', ''),
                    "report_data": report_data
                }, qf)
                
            return redirect(url_for('quarantine_page', scan_id=scan_id))
    else:
        result = subprocess.run([sys.executable, engine, input_path, output_path], capture_output=True, text=True)

        
    static_time_ms = int((time.time() - static_start_time) * 1000)
    log_audit_event(scan_id, "CDR", evidence_id, "SYSTEM", "SUCCESS", static_time_ms, "Reconstruction complete.")
    
    # -------------------------------------------------------------
    # 3. MERGE & FINAL DECISION
    # -------------------------------------------------------------
    report_name = f"report_{scan_id}.json"
    report_path = os.path.join(app.config['REPORT_FOLDER'], report_name)
    
    if not os.path.exists(report_path):
        fallback_name = f"{os.path.splitext(f'{scan_id}_{file.filename}')[0]}_cdr_report.json"
        fallback_path = os.path.join(app.config['REPORT_FOLDER'], fallback_name)
        if os.path.exists(fallback_path):
            shutil.move(fallback_path, report_path)
            
    if not os.path.exists(report_path):
        return render_template('error.html', message="CDR processing engine failed to generate threat reports.")
        
    with open(report_path, 'r') as f:
        report_data = json.load(f)
        
    report_data["report_metadata"] = {
        "scan_id": scan_id,
        "evidence_id": evidence_id
    }
    
    report_data, mitre_tactics, ai_insights, _ = enrich_report_data(report_data, ext, orig_hash, extracted_iocs, y_matches, scan_id)
    if intel and intel.get("hit"):
        report_data["threat_intelligence"] = intel
        intel_risk = intel.get("risk_level", "HIGH")
        overall_risk = report_data["threat_summary"]["risk_level"]
        if risk_levels.get(intel_risk, 0) > risk_levels.get(overall_risk, 0):
            report_data["threat_summary"]["risk_level"] = intel_risk
            
    final_risk_level = report_data["threat_summary"]["risk_level"]
    correlation_data = report_data.get("correlation", {})
    policy_action = PolicyEngine.evaluate(final_risk_level, ext, y_matches, correlation_data)
    report_data["policy_action"] = policy_action
    
    # It might have been allowed early, but CDR found a static threat (e.g. macro), so we quarantine now!
    if policy_action == "QUARANTINE":
        report_data["output_file"] = {"status": "Quarantined", "reason": "Policy enforced quarantine."}
        with open(report_path, 'w') as f:
            json.dump(report_data, f, indent=4)
        update_scan_record(scan_id, {"status": "QUARANTINED", "risk_level": final_risk_level})
        
        q_info_path = os.path.join(app.config['QUARANTINE_FOLDER'], f"{scan_id}.info")
        with open(q_info_path, 'w') as qf:
            json.dump({
                "scan_id": scan_id,
                "filename": file.filename,
                "sha256": orig_hash,
                "file_type": ext.upper().replace('.', ''),
                "report_data": report_data
            }, qf)
        return redirect(url_for('quarantine_page', scan_id=scan_id))
        
    # Allowed
    with open(report_path, 'w') as f:
        json.dump(report_data, f, indent=4)
        
    has_threats = len(report_data.get("threats", [])) > 0
    
    val_status = "PASS" if report_data.get("output_file", {}).get("validation_passed") else "FAIL"
    sanitized_hash = report_data.get("output_file", {}).get("sha256")
    
    update_scan_record(scan_id, {
        "risk_level": final_risk_level,
        "sanitized_sha256": sanitized_hash,
        "integrity_status": val_status,
        "processing_timestamp": datetime.datetime.now(datetime.UTC).isoformat(),
        "status": "COMPLETE",
        "upload_time_ms": upload_time_ms,
        "static_analysis_time_ms": static_time_ms,
        "ioc_time_ms": ioc_time_ms,
        "yara_time_ms": yara_time_ms,
        "total_scan_time_ms": int((time.time() - scan_start_time) * 1000)
    })
    
    return render_template('results.html', report=report_data, orig_hash=orig_hash)

@app.route('/quarantine/<scan_id>')
def quarantine_page(scan_id):
    q_info_path = os.path.join(app.config['QUARANTINE_FOLDER'], f"{scan_id}.info")
    if not os.path.exists(q_info_path):
        return redirect(url_for('index'))
    with open(q_info_path, 'r') as f:
        meta = json.load(f)
    return render_template('quarantine.html', meta=meta)

@app.route('/quarantine_override', methods=['POST'])
def quarantine_override():
    scan_id = request.form.get('scan_id')
    filename = request.form.get('filename')
    action = request.form.get('action') # 'preserve' or 'remove'
    
    q_info_path = os.path.join(app.config['QUARANTINE_FOLDER'], f"{scan_id}.info")
    if not os.path.exists(q_info_path):
        return redirect(url_for('index'))
        
    with open(q_info_path, 'r') as f:
        q_meta = json.load(f)
        
    input_path = os.path.join(app.config['UPLOAD_FOLDER'], f"{scan_id}_{filename}")
    output_path = os.path.join(app.config['OUTPUT_FOLDER'], f"clean_{scan_id}_{filename}")
    
    engine = ENGINE_MAP[os.path.splitext(filename)[1].lower()]
    
    if action == "preserve":
        subprocess.run([sys.executable, engine, input_path, output_path, '--preserve-macros'])
        action_text = "Preserved Macro"
    else:
        subprocess.run([sys.executable, engine, input_path, output_path, '--strip-macros'])
        action_text = "Remove Macro"
        
    log_audit_event(scan_id, "QUARANTINE_OVERRIDE", "", "ANALYST", "SUCCESS", 0, f"Analyst action: {action_text}")
        
    report_name = f"report_{scan_id}.json"
    report_path = os.path.join(app.config['REPORT_FOLDER'], report_name)
    
    if not os.path.exists(report_path):
        fallback_name = f"{os.path.splitext(f'{scan_id}_{filename}')[0]}_cdr_report.json"
        fallback_path = os.path.join(app.config['REPORT_FOLDER'], fallback_name)
        if os.path.exists(fallback_path):
            shutil.move(fallback_path, report_path)
    
    with open(report_path, 'r') as f:
        report_data = json.load(f)
        
    report_data, mitre_tactics, ai_insights, intel = enrich_report_data(report_data, os.path.splitext(filename)[1].lower(), q_meta["sha256"], [], [], scan_id)
    
    with open(report_path, 'w') as f:
        json.dump(report_data, f, indent=4)
        
    if action == "preserve":
        report_data["user_override"] = "User Approved / Not Fully Sanitized"
        
    risk_level = report_data.get("threat_summary", {}).get("risk_level", "SAFE")
    
    os.remove(q_info_path)
    try:
        os.remove(os.path.join(app.config['QUARANTINE_FOLDER'], f"{scan_id}_{filename}"))
    except Exception:
        pass
        
    val_status = "PASS" if report_data.get("output_file", {}).get("validation_passed") else "FAIL"
    report_data["integrity_status"] = val_status
    
    sanitized_hash = report_data.get("output_file", {}).get("sha256")
    update_scan_record(scan_id, {
        "risk_level": risk_level,
        "sanitized_sha256": sanitized_hash,
        "integrity_status": val_status,
        "processing_timestamp": datetime.datetime.now(datetime.UTC).isoformat(),
        "status": "COMPLETE",
        "total_scan_time_ms": 0
    })
    
    return render_template('results.html', report=report_data, orig_hash=q_meta["sha256"])

@app.route('/dashboard')
def dashboard():
    conn = get_connection()
    cursor = conn.cursor()
    
    stats = {
        "total_scanned": 0,
        "clean_files": 0,
        "quarantined_files": 0,
        "pdf_processed": 0,
        "excel_processed": 0,
        "zip_processed": 0,
        "docx_processed": 0,
        "text_processed": 0,
        "image_processed": 0,
        "total_threats_detected": 0,
        "total_iocs_extracted": 0,
        "total_yara_hits": 0,
        "critical_threats": 0,
        "high_threats": 0,
        "medium_threats": 0,
        "low_threats": 0,
        "mitre_tactics": {}
    }
    
    cursor.execute("SELECT COUNT(*) FROM scans")
    stats["total_scanned"] = cursor.fetchone()[0]
    
    cursor.execute("SELECT COUNT(*) FROM scans WHERE status IN ('QUARANTINED', 'FAILED') OR risk_level IN ('HIGH', 'CRITICAL')")
    stats["quarantined_files"] = cursor.fetchone()[0]
    
    cursor.execute("SELECT COUNT(*) FROM scans WHERE risk_level = 'SAFE'")
    stats["clean_files"] = cursor.fetchone()[0]
    
    cursor.execute("SELECT risk_level, COUNT(*) FROM scans GROUP BY risk_level")
    for row in cursor.fetchall():
        lvl = (row[0] or '').upper()
        count = row[1]
        if lvl == 'CRITICAL':
            stats["critical_threats"] = count
        elif lvl == 'HIGH':
            stats["high_threats"] = count
        elif lvl == 'MEDIUM':
            stats["medium_threats"] = count
        elif lvl == 'LOW':
            stats["low_threats"] = count
    
    cursor.execute("SELECT file_extension, COUNT(*) FROM scans GROUP BY file_extension")
    for row in cursor.fetchall():
        ext = (row[0] or '').lower()
        count = row[1]
        if ext == '.pdf':
            stats["pdf_processed"] += count
        elif ext in ['.xlsx', '.xlsm']:
            stats["excel_processed"] += count
        elif ext == '.zip':
            stats["zip_processed"] += count
        elif ext == '.docx':
            stats["docx_processed"] += count
        elif ext == '.txt':
            stats["text_processed"] += count
        elif ext in ['.jpg', '.jpeg', '.png', '.gif']:
            stats["image_processed"] += count
            
    cursor.execute("SELECT COUNT(*) FROM yara_matches")
    stats["total_yara_hits"] = cursor.fetchone()[0]
    cursor.execute("SELECT COUNT(*) FROM iocs")
    stats["total_iocs_extracted"] = cursor.fetchone()[0]
    stats["total_threats_detected"] = stats["total_yara_hits"] + stats["total_iocs_extracted"]
    
    # Calculate MITRE tactics from yara_matches
    cursor.execute("SELECT rule_name, description FROM yara_matches")
    from core.threat_intel import map_threat_to_mitre
    for row in cursor.fetchall():
        rule_name = row[0]
        desc = row[1] if row[1] else ''
        
        mitre_id = map_threat_to_mitre(desc, rule_name)
        if mitre_id not in stats["mitre_tactics"]:
            stats["mitre_tactics"][mitre_id] = 0
        stats["mitre_tactics"][mitre_id] += 1
    
    cursor.execute("SELECT scan_id, original_filename, file_extension, upload_time_ms, risk_level, status FROM scans ORDER BY upload_time_ms DESC NULLS LAST LIMIT 10")
    raw_recent = cursor.fetchall()
    conn.close()
    
    recent_scans = []
    for r in raw_recent:
        try:
            ts = datetime.datetime.fromtimestamp((r['upload_time_ms'] or 0)/1000.0).strftime('%Y-%m-%d %H:%M:%S')
        except:
            ts = "Unknown"
        recent_scans.append({
            "timestamp": ts,
            "file": r['original_filename'],
            "file_type": (r['file_extension'] or '').replace('.', '').upper(),
            "risk_level": r['risk_level'] if r['risk_level'] else "UNKNOWN"
        })
            
    return render_template('dashboard.html', stats=stats, recent_scans=recent_scans)

@app.route('/vault')
def vault():
    conn = get_connection()
    cursor = conn.cursor()
    
    # Handle severity filtering
    severity_filter = request.args.get('severity', '')
    if severity_filter in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']:
        cursor.execute("SELECT * FROM scans WHERE risk_level = ? ORDER BY upload_time_ms DESC NULLS LAST", (severity_filter,))
    else:
        cursor.execute("SELECT * FROM scans WHERE risk_level != 'SAFE' ORDER BY upload_time_ms DESC NULLS LAST")
        
    vault_scans = [dict(r) for r in cursor.fetchall()]
    conn.close()
    
    vault_data = []
    for s in vault_scans:
        report_path = os.path.join(app.config['REPORT_FOLDER'], f"report_{s['scan_id']}.json")
        threats = []
        ai_summary = ""
        intel = None
        user_decision = s.get('status', 'UNKNOWN')
        if os.path.exists(report_path):
            try:
                with open(report_path, 'r') as f:
                    rep = json.load(f)
                    threats = [t.get('name') for t in rep.get('threats', [])]
                    ai_summary = rep.get('ai_insights', {}).get('ai_summary', '')
                    intel = rep.get('threat_intelligence', None)
                    if not user_decision or user_decision == 'COMPLETE':
                        user_decision = rep.get('policy_action', s.get('status', 'UNKNOWN'))
            except:
                pass
                
        if intel and isinstance(intel, dict) and not 'hit' in intel:
            intel['hit'] = True
            
        try:
            ts = datetime.datetime.fromtimestamp((s['upload_time_ms'] or 0)/1000.0).strftime('%Y-%m-%dT%H:%M:%S')
        except:
            ts = "Unknown"
            
        ext_str = s['file_extension'] if s['file_extension'] else ""
        
        vault_data.append({
            "timestamp": ts,
            "filename": s['original_filename'],
            "file_type": ext_str.replace('.', '').upper(),
            "sha256": s['original_sha256'] if s['original_sha256'] else "",
            "severity": s['risk_level'],
            "threats": threats,
            "threat_intel": intel,
            "ai_summary": ai_summary,
            "user_decision": user_decision
        })
        
    return render_template('vault.html', vault=vault_data)

@app.route('/download/<filename>')
def download_file(filename):
    return send_from_directory(app.config['OUTPUT_FOLDER'], filename, as_attachment=True)

if __name__ == '__main__':
    os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)
    os.makedirs(app.config['OUTPUT_FOLDER'], exist_ok=True)
    os.makedirs(app.config['REPORT_FOLDER'], exist_ok=True)
    os.makedirs(app.config['QUARANTINE_FOLDER'], exist_ok=True)
    
    app.run(debug=True, port=5001)
