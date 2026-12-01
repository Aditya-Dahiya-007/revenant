import sys
import os
import json
import re
import hashlib

def get_hash(path):
    if not os.path.exists(path): return ""
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        h.update(f.read())
    return h.hexdigest()

def process_text(input_path, output_path):
    threats = []
    
    with open(input_path, 'r', encoding='utf-8', errors='ignore') as f:
        lines = f.readlines()
        
    sanitized_lines = []
    malicious_indicator_count = 0
    
    powershell_pattern = re.compile(r'(?i)(powershell|invoke-expression|cmd\.exe|wget|curl)')
    base64_pattern = re.compile(r'(?:[A-Za-z0-9+/]{4}){15,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?')
    js_vbs_pattern = re.compile(r'(?i)(<script|eval\(|WScript\.Shell|ActiveXObject)')
    
    for line in lines:
        is_malicious = False
        
        if powershell_pattern.search(line):
            threats.append({"category": "Scripting", "name": "PowerShell/Shell Command Detected"})
            is_malicious = True
            
        if base64_pattern.search(line):
            threats.append({"category": "Encoded Payload", "name": "Long Base64 String Detected"})
            is_malicious = True
            
        if js_vbs_pattern.search(line):
            threats.append({"category": "Scripting", "name": "JavaScript/VBScript Detected"})
            is_malicious = True
            
        if is_malicious:
            sanitized_lines.append("[REDACTED]\n")
            malicious_indicator_count += 1
        else:
            sanitized_lines.append(line)
            
    total_lines = len(lines)
    is_excessive = (malicious_indicator_count > 10) or (total_lines > 0 and malicious_indicator_count / total_lines > 0.5)
    
    if is_excessive:
        return 2, threats
        
    with open(output_path, 'w', encoding='utf-8') as f:
        f.writelines(sanitized_lines)
        
    return 0, threats

if __name__ == "__main__":
    if len(sys.argv) < 3:
        sys.exit(1)
        
    input_file = sys.argv[1]
    output_file = sys.argv[2]
    
    code, threats = process_text(input_file, output_file)
    
    report = {
        "input_file": {
            "path": input_file,
            "name": os.path.basename(input_file),
            "size_bytes": os.path.getsize(input_file) if os.path.exists(input_file) else 0,
            "sha256": get_hash(input_file)
        },
        "threats": threats,
        "output_file": {
            "path": output_file,
            "sha256": get_hash(output_file),
            "validation_passed": os.path.exists(output_file)
        }
    }
    
    os.makedirs("reports", exist_ok=True)
    report_name = os.path.splitext(os.path.basename(input_file))[0] + "_cdr_report.json"
    with open(os.path.join("reports", report_name), "w") as f:
        json.dump(report, f, indent=4)
        
    sys.exit(code)
