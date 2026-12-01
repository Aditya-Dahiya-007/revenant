import sys
import os
import json
import zipfile
import shutil
import hashlib

def get_hash(path):
    if not os.path.exists(path): return ""
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        h.update(f.read())
    return h.hexdigest()

def process_zip(input_path, output_path):
    threats = []
    
    if not zipfile.is_zipfile(input_path):
        threats.append({"category": "Invalid Format", "name": "Not a valid ZIP file"})
        return 2, threats
        
    temp_dir = input_path + "_temp"
    os.makedirs(temp_dir, exist_ok=True)
    
    try:
        with zipfile.ZipFile(input_path, 'r') as z:
            # Check for password protection
            for info in z.infolist():
                if info.flag_bits & 0x1:
                    threats.append({"category": "Encryption", "name": "Password Protected Archive"})
                    return 2, threats
                
                # Check for nested archives and zip bombs (compression ratio)
                if info.file_size > 0 and info.compress_size > 0:
                    ratio = info.file_size / info.compress_size
                    if ratio > 100 or info.file_size > 100 * 1024 * 1024:
                        threats.append({"category": "Compression", "name": f"Zip Bomb Detected (Ratio: {ratio:.1f})"})
                        return 2, threats
                        
                # Check for executables/scripts
                ext = os.path.splitext(info.filename)[1].lower()
                if ext in ['.exe', '.bat', '.ps1', '.js', '.vbs', '.zip']:
                    if ext == '.zip':
                        threats.append({"category": "Nested Archive", "name": f"Nested Archive Detected: {info.filename}"})
                    else:
                        threats.append({"category": "Executable", "name": f"Executable/Script Blocked: {info.filename}"})
                
            # Extract only safe files
            z.extractall(temp_dir)
            
            # Rebuild clean ZIP
            with zipfile.ZipFile(output_path, 'w', zipfile.ZIP_DEFLATED) as zout:
                for root, dirs, files in os.walk(temp_dir):
                    for file in files:
                        ext = os.path.splitext(file)[1].lower()
                        if ext not in ['.exe', '.bat', '.ps1', '.js', '.vbs', '.zip']:
                            file_path = os.path.join(root, file)
                            arcname = os.path.relpath(file_path, temp_dir)
                            zout.write(file_path, arcname)
                            
    except zipfile.BadZipFile:
        threats.append({"category": "Corrupted Structure", "name": "Bad Zip File"})
        return 2, threats
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)
        
    return 0, threats

if __name__ == "__main__":
    if len(sys.argv) < 3:
        sys.exit(1)
        
    input_file = sys.argv[1]
    output_file = sys.argv[2]
    
    code, threats = process_zip(input_file, output_file)
    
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
