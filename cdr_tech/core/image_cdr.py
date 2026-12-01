import sys
import os
import json
import hashlib
from PIL import Image

def get_hash(path):
    if not os.path.exists(path): return ""
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        h.update(f.read())
    return h.hexdigest()

def process_image(input_path, output_path):
    threats = []
    file_size = os.path.getsize(input_path)
        
    try:
        with Image.open(input_path) as img:
            info = img.info
            if info:
                threats.append({"category": "Metadata", "name": "Metadata Abuse / Hidden EXIF Payloads"})
            img.verify()
    except Exception as e:
        threats.append({"category": "Corrupted Structure", "name": "Malformed Headers / Polyglot Image"})
        return 2, threats
        
    try:
        with Image.open(input_path) as img:
            ext = os.path.splitext(input_path)[1].lower()
            if ext in ['.jpg', '.jpeg']:
                img = img.convert("RGB")
                
            data = list(img.getdata())
            image_without_exif = Image.new(img.mode, img.size)
            image_without_exif.putdata(data)
            
            image_without_exif.save(output_path)
            
            if os.path.exists(output_path):
                new_size = os.path.getsize(output_path)
                if file_size - new_size > 100 * 1024:
                    threats.append({"category": "Suspicious Appended Data", "name": "Large amount of hidden payload data stripped"})
                    
    except Exception as e:
        threats.append({"category": "Corrupted Structure", "name": "Failed to reconstruct image"})
        return 2, threats
        
    return 0, threats

if __name__ == "__main__":
    if len(sys.argv) < 3:
        sys.exit(1)
        
    input_file = sys.argv[1]
    output_file = sys.argv[2]
    
    code, threats = process_image(input_file, output_file)
    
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
