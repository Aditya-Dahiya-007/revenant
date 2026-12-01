import sys
import os
import json
import zipfile
import shutil
import hashlib
import xml.etree.ElementTree as ET

def get_hash(path):
    if not os.path.exists(path): return ""
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        h.update(f.read())
    return h.hexdigest()

def process_docx(input_path, output_path, strip_macros=False, preserve_macros=False):
    is_macro = False
    threats = []
    
    temp_dir = input_path + "_temp"
    os.makedirs(temp_dir, exist_ok=True)
    
    try:
        with zipfile.ZipFile(input_path, 'r') as z:
            z.extractall(temp_dir)
            
        # 1. Macros
        vba_path = os.path.join(temp_dir, 'word', 'vbaProject.bin')
        if os.path.exists(vba_path):
            is_macro = True
            threats.append({"category": "Macro", "name": "Embedded VBA Macro (vbaProject.bin)"})
            
        if is_macro and not strip_macros and not preserve_macros:
            return 2, threats
            
        if strip_macros and os.path.exists(vba_path):
            os.remove(vba_path)
            
        # 2. Embeddings / OLE
        embeddings_dir = os.path.join(temp_dir, 'word', 'embeddings')
        if os.path.exists(embeddings_dir):
            for root, dirs, files in os.walk(embeddings_dir):
                for f in files:
                    threats.append({"category": "Embedded Object", "name": f"OLE/Executable embedding: {f}"})
            shutil.rmtree(embeddings_dir)
            
        # 3. External Relationships
        rels_path = os.path.join(temp_dir, 'word', '_rels', 'document.xml.rels')
        if os.path.exists(rels_path):
            try:
                tree = ET.parse(rels_path)
                root = tree.getroot()
                ns = {'rel': 'http://schemas.openxmlformats.org/package/2006/relationships'}
                ET.register_namespace('', ns['rel'])
                
                for rel in root.findall('rel:Relationship', ns):
                    targetMode = rel.get('TargetMode')
                    target = rel.get('Target')
                    if targetMode == 'External' and target and target.startswith('http'):
                        threats.append({"category": "External Link", "name": f"Suspicious Remote Template/Link: {target}"})
                        root.remove(rel)
                tree.write(rels_path, xml_declaration=True, encoding='UTF-8')
            except Exception as e:
                print(f"Error parsing rels: {e}")
            
        # Rebuild DOCX
        with zipfile.ZipFile(output_path, 'w', zipfile.ZIP_DEFLATED) as z:
            for root, dirs, files in os.walk(temp_dir):
                for file in files:
                    file_path = os.path.join(root, file)
                    arcname = os.path.relpath(file_path, temp_dir)
                    z.write(file_path, arcname)
                    
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)
        
    return 0, threats

if __name__ == "__main__":
    if len(sys.argv) < 3:
        sys.exit(1)
        
    input_file = sys.argv[1]
    output_file = sys.argv[2]
    
    strip_macros = '--strip-macros' in sys.argv
    preserve_macros = '--preserve-macros' in sys.argv
    
    code, threats = process_docx(input_file, output_file, strip_macros, preserve_macros)
    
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
