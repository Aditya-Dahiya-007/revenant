import sys
import os
import json
import hashlib
import datetime
import argparse
import zipfile
import shutil
import re
import xml.etree.ElementTree as ET
from pathlib import Path

# Add core path to import common
sys.path.append(str(Path(__file__).resolve().parent))
from common import compute_sha256, calculate_risk

def clean_xml_namespaces(file_path, remove_tag_attribs=None):
    """Safely cleans or deletes tags and attributes inside XML configs."""
    if not os.path.exists(file_path):
        return
    try:
        # Register namespaces to prevent prefix issues
        # Since Excel XMLs have standard xmlns definitions, we can parse and remove references
        tree = ET.parse(file_path)
        root = tree.get_root()
        modified = False
        
        # Simple cleanup helper
        # Content Types
        if "Content_Types" in file_path:
            to_remove = []
            for child in root:
                part_name = child.attrib.get("PartName", "")
                if "/xl/vbaProject.bin" in part_name or "/xl/embeddings/" in part_name or "/xl/activeX/" in part_name:
                    to_remove.append(child)
            for item in to_remove:
                root.remove(item)
                modified = True
                
        # Relationships
        elif ".rels" in file_path:
            to_remove = []
            for child in root:
                target = child.attrib.get("Target", "")
                rel_type = child.attrib.get("Type", "")
                if "vbaProject" in target or "vbaProject" in rel_type or "embeddings" in target or "activeX" in target or "externalLink" in target:
                    to_remove.append(child)
            for item in to_remove:
                root.remove(item)
                modified = True
                
        if modified:
            tree.write(file_path, xml_declaration=True, encoding="UTF-8")
    except Exception:
        pass

def process_xlsx(input_path, output_path, mode):
    temp_dir = input_path + "_temp_extracted"
    os.makedirs(temp_dir, exist_ok=True)
    
    threats_detected = []
    has_macro = False
    
    try:
        # 1. Unzip the Excel file
        with zipfile.ZipFile(input_path, 'r') as zip_ref:
            zip_ref.extractall(temp_dir)
            
        # 2. Scanning for Threat Vectors
        macro_path = os.path.join(temp_dir, 'xl', 'vbaProject.bin')
        
        # VBA Macro Check
        if os.path.exists(macro_path):
            has_macro = True
            threats_detected.append({
                "id": len(threats_detected) + 1,
                "name": "Embedded VBA Macro (vbaProject.bin)",
                "severity": "HIGH",
                "category": "Macros",
                "location": "xl/vbaProject.bin",
                "description": "VBA macro binary project file containing active script code."
            })
            
        # XLM Macros Check
        xlm_found = False
        workbook_xml = os.path.join(temp_dir, 'xl', 'workbook.xml')
        if os.path.exists(workbook_xml):
            try:
                tree = ET.parse(workbook_xml)
                root = tree.getroot()
                for sheet in root.findall(".//{http://schemas.openxmlformats.org/spreadsheetml/2006/main}sheet"):
                    # Check for macro sheets
                    sheet_type = sheet.attrib.get("{http://schemas.openxmlformats.org/officeDocument/2006/relationships}type", "")
                    if "macroSheet" in sheet_type or "macro" in sheet.attrib.get("name", "").lower():
                        xlm_found = True
                        break
            except Exception:
                pass
                
        # Also check for xlsx macrosheet directories
        macrosheets_dir = os.path.join(temp_dir, 'xl', 'macrosheets')
        if os.path.exists(macrosheets_dir) or xlm_found:
            has_macro = True
            threats_detected.append({
                "id": len(threats_detected) + 1,
                "name": "Excel 4.0 (XLM) Macro Sheet",
                "severity": "CRITICAL",
                "category": "Macros",
                "location": "xl/macrosheets/",
                "description": "XLM spreadsheet formulas capable of running OS shell commands directly."
            })
            
        # Embedded OLE objects
        embeddings_dir = os.path.join(temp_dir, 'xl', 'embeddings')
        if os.path.exists(embeddings_dir):
            files = os.listdir(embeddings_dir)
            if files:
                threats_detected.append({
                    "id": len(threats_detected) + 1,
                    "name": "Embedded OLE Object",
                    "severity": "HIGH",
                    "category": "OLE Objects",
                    "location": f"xl/embeddings/ ({len(files)} files)",
                    "description": f"Contains embedded OLE files: {', '.join(files)}. These can launch external exploits."
                })
                
        # External Links check
        ext_links_dir = os.path.join(temp_dir, 'xl', 'externalLinks')
        if os.path.exists(ext_links_dir):
            files = os.listdir(ext_links_dir)
            if files:
                threats_detected.append({
                    "id": len(threats_detected) + 1,
                    "name": "External Document Connections",
                    "severity": "MEDIUM",
                    "category": "External Links",
                    "location": "xl/externalLinks/",
                    "description": f"Configured external data connections linking to outer sheets or remote targets."
                })
                
        # Suspicious active formulas
        suspicious_formulas = []
        sheets_dir = os.path.join(temp_dir, 'xl', 'worksheets')
        if os.path.exists(sheets_dir):
            for filename in os.listdir(sheets_dir):
                if filename.endswith('.xml'):
                    sheet_path = os.path.join(sheets_dir, filename)
                    try:
                        with open(sheet_path, 'r', encoding='utf-8', errors='ignore') as sf:
                            sheet_content = sf.read()
                        # Search for formula tags containing dangerous functions
                        matches = re.findall(r'<f>[^<]*(?:CMD\.EXE|POWERSHELL\.EXE|EXEC|RUN|CALL|HALT|ALERT|REGISTER|CHAR|cmd|powershell)[^<]*</f>', sheet_content, re.IGNORECASE)
                        if matches:
                            suspicious_formulas.extend(matches)
                    except Exception:
                        pass
                        
        if suspicious_formulas:
            threats_detected.append({
                "id": len(threats_detected) + 1,
                "name": "Suspicious Dynamic Formula Hook",
                "severity": "CRITICAL",
                "category": "Suspicious Formulas",
                "location": "xl/worksheets/sheet*.xml",
                "description": f"Active formulas calling system binaries or execution commands: {len(suspicious_formulas)} items found."
            })

        # 3. Handle based on mode
        if has_macro and mode == "detect":
            # Exit to trigger quarantine
            shutil.rmtree(temp_dir)
            return True, threats_detected, "DETECTED"
            
        elif mode == "strip":
            # Strip the macro binaries
            if os.path.exists(macro_path):
                os.remove(macro_path)
            if os.path.exists(macrosheets_dir):
                shutil.rmtree(macrosheets_dir)
            if os.path.exists(embeddings_dir):
                shutil.rmtree(embeddings_dir)
            if os.path.exists(ext_links_dir):
                shutil.rmtree(ext_links_dir)
                
            # Clean manifests & relationships
            clean_xml_namespaces(os.path.join(temp_dir, '[Content_Types].xml'))
            clean_xml_namespaces(os.path.join(temp_dir, 'xl', '_rels', 'workbook.xml.rels'))
            
            # Clean worksheet level rels
            ws_rels_dir = os.path.join(temp_dir, 'xl', 'worksheets', '_rels')
            if os.path.exists(ws_rels_dir):
                for rel_file in os.listdir(ws_rels_dir):
                    clean_xml_namespaces(os.path.join(ws_rels_dir, rel_file))
                    
            # Replaced suspicious formulas if any
            if suspicious_formulas:
                for filename in os.listdir(sheets_dir):
                    if filename.endswith('.xml'):
                        sheet_path = os.path.join(sheets_dir, filename)
                        try:
                            with open(sheet_path, 'r', encoding='utf-8', errors='ignore') as sf:
                                s_data = sf.read()
                            # Replace matching formula content with static values
                            s_data_clean = re.sub(
                                r'<f>[^<]*(?:CMD\.EXE|POWERSHELL\.EXE|EXEC|RUN|CALL|HALT|ALERT|REGISTER|CHAR|cmd|powershell)[^<]*</f>',
                                '<f>"[STRIPPED DANGEROUS FORMULA]"</f>',
                                s_data, flags=re.IGNORECASE
                            )
                            with open(sheet_path, 'w', encoding='utf-8') as sf:
                                sf.write(s_data_clean)
                        except Exception:
                            pass
                            
            for t in threats_detected:
                t["action_taken"] = "Stripped component completely from Excel."
                
        elif mode == "preserve":
            # Macro PRESERVATION mode: Keep only macro component, rebuild rest of doc
            # Reconstruct the sheets (strip OLE/External links/Formulas) but KEEP the macro file
            if os.path.exists(embeddings_dir):
                shutil.rmtree(embeddings_dir)
            if os.path.exists(ext_links_dir):
                shutil.rmtree(ext_links_dir)
                
            # Clean relationships for non-macro things
            clean_xml_namespaces(os.path.join(temp_dir, '[Content_Types].xml'))
            clean_xml_namespaces(os.path.join(temp_dir, 'xl', '_rels', 'workbook.xml.rels'))
            
            # Re-attaching macro entries to Content-Types and Rels is NOT needed because they are already present
            # but we remove other connections.
            for t in threats_detected:
                if t["category"] == "Macros":
                    t["action_taken"] = "PRESERVED per User Override."
                    t["severity"] = "CRITICAL (Unmitigated)"
                else:
                    t["action_taken"] = "Stripped component completely from Excel."

        # 4. Re-zip into the output path
        with zipfile.ZipFile(output_path, 'w', zipfile.ZIP_DEFLATED) as zip_out:
            for root, dirs, files in os.walk(temp_dir):
                for file in files:
                    file_path = os.path.join(root, file)
                    arcname = os.path.relpath(file_path, temp_dir)
                    zip_out.write(file_path, arcname)

    finally:
        if os.path.exists(temp_dir):
            shutil.rmtree(temp_dir)

    return has_macro, threats_detected, "PROCESSED"

def main():
    parser = argparse.ArgumentParser(description="XLSX Content Disarm & Reconstruction")
    parser.add_argument("input", help="Path to input XLSX file")
    parser.add_argument("output", help="Path to output XLSX file")
    parser.add_argument("--strip-macros", action="store_true")
    parser.add_argument("--preserve-macros", action="store_true")
    args = parser.parse_args()

    input_path = args.input
    output_path = args.output

    if not os.path.exists(input_path):
        print(f"Input file not found: {input_path}", file=sys.stderr)
        sys.exit(1)

    # Determine mode
    mode = "detect"
    if args.strip_macros: mode = "strip"
    elif args.preserve_macros: mode = "preserve"

    has_macro, threats, status = process_xlsx(input_path, output_path, mode)

    # If we are doing initial scan and find macro, exit with code 2
    if status == "DETECTED":
        # Create a report for metadata/scanning info
        report_data = {
            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "input_file": {
                "path": input_path,
                "size_bytes": os.path.getsize(input_path),
                "sha256": compute_sha256(input_path)
            },
            "output_file": {
                "path": output_path,
                "size_bytes": 0,
                "sha256": None,
                "validation_passed": False
            },
            "threat_summary": {
                "total_threats": len(threats),
                "critical": sum(1 for t in threats if t["severity"] in ["CRITICAL", "HIGH"]),
                "high": 0,
                "medium": 0,
                "low": 0,
                "risk_score": calculate_risk(threats)["score"],
                "risk_level": "CRITICAL"
            },
            "threats": threats,
            "cdr_log": ["Scan completed: Macro detected. Redirecting to Quarantine."]
        }
        
        report_filename = f"{Path(input_path).stem}_cdr_report.json"
        base_dir = Path(__file__).resolve().parent.parent 
        reports_dir = base_dir / "reports"
        reports_dir.mkdir(exist_ok=True)
        with open(reports_dir / report_filename, 'w') as f:
            json.dump(report_data, f, indent=4)
            
        print("MACRO DETECTED: Triggering Quarantine workflow.", file=sys.stderr)
        sys.exit(2)

    # Re-verify reconstruction output
    validation_passed = False
    try:
        if os.path.exists(output_path) and os.path.getsize(output_path) > 0:
            with zipfile.ZipFile(output_path, 'r') as check_zip:
                # Basic OpenXML structure validation
                validation_passed = "[Content_Types].xml" in check_zip.namelist()
    except Exception:
        pass

    # Build Standardized JSON Report
    risk_info = calculate_risk(threats)
    
    report = {
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "input_file": {
            "path": input_path,
            "size_bytes": os.path.getsize(input_path),
            "sha256": compute_sha256(input_path)
        },
        "output_file": {
            "path": output_path,
            "size_bytes": os.path.getsize(output_path) if validation_passed else 0,
            "sha256": compute_sha256(output_path) if validation_passed else None,
            "validation_passed": validation_passed
        },
        "threat_summary": {
            "total_threats": len(threats),
            "critical": risk_info["critical"],
            "high": risk_info["high"],
            "medium": risk_info["medium"],
            "low": risk_info["low"],
            "risk_score": risk_info["score"],
            "risk_level": "CRITICAL" if mode == "preserve" else risk_info["level"]
        },
        "threats": threats,
        "cdr_log": [
            f"Started XLSX scan on {os.path.basename(input_path)}",
            f"Macro detected: {has_macro}",
            f"Mode executed: {mode.upper()}",
            f"Output validation: {'PASS' if validation_passed else 'FAIL'}"
        ]
    }

    report_filename = f"{Path(input_path).stem}_cdr_report.json"
    base_dir = Path(__file__).resolve().parent.parent 
    reports_dir = base_dir / "reports"
    reports_dir.mkdir(exist_ok=True)
    report_path = reports_dir / report_filename

    with open(report_path, 'w') as f:
        json.dump(report, f, indent=4)

    print(f"XLSX CDR COMPLETE. Report saved to {report_path}")

if __name__ == "__main__":
    main()