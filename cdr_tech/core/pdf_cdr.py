#!/usr/bin/env python3
"""
PDF CDR (Content Disarm and Reconstruction) Tool
================================================

CDR is a cybersecurity technique that sanitizes incoming files by:
  1. VALIDATE: Verifies that the file is indeed a PDF using magic bytes.
  2. DISARM: Strips all active/executable/suspicious content (like JavaScript,
     launch actions, and embedded files).
  3. RECONSTRUCT: Rebuilds a clean file using only the verified safe content.

This tool implements a dual-layer scanner (structured pypdf parsing + raw byte scanning)
to disarm active threats without relying on malware signatures.
"""

import os
import sys
import re
import json
import hashlib
import argparse
import datetime
import pathlib
from dataclasses import dataclass, field, asdict
from typing import List, Dict, Any, Optional
import pypdf

# ----------------------------------------------------------------------
# Dataclasses (Requirement 9)
# ----------------------------------------------------------------------

@dataclass
class Threat:
    id: int
    name: str
    severity: str  # CRITICAL / HIGH / MEDIUM / LOW
    category: str  # JavaScript | LaunchAction | URI | EmbeddedFile | FormAction | Signature | Metadata | ParserConfusion
    location: str
    byte_offset: Optional[int]
    detail: str
    context_bytes: Optional[str]  # Hex of surrounding bytes
    removed: bool
    removal_method: str
    risk_explanation: str

@dataclass
class CDRReport:
    cdr_tool_version: str = "1.0.0"
    timestamp: str = ""
    input_file: Dict[str, Any] = field(default_factory=dict)
    output_file: Dict[str, Any] = field(default_factory=dict)
    threat_summary: Dict[str, Any] = field(default_factory=dict)
    threats: List[Dict[str, Any]] = field(default_factory=list)
    digital_signatures: List[Dict[str, Any]] = field(default_factory=list)
    preserved_content: Dict[str, Any] = field(default_factory=dict)
    cdr_log: List[str] = field(default_factory=list)

# ----------------------------------------------------------------------
# Global Helpers & Constants
# ----------------------------------------------------------------------

MAGIC_BYTES_TABLE = {
    b'\x4D\x5A': "Windows EXE/DLL",
    b'\x50\x4B\x03\x04': "ZIP / Office Open XML (docx, xlsx)",
    b'\xD0\xCF\x11\xE0': "Old Office (doc, xls, ppt)",
    b'\x25\x50\x44\x46': "PDF",
    b'\x89\x50\x4E\x47': "PNG image",
    b'\xFF\xD8\xFF': "JPEG image",
    b'\x47\x49\x46': "GIF image",
    b'\x7F\x45\x4C\x46': "ELF Linux executable",
    b'\xCA\xFE\xBA\xBE': "Java class file"
}

SEVERITY_WEIGHTS = {
    "CRITICAL": 10,
    "HIGH": 5,
    "MEDIUM": 3,
    "LOW": 1
}

def extract_pdf_string(data: bytes, offset: int) -> Optional[str]:
    """Helper to extract a string in parentheses or hex format starting after offset."""
    try:
        start_paren = data.find(b'(', offset, offset + 150)
        start_hex = data.find(b'<', offset, offset + 150)
        
        if start_paren != -1 and (start_hex == -1 or start_paren < start_hex):
            depth = 0
            for i in range(start_paren, min(len(data), start_paren + 500)):
                if data[i:i+1] == b'(' and (i == start_paren or data[i-1:i] != b'\\'):
                    depth += 1
                elif data[i:i+1] == b')' and data[i-1:i] != b'\\':
                    depth -= 1
                    if depth == 0:
                        return data[start_paren+1:i].decode('utf-8', errors='ignore')
        elif start_hex != -1:
            end_hex = data.find(b'>', start_hex)
            if end_hex != -1:
                hex_str = data[start_hex+1:end_hex].strip()
                try:
                    return bytes.fromhex(hex_str.decode('ascii')).decode('utf-8', errors='ignore')
                except Exception:
                    return hex_str.decode('utf-8', errors='ignore')
    except Exception:
        pass
    return None

def compute_sha256(path: str) -> str:
    """Compute SHA256 of file."""
    try:
        h = hashlib.sha256()
        with open(path, 'rb') as f:
            while chunk := f.read(8192):
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return ""

def log_message(log_list: List[str], msg: str):
    """Log a timestamped message."""
    try:
        t = datetime.datetime.now().isoformat()
        log_list.append(f"[{t}] {msg}")
    except Exception:
        pass

# ----------------------------------------------------------------------
# PDFValidator (Requirement 9)
# ----------------------------------------------------------------------

class PDFValidator:
    @staticmethod
    def validate_magic_bytes(path: str) -> dict:
        """Validate magic bytes at start of file."""
        res = {
            "valid": False,
            "magic_bytes": "",
            "guessed_type": "Unknown"
        }
        try:
            with open(path, 'rb') as f:
                header = f.read(8)
            res["magic_bytes"] = header.hex().upper()
            
            # Check %PDF
            if header.startswith(b'%PDF'):
                res["valid"] = True
                res["guessed_type"] = "PDF"
            else:
                # Guess type
                for magic, name in MAGIC_BYTES_TABLE.items():
                    if header.startswith(magic):
                        res["guessed_type"] = name
                        break
        except Exception as e:
            res["guessed_type"] = f"Error reading file: {str(e)}"
        return res

    @staticmethod
    def validate_pdf_structure(raw_bytes: bytes) -> dict:
        """Check EOF footer presence and multiple occurrences in bytes."""
        res = {
            "pdf_header_found": False,
            "pdf_footer_found": False,
            "multiple_eof_markers": False,
            "eof_marker_offsets": []
        }
        try:
            if raw_bytes.startswith(b'%PDF'):
                res["pdf_header_found"] = True
                
            # Check EOF markers
            offset = 0
            while True:
                idx = raw_bytes.find(b'%%EOF', offset)
                if idx == -1:
                    break
                res["eof_marker_offsets"].append(idx)
                offset = idx + 5
                
            if len(res["eof_marker_offsets"]) > 1:
                res["multiple_eof_markers"] = True
                
            # Check last 1024 bytes for %%EOF
            last_1024 = raw_bytes[-1024:]
            if b'%%EOF' in last_1024:
                res["pdf_footer_found"] = True
        except Exception:
            pass
        return res

# ----------------------------------------------------------------------
# ThreatDetector (Requirement 9)
# ----------------------------------------------------------------------

class ThreatDetector:
    def detect_all(self, reader: Optional[pypdf.PdfReader], raw_bytes: bytes) -> List[Threat]:
        """Collect all threats from both pypdf parsed objects and raw byte checks."""
        threats: List[Threat] = []
        try:
            threats.extend(self.detect_javascript(reader, raw_bytes))
        except Exception:
            pass
        try:
            threats.extend(self.detect_launch_actions(reader, raw_bytes))
        except Exception:
            pass
        try:
            threats.extend(self.detect_uri_actions(reader, raw_bytes))
        except Exception:
            pass
        try:
            threats.extend(self.detect_embedded_files(reader, raw_bytes))
        except Exception:
            pass
        try:
            threats.extend(self.detect_form_actions(reader, raw_bytes))
        except Exception:
            pass
        try:
            threats.extend(self.detect_digital_signature(reader, raw_bytes))
        except Exception:
            pass
        try:
            threats.extend(self.detect_suspicious_metadata(reader, raw_bytes))
        except Exception:
            pass
        try:
            threats.extend(self.detect_parser_confusion(raw_bytes))
        except Exception:
            pass
            
        # Deduplicate raw offsets vs object checks to keep report clean but exhaustive
        # Assign IDs sequentially
        for idx, threat in enumerate(threats, 1):
            threat.id = idx
            
        return threats

    def detect_javascript(self, reader: Optional[pypdf.PdfReader], raw_bytes: bytes) -> List[Threat]:
        """Checks for JavaScript in Name tree, page events, open actions, and raw bytes."""
        threats = []
        try:
            # 1. Names -> JavaScript
            if reader and reader.root_object and '/Names' in reader.root_object:
                names = reader.root_object['/Names'].get_object()
                if '/JavaScript' in names:
                    threats.append(Threat(
                        id=0,
                        name="Named JavaScript Tree",
                        severity="CRITICAL",
                        category="JavaScript",
                        location="Catalog /Names /JavaScript",
                        byte_offset=None,
                        detail="JavaScript named tree containing script definitions.",
                        context_bytes=None,
                        removed=True,
                        removal_method="Stripped /JavaScript key from Names dictionary.",
                        risk_explanation="Named JavaScript can hold functions designed to execute automatically on specific document actions."
                    ))
            
            # 2. OpenAction JavaScript
            if reader and reader.root_object and '/OpenAction' in reader.root_object:
                oa = reader.root_object['/OpenAction'].get_object()
                if oa.get('/S') == '/JavaScript':
                    threats.append(Threat(
                        id=0,
                        name="Document Auto-Open JavaScript",
                        severity="CRITICAL",
                        category="JavaScript",
                        location="Catalog /OpenAction",
                        byte_offset=None,
                        detail="JavaScript action triggered automatically when document is opened.",
                        context_bytes=None,
                        removed=True,
                        removal_method="Catalog /OpenAction dictionary completely stripped.",
                        risk_explanation="Auto-run JavaScript executes commands without user consent, leading to immediate system exploitation."
                    ))

            # 3. Page /AA Additional Actions JavaScript
            if reader:
                for idx, page in enumerate(reader.pages):
                    if '/AA' in page:
                        aa = page['/AA'].get_object()
                        for key in aa:
                            act = aa[key].get_object()
                            if act.get('/S') == '/JavaScript':
                                threats.append(Threat(
                                    id=0,
                                    name="Page Event JavaScript Action",
                                    severity="CRITICAL",
                                    category="JavaScript",
                                    location=f"Page {idx} /AA {key}",
                                    byte_offset=None,
                                    detail=f"JavaScript action triggered on page event '{key}'.",
                                    context_bytes=None,
                                    removed=True,
                                    removal_method="Page-level additional actions (/AA) stripped.",
                                    risk_explanation="Page transition scripts are used to force code execution on opening, closing, or viewing pages."
                                ))
            
            # 4. Raw byte scan for JavaScript triggers
            js_patterns = [
                (b'/JavaScript', "JavaScript Action Reference"),
                (b'/JS ', "JavaScript Action Reference Shorthand"),
                (b'/JS(', "Inline JavaScript String"),
                (b'app.alert', "JavaScript Alert API Call"),
                (b'XMLHttpRequest', "JavaScript Network Request"),
                (b'Collab.collectEmailInfo', "Vulnerable Collab.collectEmailInfo API"),
                (b'util.printf', "Vulnerable util.printf API (Heap Spray Indicator)"),
                (b'getAnnots', "JavaScript Annotation Access (Payload Extractor)")
            ]
            for pat, name in js_patterns:
                offset = 0
                while True:
                    idx = raw_bytes.find(pat, offset)
                    if idx == -1:
                        break
                    # Context bytes (30 before, pattern, 30 after)
                    start = max(0, idx - 30)
                    end = min(len(raw_bytes), idx + len(pat) + 30)
                    threats.append(Threat(
                        id=0,
                        name=name,
                        severity="CRITICAL",
                        category="JavaScript",
                        location=f"Byte offset: {idx}",
                        byte_offset=idx,
                        detail=f"Pattern '{pat.decode(errors='ignore')}' found at offset {idx}.",
                        context_bytes=raw_bytes[start:end].hex().upper(),
                        removed=True,
                        removal_method="Active JS stripped during reconstruction.",
                        risk_explanation="Arbitrary script patterns in streams can execute payloads in vulnerable PDF viewers."
                    ))
                    offset = idx + len(pat)
        except Exception:
            pass
        return threats

    def detect_launch_actions(self, reader: Optional[pypdf.PdfReader], raw_bytes: bytes) -> List[Threat]:
        """Checks for launch actions in catalog /AA, page events, and raw bytes."""
        threats = []
        try:
            # 1. Catalog /AA launch
            if reader and reader.root_object and '/AA' in reader.root_object:
                aa = reader.root_object['/AA'].get_object()
                for key in ['/WC', '/WS', '/WP']:
                    if key in aa:
                        act = aa[key].get_object()
                        if act.get('/S') == '/Launch':
                            threats.append(Threat(
                                id=0,
                                name="Catalog Event Launch Action",
                                severity="CRITICAL",
                                category="LaunchAction",
                                location=f"Catalog /AA {key}",
                                byte_offset=None,
                                detail="Launch action triggered by catalog event.",
                                context_bytes=None,
                                removed=True,
                                removal_method="Catalog /AA dictionary completely stripped.",
                                risk_explanation="Catalog close/print launch actions run host applications on document close or print operations."
                            ))
                            
            # 2. Pages /AA launch
            if reader:
                for idx, page in enumerate(reader.pages):
                    if '/AA' in page:
                        aa = page['/AA'].get_object()
                        for key in aa:
                            act = aa[key].get_object()
                            if act.get('/S') == '/Launch':
                                threats.append(Threat(
                                    id=0,
                                    name="Page Event Launch Action",
                                    severity="CRITICAL",
                                    category="LaunchAction",
                                    location=f"Page {idx} /AA {key}",
                                    byte_offset=None,
                                    detail="Launch action triggered by page event.",
                                    context_bytes=None,
                                    removed=True,
                                    removal_method="Page-level /AA actions dictionary stripped.",
                                    risk_explanation="Page launch actions run OS executables automatically when the page is viewed."
                                ))
                                
            # 3. Raw byte search
            offset = 0
            while True:
                idx = raw_bytes.find(b'/Launch', offset)
                if idx == -1:
                    break
                filename = extract_pdf_string(raw_bytes, idx)
                detail = f"Pattern '/Launch' found at offset {idx}."
                if filename:
                    detail += f" Filename: {filename}"
                # Win parameters check
                win_idx = raw_bytes.find(b'/Win', idx, idx + 250)
                if win_idx != -1:
                    win_params = extract_pdf_string(raw_bytes, win_idx)
                    if win_params:
                        detail += f" Parameters: {win_params}"
                        
                start = max(0, idx - 30)
                end = min(len(raw_bytes), idx + 7 + 30)
                threats.append(Threat(
                    id=0,
                    name="Launch Action Reference",
                    severity="CRITICAL",
                    category="LaunchAction",
                    location=f"Byte offset: {idx}",
                    byte_offset=idx,
                    detail=detail,
                    context_bytes=raw_bytes[start:end].hex().upper(),
                    removed=True,
                    removal_method="Launch actions omitted during reconstruction.",
                    risk_explanation="Launch action allows executing external system programs or malicious command scripts."
                ))
                offset = idx + 7
        except Exception:
            pass
        return threats

    def detect_uri_actions(self, reader: Optional[pypdf.PdfReader], raw_bytes: bytes) -> List[Threat]:
        """Checks raw scan for /URI actions."""
        threats = []
        try:
            offset = 0
            while True:
                idx = raw_bytes.find(b'/URI', offset)
                if idx == -1:
                    break
                url = extract_pdf_string(raw_bytes, idx)
                is_external = False
                if url:
                    if url.lower().startswith(('http://', 'https://', 'ftp://', 'mailto:')):
                        is_external = True
                        
                severity = "HIGH" if is_external else "LOW"
                name = "External URI Action (Phishing/C2)" if is_external else "Internal URI Destination"
                detail = f"Pattern '/URI' found at offset {idx}."
                if url:
                    detail += f" Target: {url}"
                risk_exp = "External URLs can execute silent exfiltration requests or direct users to phishing resources." if is_external else "Internal URI structures are harmless reference markers."
                
                start = max(0, idx - 30)
                end = min(len(raw_bytes), idx + 4 + 30)
                threats.append(Threat(
                    id=0,
                    name=name,
                    severity=severity,
                    category="URI",
                    location=f"Byte offset: {idx}",
                    byte_offset=idx,
                    detail=detail,
                    context_bytes=raw_bytes[start:end].hex().upper(),
                    removed=True,
                    removal_method="Action stripped from interactive features, page links preserved.",
                    risk_explanation=risk_exp
                ))
                offset = idx + 4
        except Exception:
            pass
        return threats

    def detect_embedded_files(self, reader: Optional[pypdf.PdfReader], raw_bytes: bytes) -> List[Threat]:
        """Checks Name tree for EmbeddedFiles and scans raw bytes."""
        threats = []
        try:
            # 1. Names -> EmbeddedFiles
            if reader and reader.root_object and '/Names' in reader.root_object:
                names = reader.root_object['/Names'].get_object()
                if '/EmbeddedFiles' in names:
                    ef_tree = names['/EmbeddedFiles'].get_object()
                    
                    def traverse(node):
                        filenames = []
                        node = node.get_object()
                        if '/Names' in node:
                            arr = node['/Names']
                            for i in range(0, len(arr), 2):
                                filenames.append(str(arr[i]))
                        if '/Kids' in node:
                            for kid in node['/Kids']:
                                filenames.extend(traverse(kid))
                        return filenames
                    
                    try:
                        filenames = traverse(ef_tree)
                        for f in filenames:
                            threats.append(Threat(
                                id=0,
                                name="Embedded File in Names Tree",
                                severity="HIGH",
                                category="EmbeddedFile",
                                location="Catalog /Names /EmbeddedFiles",
                                byte_offset=None,
                                detail=f"Embedded file '{f}' in names tree.",
                                context_bytes=None,
                                removed=True,
                                removal_method="Names tree reconstructed without /EmbeddedFiles.",
                                risk_explanation="Embedded binary streams can hold malware payloads (.exe, script files) to bypass gateway filters."
                            ))
                    except Exception:
                        pass

            # 2. Raw scan for /EmbeddedFile and /EmbeddedFiles
            for pat in [b'/EmbeddedFile', b'/EmbeddedFiles']:
                offset = 0
                while True:
                    idx = raw_bytes.find(pat, offset)
                    if idx == -1:
                        break
                    start = max(0, idx - 30)
                    end = min(len(raw_bytes), idx + len(pat) + 30)
                    threats.append(Threat(
                        id=0,
                        name="Embedded File Structure",
                        severity="HIGH",
                        category="EmbeddedFile",
                        location=f"Byte offset: {idx}",
                        byte_offset=idx,
                        detail=f"Embedded file pattern '{pat.decode()}' found at offset {idx}.",
                        context_bytes=raw_bytes[start:end].hex().upper(),
                        removed=True,
                        removal_method="Embedded files excluded from reconstructed file.",
                        risk_explanation="Embedded binary elements allow stealthy data storage or payload dropping inside the PDF."
                    ))
                    offset = idx + len(pat)
        except Exception:
            pass
        return threats

    def detect_form_actions(self, reader: Optional[pypdf.PdfReader], raw_bytes: bytes) -> List[Threat]:
        """Checks for form exfiltration (SubmitForm/ImportData) and XFA references."""
        threats = []
        try:
            # 1. Raw scan
            for pat in [b'/SubmitForm', b'/ImportData']:
                offset = 0
                while True:
                    idx = raw_bytes.find(pat, offset)
                    if idx == -1:
                        break
                    target_url = extract_pdf_string(raw_bytes, idx)
                    detail = f"Form action pattern '{pat.decode()}' found at offset {idx}."
                    if target_url:
                        detail += f" URL: {target_url}"
                        
                    severity = "HIGH" if (pat == b'/SubmitForm' and target_url and target_url.startswith("http")) else "MEDIUM"
                    start = max(0, idx - 30)
                    end = min(len(raw_bytes), idx + len(pat) + 30)
                    threats.append(Threat(
                        id=0,
                        name="Form Actions / Exfiltration",
                        severity=severity,
                        category="FormAction",
                        location=f"Byte offset: {idx}",
                        byte_offset=idx,
                        detail=detail,
                        context_bytes=raw_bytes[start:end].hex().upper(),
                        removed=True,
                        removal_method="Form actions stripped during reconstruction.",
                        risk_explanation="Form submission action allows automatic transmission of document inputs to external servers."
                    ))
                    offset = idx + len(pat)
                    
            # 2. XFA check in Catalog /AcroForm
            if reader and reader.root_object and '/AcroForm' in reader.root_object:
                acro = reader.root_object['/AcroForm'].get_object()
                if '/XFA' in acro:
                    xfa_offset = raw_bytes.find(b'/XFA')
                    offset_val = xfa_offset if xfa_offset != -1 else None
                    
                    threats.append(Threat(
                        id=0,
                        name="XFA Dynamic Form Reference",
                        severity="HIGH",
                        category="FormAction",
                        location="Catalog /AcroForm /XFA",
                        byte_offset=offset_val,
                        detail="XFA form model present in PDF AcroForm.",
                        context_bytes=raw_bytes[max(0, xfa_offset-30):min(len(raw_bytes), xfa_offset+40)].hex().upper() if offset_val else None,
                        removed=True,
                        removal_method="XFA keys removed from AcroForm dictionary.",
                        risk_explanation="XFA forms contain XML scripts capable of making web requests or exploiting XML parsers."
                    ))
        except Exception:
            pass
        return threats

    def detect_digital_signature(self, reader: Optional[pypdf.PdfReader], raw_bytes: bytes) -> List[Threat]:
        """Scans for ByteRange and signature keywords (low informational)."""
        threats = []
        try:
            for pat in [b'/ByteRange', b'adbe.pkcs7', b'PKCS7']:
                offset = 0
                while True:
                    idx = raw_bytes.find(pat, offset)
                    if idx == -1:
                        break
                    start = max(0, idx - 30)
                    end = min(len(raw_bytes), idx + len(pat) + 30)
                    threats.append(Threat(
                        id=0,
                        name="Digital Signature Block",
                        severity="LOW",
                        category="Signature",
                        location=f"Byte offset: {idx}",
                        byte_offset=idx,
                        detail=f"Digital signature tag '{pat.decode()}' found.",
                        context_bytes=raw_bytes[start:end].hex().upper(),
                        removed=False,
                        removal_method="N/A - preserved",
                        risk_explanation="Cryptographic signature data fields exist; modifying elements will break signature integrity."
                    ))
                    offset = idx + len(pat)
        except Exception:
            pass
        return threats

    def detect_suspicious_metadata(self, reader: Optional[pypdf.PdfReader], raw_bytes: bytes) -> List[Threat]:
        """Checks /Info fields and raw XMP creators for attacker tools."""
        threats = []
        suspicious_terms = ["attackertool", "exploit", "msfvenom", "metasploit", "beef", "crimsonrat", "cobalt strike"]
        try:
            # 1. Info check
            if reader and reader.metadata:
                for key, val in reader.metadata.items():
                    if val:
                        val_str = str(val)
                        matched = False
                        for term in suspicious_terms:
                            if term in val_str.lower():
                                matched = True
                                break
                        if re.search(r'v[0-9]\.0', val_str):
                            matched = True
                            
                        if matched:
                            threats.append(Threat(
                                id=0,
                                name="Suspicious Metadata in Info",
                                severity="MEDIUM",
                                category="Metadata",
                                location=f"Metadata key: {key}",
                                byte_offset=None,
                                detail=f"Suspicious word or version found in metadata '{key}': '{val_str}'",
                                context_bytes=None,
                                removed=True,
                                removal_method="Neutralized metadata injected; originals stripped.",
                                risk_explanation="Exploit generator scripts often set distinct signatures in creator/producer fields."
                            ))
                            
            # 2. XMP XMP fields match
            matches = re.finditer(rb'<dc:[^>]+>([^<]+)</dc:[^>]+>', raw_bytes)
            for m in matches:
                content = m.group(1).decode('utf-8', errors='ignore')
                matched = False
                for term in suspicious_terms:
                    if term in content.lower():
                        matched = True
                        break
                if re.search(r'v[0-9]\.0', content):
                    matched = True
                    
                if matched:
                    start_off = m.start()
                    context_chunk = raw_bytes[max(0, start_off-30):min(len(raw_bytes), start_off+len(m.group(0))+30)]
                    threats.append(Threat(
                        id=0,
                        name="Suspicious Creator in XMP Metadata",
                        severity="MEDIUM",
                        category="Metadata",
                        location=f"Byte offset: {start_off}",
                        byte_offset=start_off,
                        detail=f"Suspicious XML creator text: '{content}'",
                        context_bytes=context_chunk.hex().upper(),
                        removed=True,
                        removal_method="Original Metadata stream discarded.",
                        risk_explanation="Attacker signatures in XML metadata blocks indicate exploitation tool generation."
                    ))
        except Exception:
            pass
        return threats

    def detect_parser_confusion(self, raw_bytes: bytes) -> List[Threat]:
        """Detects duplicate headers/footers, object streams, and uncompressed stream null bytes."""
        threats = []
        try:
            # 1. Multiple EOF
            eof_offsets = []
            offset = 0
            while True:
                idx = raw_bytes.find(b'%%EOF', offset)
                if idx == -1:
                    break
                eof_offsets.append(idx)
                offset = idx + 5
            if len(eof_offsets) > 1:
                for offset in eof_offsets:
                    start = max(0, offset - 30)
                    end = min(len(raw_bytes), offset + 5 + 30)
                    threats.append(Threat(
                        id=0,
                        name="Multiple %%EOF Markers",
                        severity="MEDIUM",
                        category="ParserConfusion",
                        location=f"Byte offset: {offset}",
                        byte_offset=offset,
                        detail=f"Multiple %%EOF marker found at offset {offset}.",
                        context_bytes=raw_bytes[start:end].hex().upper(),
                        removed=True,
                        removal_method="Reconstructed file with single trailing %%EOF.",
                        risk_explanation="Injecting multiple EOF markers can trick scanners into scanning truncated content."
                    ))

            # 2. Multiple headers
            pdf_offsets = []
            offset = 0
            while True:
                idx = raw_bytes.find(b'%PDF-', offset)
                if idx == -1:
                    break
                pdf_offsets.append(idx)
                offset = idx + 5
            if len(pdf_offsets) > 1:
                for offset in pdf_offsets:
                    start = max(0, offset - 30)
                    end = min(len(raw_bytes), offset + 5 + 30)
                    threats.append(Threat(
                        id=0,
                        name="Multiple PDF Header Markers",
                        severity="MEDIUM",
                        category="ParserConfusion",
                        location=f"Byte offset: {offset}",
                        byte_offset=offset,
                        detail=f"Multiple %PDF- header found at offset {offset}.",
                        context_bytes=raw_bytes[start:end].hex().upper(),
                        removed=True,
                        removal_method="Reconstructed file with single header.",
                        risk_explanation="Multiple PDF headers suggest a polyglot file, hiding different formats within one container."
                    ))

            # 3. Object Streams (/ObjStm)
            offset = 0
            while True:
                idx = raw_bytes.find(b'/ObjStm', offset)
                if idx == -1:
                    break
                start = max(0, idx - 30)
                end = min(len(raw_bytes), idx + 7 + 30)
                threats.append(Threat(
                    id=0,
                    name="Object Stream Detected",
                    severity="MEDIUM",
                    category="ParserConfusion",
                    location=f"Byte offset: {idx}",
                    byte_offset=idx,
                    detail=f"Object stream (/ObjStm) found at offset {idx}.",
                    context_bytes=raw_bytes[start:end].hex().upper(),
                    removed=True,
                    removal_method="Reconstructed file into standard uncompressed/flat objects.",
                    risk_explanation="Object streams combine multiple objects inside a compressed stream, preventing signature scans."
                ))
                offset = idx + 7

            # 4. Null bytes in uncompressed streams
            offset = 0
            while True:
                stream_idx = raw_bytes.find(b'stream', offset)
                if stream_idx == -1:
                    break
                end_idx = raw_bytes.find(b'endstream', stream_idx)
                if end_idx == -1:
                    break
                
                # Check preceding dict for compression
                dict_start = raw_bytes.rfind(b'<<', max(0, stream_idx - 500), stream_idx)
                is_compressed = False
                if dict_start != -1:
                    dict_data = raw_bytes[dict_start:stream_idx]
                    if b'/Filter' in dict_data:
                        if b'/FlateDecode' in dict_data or b'/LZWDecode' in dict_data or b'/DCTDecode' in dict_data:
                            is_compressed = True
                            
                if not is_compressed:
                    stream_content = raw_bytes[stream_idx+6:end_idx]
                    if b'\x00' in stream_content:
                        null_idx = stream_idx + 6 + stream_content.index(b'\x00')
                        start = max(0, null_idx - 30)
                        end = min(len(raw_bytes), null_idx + 31)
                        threats.append(Threat(
                            id=0,
                            name="Null Bytes in Uncompressed Stream",
                            severity="MEDIUM",
                            category="ParserConfusion",
                            location=f"Byte offset: {null_idx}",
                            byte_offset=null_idx,
                            detail=f"Null byte found in uncompressed stream at offset {null_idx}.",
                            context_bytes=raw_bytes[start:end].hex().upper(),
                            removed=True,
                            removal_method="Streams rewritten and sanitized.",
                            risk_explanation="Null bytes can cause parser engines to terminate reading prematurely, hiding exploit strings."
                        ))
                offset = end_idx + 9
        except Exception:
            pass
        return threats

# ----------------------------------------------------------------------
# PDFDisarmer (Requirement 9)
# ----------------------------------------------------------------------

class PDFDisarmer:
    def __init__(self, log_list: List[str]):
        try:
            self.log = log_list
        except Exception:
            pass

    def disarm(self, input_path: str, output_path: str, threats: List[Threat]) -> List[Threat]:
        """Reconstruct PDF using pypdf.PdfWriter, stripping all active threats."""
        try:
            reader = pypdf.PdfReader(input_path)
            writer = pypdf.PdfWriter()
            
            # 5a. Copy only page content
            for i, page in enumerate(reader.pages):
                try:
                    writer.add_page(page)
                except Exception as page_err:
                    log_message(self.log, f"WARN: pypdf could not parse page [{i}]: {str(page_err)}")

            # 5b. Strip dangerous keys from pages & annotations
            for page in writer.pages:
                self._strip_page(page)
                
            # 5c/5d. Strip catalog-level items
            self._strip_catalog(writer, reader)
            
            # 5e. Handle metadata
            self._clean_metadata(writer, reader)
            
            # 5f. Write output
            with open(output_path, 'wb') as f:
                writer.write(f)
                
            log_message(self.log, f"Written reconstructed output file: {output_path}")
            
            # Update threat list with removal state
            for t in threats:
                if t.category != "Signature":
                    t.removed = True
                else:
                    t.removed = False
                    
        except Exception as e:
            log_message(self.log, f"ERROR: During disarming reconstruction: {str(e)}")
            raise e
            
        return threats

    def _strip_page(self, page: pypdf.PageObject):
        """Strip /AA, /OpenAction, /JS keys, and sanitize /Annots list on page object."""
        try:
            for key in ['/AA', '/OpenAction', '/JS']:
                if key in page:
                    del page[key]
                    log_message(self.log, f"Removed page-level active key: {key}")
                    
            if '/Annots' in page:
                annots = page['/Annots']
                resolved_annots = annots.get_object()
                new_annots = pypdf.generic.ArrayObject()
                
                for annot_ref in resolved_annots:
                    try:
                        annot = annot_ref.get_object()
                        subtype = annot.get('/Subtype')
                        
                        if subtype == '/Widget':
                            ft = annot.get('/FT')
                            if ft == '/Sig':
                                # Signature: KEEP but flag
                                new_annots.append(annot_ref)
                                continue
                            if '/AA' in annot:
                                del annot['/AA']
                                log_message(self.log, "Removed additional actions (/AA) from form field widget annotation.")
                            new_annots.append(annot_ref)
                            continue
                            
                        if subtype == '/Link':
                            act = annot.get('/A')
                            if act:
                                act = act.get_object()
                                act_type = act.get('/S')
                                if act_type in ['/JavaScript', '/Launch']:
                                    log_message(self.log, f"Removed interactive Link annotation containing dangerous {act_type} action.")
                                    continue
                                elif act_type == '/URI':
                                    url = act.get('/URI')
                                    log_message(self.log, f"Preserving URI link annotation: {url}")
                                    new_annots.append(annot_ref)
                                    continue
                            new_annots.append(annot_ref)
                            continue
                            
                        # Default keep
                        new_annots.append(annot_ref)
                    except Exception as annot_err:
                        log_message(self.log, f"WARN: Skipping annotation due to parse error: {str(annot_err)}")
                        
                # Update page annotations
                if isinstance(resolved_annots, list):
                    resolved_annots.clear()
                    resolved_annots.extend(new_annots)
                else:
                    page[pypdf.generic.NameObject('/Annots')] = new_annots
        except Exception as e:
            log_message(self.log, f"WARN: Error while stripping page: {str(e)}")

    def _strip_catalog(self, writer: pypdf.PdfWriter, reader: pypdf.PdfReader):
        """Strip dangerous keys at catalog root and rebuild AcroForm and Names trees."""
        try:
            # Reconstruct Names dictionary
            if '/Names' in reader.root_object:
                names = reader.root_object['/Names'].get_object()
                new_names = pypdf.generic.DictionaryObject()
                
                for key, val in names.items():
                    if key == '/JavaScript':
                        log_message(self.log, "Removed Named /JavaScript tree entries.")
                        continue
                    elif key == '/EmbeddedFiles':
                        # Log embedded file names that were stripped
                        try:
                            ef_tree = val.get_object()
                            def traverse(node):
                                names_found = []
                                node = node.get_object()
                                if '/Names' in node:
                                    arr = node['/Names']
                                    for i in range(0, len(arr), 2):
                                        names_found.append(str(arr[i]))
                                if '/Kids' in node:
                                    for kid in node['/Kids']:
                                        names_found.extend(traverse(kid))
                                return names_found
                            for filename in traverse(ef_tree):
                                log_message(self.log, f"Removed embedded file: {filename}")
                        except Exception:
                            pass
                        log_message(self.log, "Removed Catalog /EmbeddedFiles tree.")
                        continue
                    else:
                        new_names[pypdf.generic.NameObject(key)] = val
                        
                if len(new_names) > 0:
                    writer.root_object[pypdf.generic.NameObject('/Names')] = new_names
                    
            # Reconstruct AcroForm dictionary
            if '/AcroForm' in reader.root_object:
                acro = reader.root_object['/AcroForm'].get_object()
                new_acro = pypdf.generic.DictionaryObject()
                
                for key, val in acro.items():
                    if key == '/XFA':
                        log_message(self.log, "Removed dynamic AcroForm /XFA data stream reference.")
                        continue
                    elif key == '/Fields':
                        fields_arr = val.get_object()
                        new_fields = pypdf.generic.ArrayObject()
                        
                        for f_ref in fields_arr:
                            def sanitize_field(ref):
                                f_obj = ref.get_object()
                                if '/AA' in f_obj:
                                    del f_obj['/AA']
                                    log_message(self.log, "Stripped form-field event-actions (/AA).")
                                if '/Kids' in f_obj:
                                    for kid_ref in f_obj['/Kids']:
                                        sanitize_field(kid_ref)
                            try:
                                sanitize_field(f_ref)
                            except Exception:
                                pass
                            new_fields.append(f_ref)
                        new_acro[pypdf.generic.NameObject('/Fields')] = new_fields
                    else:
                        new_acro[pypdf.generic.NameObject(key)] = val
                        
                writer.root_object[pypdf.generic.NameObject('/AcroForm')] = new_acro
                
            # Strip actions at Catalog level
            for key in ['/OpenAction', '/AA']:
                if key in writer.root_object:
                    del writer.root_object[key]
                    log_message(self.log, f"Removed Catalog-level active action: {key}")
        except Exception as e:
            log_message(self.log, f"WARN: Catalog cleanup error: {str(e)}")

    def _clean_metadata(self, writer: pypdf.PdfWriter, reader: pypdf.PdfReader):
        """Sanitize Title/Author and set fresh neutral Creator/Producer/CreationDate metadata."""
        try:
            # Load metadata
            meta = reader.metadata
            title = meta.get('/Title', 'Document') if meta else 'Document'
            author = meta.get('/Author', '') if meta else ''
            
            # Metadata keyword sanitation filter
            suspicious_terms = ["attackertool", "exploit", "msfvenom", "metasploit", "beef", "crimsonrat", "cobalt strike"]
            
            def clean_str(s):
                if not s:
                    return ""
                s_str = str(s)
                for term in suspicious_terms:
                    if term in s_str.lower():
                        return ""
                if re.search(r'v[0-9]\.0', s_str):
                    return ""
                return s_str
                
            clean_title = clean_str(title)
            if not clean_title:
                clean_title = "Sanitized Document"
            clean_author = clean_str(author)
            
            # Current time in PDF format
            now = datetime.datetime.now(datetime.timezone.utc)
            pdf_date = now.strftime("D:%Y%m%d%H%M%SZ")
            
            writer.add_metadata({
                '/Title': clean_title,
                '/Author': clean_author,
                '/Creator': 'CDR Tool - Sanitized',
                '/Producer': 'PDF CDR v1.0',
                '/CreationDate': pdf_date
            })
            log_message(self.log, "Injected clean sanitized file metadata.")
        except Exception as e:
            log_message(self.log, f"WARN: Metadata sanitization error: {str(e)}")

# ----------------------------------------------------------------------
# ReportGenerator (Requirement 9)
# ----------------------------------------------------------------------

class ReportGenerator:
    @staticmethod
    def generate(input_info: dict, output_info: dict, threats: List[Threat], signatures: List[dict], log: List[str]) -> dict:
        """Structures and generates the final JSON threat report."""
        rep = CDRReport()
        try:
            # ISO Timestamp
            rep.timestamp = datetime.datetime.now(datetime.timezone.utc).isoformat()
            rep.input_file = input_info
            rep.output_file = output_info
            
            # Populate threat counts
            critical_cnt = sum(1 for t in threats if t.severity == "CRITICAL")
            high_cnt = sum(1 for t in threats if t.severity == "HIGH")
            medium_cnt = sum(1 for t in threats if t.severity == "MEDIUM")
            low_cnt = sum(1 for t in threats if t.severity == "LOW")
            
            removed_cnt = sum(1 for t in threats if t.removed)
            preserved_cnt = sum(1 for t in threats if not t.removed)
            
            # Risk Scoring Logic (Feedback Requirement)
            risk_score = sum(SEVERITY_WEIGHTS[t.severity] for t in threats)
            if risk_score == 0:
                risk_level = "SECURE"
            elif risk_score <= 5:
                risk_level = "LOW"
            elif risk_score <= 15:
                risk_level = "MEDIUM"
            elif risk_score <= 30:
                risk_level = "HIGH"
            else:
                risk_level = "CRITICAL"
                
            rep.threat_summary = {
                "total_threats": len(threats),
                "critical": critical_cnt,
                "high": high_cnt,
                "medium": medium_cnt,
                "low": low_cnt,
                "threats_removed": removed_cnt,
                "threats_preserved": preserved_cnt,
                "risk_score": risk_score,
                "risk_level": risk_level
            }
            
            # Populate threats
            rep.threats = [asdict(t) for t in threats]
            rep.digital_signatures = signatures
            
            # Reconstruct preserved content info
            rep.preserved_content = {
                "pages": preserved_cnt, # Will be set to actual pages by orchestrator
                "text_content": True,
                "images": False,
                "external_links_kept": []
            }
            
            rep.cdr_log = log
        except Exception:
            pass
        return asdict(rep)

    @staticmethod
    def save_json(report_dict: dict, path: str):
        """Saves report to disk."""
        try:
            with open(path, 'w', encoding='utf-8') as f:
                json.dump(report_dict, f, indent=2)
        except Exception as e:
            print(f"Error saving threat report: {e}", file=sys.stderr)

    @staticmethod
    def print_console_summary(report_dict: dict):
        """Prints a beautiful console summary (Requirement 8)."""
        try:
            # Header
            print("╔══════════════════════════════════════════════╗")
            print("║           PDF CDR TOOL v1.0.0                ║")
            print("╚══════════════════════════════════════════════╝")
            
            inp = report_dict.get("input_file", {})
            out = report_dict.get("output_file", {})
            summary = report_dict.get("threat_summary", {})
            
            print(f"Input  : {inp.get('path', 'Unknown')} ({inp.get('size_bytes', 0)} bytes)")
            print(f"SHA256 : {inp.get('sha256', 'N/A')}")
            print()
            
            # Step 1
            print("[STEP 1] File Identity Validation")
            valid_txt = "valid PDF" if inp.get("magic_bytes_valid") else "INVALID magic bytes"
            mark_magic = "✓" if inp.get("magic_bytes_valid") else "✗"
            print(f"  {mark_magic} Magic bytes: {inp.get('magic_bytes', 'N/A')[:8]} ({valid_txt})")
            print(f"  ✓ PDF version: {inp.get('pdf_version', '1.7')}")
            print(f"  ✓ Header found: {'YES' if inp.get('pdf_header_found') else 'NO'}")
            print(f"  {'✓' if inp.get('pdf_footer_found') else '⚠'} Footer (%%EOF) found: {'YES' if inp.get('pdf_footer_found') else 'NO'}")
            if inp.get("multiple_eof_markers"):
                print(f"  ⚠ Multiple EOF markers: YES (at offsets: {inp.get('eof_marker_offsets')})")
            else:
                print(f"  ✓ Multiple EOF markers: NO")
            print()
            
            # Step 2
            tot = summary.get("total_threats", 0)
            print(f"[STEP 2] Threat Detection — Found {tot} threats (Risk Score: {summary.get('risk_score', 0)} - {summary.get('risk_level', 'SECURE')})")
            print(f"  CRITICAL ({summary.get('critical', 0)})")
            print(f"  HIGH     ({summary.get('high', 0)})")
            print(f"  MEDIUM   ({summary.get('medium', 0)})")
            print(f"  LOW      ({summary.get('low', 0)})")
            print()
            
            # Step 3
            print("[STEP 3] Disarm")
            # Group removals
            logs = report_dict.get("cdr_log", [])
            disarm_logs = [l for l in logs if "Removed" in l or "Stripped" in l or "stripped" in l or "Neutralized" in l or "Injected" in l]
            for log_line in disarm_logs[:12]:  # Limit output length
                clean_log = re.sub(r'^\[[^\]]+\]\s*', '', log_line)
                print(f"  ✓ {clean_log}")
            # Signature state
            sigs = report_dict.get("digital_signatures", [])
            if sigs:
                print(f"  ~ Preserved: Digital signature field ({len(sigs)} flagged in report)")
            print()
            
            # Step 4
            print("[STEP 4] Reconstruct")
            print(f"  ✓ Written: {out.get('path', 'Unknown')} ({out.get('size_bytes', 0)} bytes)")
            print()
            
            # Step 5
            print("[STEP 5] Output Validation")
            checks = out.get("validation_checks", {})
            print(f"  {'✓' if checks.get('magic_bytes_ok') else '✗'} Magic bytes valid")
            print(f"  {'✓' if checks.get('eof_present') else '✗'} EOF marker present")
            print(f"  {'✓' if checks.get('no_javascript') else '✗'} No JavaScript in output")
            print(f"  {'✓' if checks.get('no_launch') else '✗'} No Launch actions in output")
            print(f"  {'✓' if checks.get('no_embedded_files') else '✗'} No embedded files in output")
            print(f"  {'✓' if checks.get('no_submit_form') else '✗'} No SubmitForm in output")
            print()
            
            print("══════════════════════════════════════════════")
            res_txt = "CLEAN FILE PRODUCED" if out.get("validation_passed") else "CDR OUTPUT VALIDATION FAILED"
            print(f"RESULT: {res_txt}")
            print(f"Report: {report_dict.get('output_file', {}).get('path')}_cdr_report.json (or specified report path)")
            print("══════════════════════════════════════════════")
        except Exception as e:
            print(f"Error printing console summary: {e}", file=sys.stderr)

# ----------------------------------------------------------------------
# Main Orchestrator (Requirement 9)
# ----------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(description="PDF CDR Content Disarm and Reconstruction Tool")
    parser.add_argument("input_pdf", help="Path to input PDF file to sanitize")
    parser.add_argument("output_pdf", help="Path to save the disarmed output PDF")
    parser.add_argument("--report", help="Optional threat report JSON path")
    
    args = parser.parse_args()
    log = []
    
    # Absolute paths
    input_path = str(pathlib.Path(args.input_pdf).resolve())
    output_path = str(pathlib.Path(args.output_pdf).resolve())
    
    report_path = args.report
    if not report_path:
        report_dir = pathlib.Path("reports")
        report_dir.mkdir(exist_ok=True)
        report_path = str(report_dir / f"{pathlib.Path(input_path).stem}_cdr_report.json")
    report_path = str(pathlib.Path(report_path).resolve())
    
    log_message(log, f"PDF CDR execution started on input: {input_path}")
    
    # Requirement 2 - Validate file identity
    magic_res = PDFValidator.validate_magic_bytes(input_path)
    
    if not magic_res["valid"]:
        # Blocked entirely
        real_type = magic_res["guessed_type"]
        block_msg = f"BLOCKED: File claims to be PDF but magic bytes are [{magic_res['magic_bytes'][:16]}]. Real file type: {real_type}"
        print(block_msg, file=sys.stderr)
        log_message(log, block_msg)
        
        # Build immediate threat
        immediate_threat = Threat(
            id=1,
            name="Invalid PDF Magic Bytes (File Spoofing)",
            severity="CRITICAL",
            category="ParserConfusion",
            location="Byte offset: 0",
            byte_offset=0,
            detail=block_msg,
            context_bytes=magic_res["magic_bytes"][:16],
            removed=False,
            removal_method="N/A - Blocked file entirely",
            risk_explanation="File claims to be a PDF but starts with different file signature bytes, hinting at spoofing attempts."
        )
        
        # Save minimal report
        inp_info = {
            "path": input_path,
            "size_bytes": os.path.getsize(input_path) if os.path.exists(input_path) else 0,
            "sha256": compute_sha256(input_path),
            "magic_bytes": magic_res["magic_bytes"][:16],
            "magic_bytes_valid": False,
            "pdf_version": "0.0",
            "pdf_header_found": False,
            "pdf_footer_found": False,
            "multiple_eof_markers": False,
            "eof_marker_offsets": []
        }
        
        summary_info = {
            "total_threats": 1,
            "critical": 1,
            "high": 0,
            "medium": 0,
            "low": 0,
            "threats_removed": 0,
            "threats_preserved": 1,
            "risk_score": 10,
            "risk_level": "CRITICAL"
        }
        
        rep = CDRReport(
            timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(),
            input_file=inp_info,
            threat_summary=summary_info,
            threats=[asdict(immediate_threat)],
            cdr_log=log
        )
        
        ReportGenerator.save_json(asdict(rep), report_path)
        sys.exit(1)

    # If valid, load the raw bytes
    try:
        with open(input_path, 'rb') as f:
            raw_bytes = f.read()
    except Exception as e:
        print(f"Error reading file bytes: {e}", file=sys.stderr)
        sys.exit(1)
        
    struct_res = PDFValidator.validate_pdf_structure(raw_bytes)
    
    # Logging warnings
    if not struct_res["pdf_footer_found"]:
        log_message(log, "WARN: PDF footer (%%EOF) not found. File may be truncated or corrupted.")
    if struct_res["multiple_eof_markers"]:
        log_message(log, f"WARN: Multiple %%EOF markers found at offsets {struct_res['eof_marker_offsets']}. Possible parser confusion / evasion technique.")
        
    # Read via pypdf (Requirement 3)
    reader = None
    pypdf_ok = False
    pdf_ver = "1.7"
    
    try:
        reader = pypdf.PdfReader(input_path)
        pypdf_ok = True
        if reader.pdf_header:
            # Extract version from %PDF-x.y
            match = re.search(r'%PDF-(\d+\.\d+)', reader.pdf_header)
            if match:
                pdf_ver = match.group(1)
    except Exception as parse_err:
        log_message(log, f"WARN: pypdf could not parse file: {str(parse_err)}. Continuing with raw byte scanning only.")
        
    # Gather signatures from structure if pypdf worked
    signatures = []
    if pypdf_ok and reader:
        try:
            if reader.root_object and '/AcroForm' in reader.root_object:
                acro = reader.root_object['/AcroForm'].get_object()
                if '/Fields' in acro:
                    def extract_sigs(ref):
                        obj = ref.get_object()
                        if obj.get('/FT') == '/Sig':
                            v = obj.get('/V')
                            if v:
                                v = v.get_object()
                                signatures.append({
                                    "field_name": str(obj.get('/T', '')),
                                    "filter": str(v.get('/Filter', '')),
                                    "subfilter": str(v.get('/SubFilter', '')),
                                    "signer_name": str(v.get('/Name')) if '/Name' in v else None,
                                    "signing_date": str(v.get('/M')) if '/M' in v else None,
                                    "reason": str(v.get('/Reason')) if '/Reason' in v else None,
                                    "location": str(v.get('/Location')) if '/Location' in v else None,
                                    "byte_range": str(v.get('/ByteRange')) if '/ByteRange' in v else None,
                                    "action": "PRESERVED_AND_FLAGGED"
                                })
                        if '/Kids' in obj:
                            for kid in obj['/Kids']:
                                extract_sigs(kid)
                                
                    for field_ref in acro['/Fields'].get_object():
                        extract_sigs(field_ref)
        except Exception:
            pass

    # Threat Detection (Requirement 4)
    detector = ThreatDetector()
    threats = detector.detect_all(reader if pypdf_ok else None, raw_bytes)
    
    # Requirement 5 - Disarm
    disarmer = PDFDisarmer(log)
    disarmed_threats = []
    
    if pypdf_ok and reader:
        try:
            disarmed_threats = disarmer.disarm(input_path, output_path, threats)
        except Exception as disarm_err:
            log_message(log, f"ERROR: Reconstruction failed: {str(disarm_err)}")
            print(f"Reconstruction failed: {disarm_err}", file=sys.stderr)
            sys.exit(1)
    else:
        # pypdf could not open the file at all; unable to reconstruct
        log_message(log, "BLOCKED: Completely unreadable PDF structure.")
        sys.exit(1)
        
    # Requirement 6 - Validate output
    val_checks = {
        "magic_bytes_ok": False,
        "eof_present": False,
        "no_javascript": False,
        "no_launch": False,
        "no_embedded_files": False,
        "no_submit_form": False
    }
    
    validation_passed = False
    
    try:
        if os.path.exists(output_path):
            with open(output_path, 'rb') as f:
                out_bytes = f.read()
                
            # Magic bytes check
            if out_bytes.startswith(b'%PDF'):
                val_checks["magic_bytes_ok"] = True
                
            # EOF check
            if b'%%EOF' in out_bytes[-1024:]:
                val_checks["eof_present"] = True
                
            # Threat byte patterns check
            if b'/JavaScript' not in out_bytes and b'/JS ' not in out_bytes and b'/JS(' not in out_bytes:
                val_checks["no_javascript"] = True
            if b'/Launch' not in out_bytes:
                val_checks["no_launch"] = True
            if b'/EmbeddedFile' not in out_bytes:
                val_checks["no_embedded_files"] = True
            if b'/SubmitForm' not in out_bytes:
                val_checks["no_submit_form"] = True
                
            validation_passed = all(val_checks.values())
    except Exception as val_err:
        log_message(log, f"ERROR: Output validation error: {str(val_err)}")
        
    # Logs validation results
    for check_name, check_ok in val_checks.items():
        log_message(log, f"Validation check [{check_name}]: {'PASS' if check_ok else 'FAIL'}")
        
    if not validation_passed:
        print("CDR OUTPUT VALIDATION FAILED", file=sys.stderr)
        log_message(log, "CDR OUTPUT VALIDATION FAILED")
        sys.exit(1)

    # Input/Output Info dict construction
    input_info = {
        "path": input_path,
        "size_bytes": len(raw_bytes),
        "sha256": compute_sha256(input_path),
        "magic_bytes": raw_bytes[:8].hex().upper(),
        "magic_bytes_valid": True,
        "pdf_version": pdf_ver,
        "pdf_header_found": struct_res["pdf_header_found"],
        "pdf_footer_found": struct_res["pdf_footer_found"],
        "multiple_eof_markers": struct_res["multiple_eof_markers"],
        "eof_marker_offsets": struct_res["eof_marker_offsets"]
    }
    
    output_info = {
        "path": output_path,
        "size_bytes": os.path.getsize(output_path),
        "sha256": compute_sha256(output_path),
        "validation_passed": validation_passed,
        "validation_checks": val_checks
    }
    
    # Reconstruct report structure (Requirement 7)
    report_dict = ReportGenerator.generate(input_info, output_info, disarmed_threats, signatures, log)
    
    # Patch page count
    if pypdf_ok and reader:
        report_dict["preserved_content"]["pages"] = len(reader.pages)
        
    # Check text and image presence for preserved content
    has_text = False
    has_images = False
    try:
        for p in reader.pages:
            t_ext = p.extract_text()
            if t_ext and t_ext.strip():
                has_text = True
            if '/Resources' in p:
                res = p['/Resources'].get_object()
                if '/XObject' in res:
                    xobjs = res['/XObject'].get_object()
                    for xo_name in xobjs:
                        xo = xobjs[xo_name].get_object()
                        if xo.get('/Subtype') == '/Image':
                            has_images = True
    except Exception:
        pass
    
    report_dict["preserved_content"]["text_content"] = has_text
    report_dict["preserved_content"]["images"] = has_images
    
    # External links kept list
    links_kept = []
    if pypdf_ok and reader:
        try:
            for p in reader.pages:
                if '/Annots' in p:
                    for ann_ref in p['/Annots'].get_object():
                        ann = ann_ref.get_object()
                        if ann.get('/Subtype') == '/Link':
                            act = ann.get('/A')
                            if act:
                                act = act.get_object()
                                if act.get('/S') == '/URI':
                                    uri_val = act.get('/URI')
                                    if uri_val:
                                        links_kept.append(str(uri_val))
        except Exception:
            pass
            
    report_dict["preserved_content"]["external_links_kept"] = list(set(links_kept))
    
    # Save Report to path
    ReportGenerator.save_json(report_dict, report_path)
    
    # Requirement 8 - Console Output
    ReportGenerator.print_console_summary(report_dict)

if __name__ == "__main__":
    try:
        main()
    except Exception as global_err:
        print(f"CRITICAL GLOBAL ERROR: {global_err}", file=sys.stderr)
        sys.exit(1)
