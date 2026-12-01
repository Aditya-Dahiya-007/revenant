# Architecture Overview

The system is built on a modular, synchronous pipeline ensuring no threat escapes detection before sanitization.

## Processing Pipeline
1. **Ingress & Telemetry**: File is ingested; a unique tracking UUID is assigned.
2. **Fast-Fail Engine**:
   - **IOC Extraction**: Regex-based extraction of IPs, Domains, URIs.
   - **YARA Scanner**: Scans against custom YARA rules.
   - **Threat Intel**: Local DB check for known malicious hashes.
3. **CDR Engines**:
   - Format-specific parsers (PDF, DOCX, XLSX, Images, ZIP) break the file into fundamental structures, purge active content, and rebuild structurally compliant versions.
4. **AI Risk Assessment**:
   - Heuristic correlation engine maps detected anomalies to dynamic risk scores.
5. **Policy Engine**:
   - Determines final disposition (ALLOW, QUARANTINE, REJECT) based on combined intelligence.
6. **Persistence Layer**:
   - All metadata, scan metrics, and IOCs are recorded in SQLite (`database/cdr_database.db`).
