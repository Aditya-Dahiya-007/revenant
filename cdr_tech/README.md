# Enterprise CDR Platform

An advanced, 100% offline-compatible Content Disarm and Reconstruction (CDR) platform. This system sanitizes inbound files by neutralizing active threats (e.g., embedded scripts, macros, polyglots) and rebuilding clean versions of the files for secure delivery.

## Key Features
- **100% Offline Capable**: Designed for air-gapped systems and highly secure environments. No external APIs or telemetry required.
- **AI Threat Assessment**: Rule-based AI engine provides detailed explanations and automated risk scoring.
- **Enterprise Dashboard**: Real-time analytics and MITRE ATT&CK mapping via SQLite.
- **Deep File Sanitization**: Custom parsers for Office macros, PDF JavaScript, and Polyglot Images.
- **Analyst Threat Vault**: Investigate blocked payloads, view IOCs, and manage quarantined files.

## Documentation
- [Installation Guide](docs/INSTALLATION.md)
- [Offline Deployment](docs/OFFLINE_DEPLOYMENT.md)
- [User Guide](docs/USER_GUIDE.md)
- [API Reference](docs/API.md)
- [Architecture Overview](docs/ARCHITECTURE.md)
- [Troubleshooting](docs/TROUBLESHOOTING.md)
