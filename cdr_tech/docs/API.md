# API Reference

The CDR Platform exposes RESTful APIs for integration with automated pipelines (e.g., SOAR, SIEM, or email gateways).

## `POST /api/scan`
Upload a file for deep scanning and CDR sanitization.
**Content-Type**: `multipart/form-data`
**Parameters**:
- `file`: The file binary to process.

**Response**:
Returns a detailed JSON object containing the risk score, threat breakdown, MITRE ATT&CK mapping, and sanitization status.

## `GET /api/stats`
Retrieve live enterprise threat statistics and telemetry.
