# Configuration for CDR Platform

class Config:
    # Versioning
    SCHEMA_VERSION = "1.1"
    ENGINE_VERSION = "2.0"
    PIPELINE_VERSION = "1.1"
    
    # Environment Modes: offline, online, hybrid
    MODE = "offline"
    
    # Platform Information
    PLATFORM_NAME = "Enterprise CDR"
    REPORT_FORMAT = "json"
    
    # Directories
    UPLOAD_FOLDER = 'uploads'
    OUTPUT_FOLDER = 'outputs'
    QUARANTINE_FOLDER = 'quarantine'
    REPORT_FOLDER = 'reports'
    
    # Security limits
    MAX_CONTENT_LENGTH = 50 * 1024 * 1024
