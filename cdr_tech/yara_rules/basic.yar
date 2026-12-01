rule Suspicious_Macro {
    meta:
        description = "Detects possible VBA macro structures"
        severity = "MEDIUM"
        author = "CDR Team"
    strings:
        $vba1 = "vbaProject" ascii wide
        $vba2 = "AutoOpen" ascii wide nocase
        $vba3 = "Document_Open" ascii wide nocase
    condition:
        $vba1 and (any of ($vba2, $vba3))
}

rule Suspicious_PDF_JS {
    meta:
        description = "Detects embedded JavaScript in PDF"
        severity = "HIGH"
        author = "CDR Team"
    strings:
        $js1 = "/JS" ascii wide
        $js2 = "/JavaScript" ascii wide
        $js3 = "eval(" ascii wide
    condition:
        any of them
}

rule Malicious_Domain_Test {
    meta:
        description = "Detects a test malicious domain"
        severity = "CRITICAL"
        author = "CDR Team"
    strings:
        $domain1 = "malicious.com" ascii wide
    condition:
        any of them
}