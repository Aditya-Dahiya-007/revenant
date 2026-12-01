import re
from typing import List, Dict

class IOCExtractor:
    """
    Modular IOC Extraction Framework.
    Extracts URLs, Domains, IPs, Emails, Hashes, Registry Keys, Base64 blobs, and Crypto Wallets.
    """
    
    # Regex patterns for various IOCs
    PATTERNS = {
        'URL': r'(?i)\b(?:https?|ftp|smb|ldap)://(?:(?:[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?\.)+(?:[A-Z]{2,6}\.?|[A-Z0-9-]{2,}\.?)|localhost|\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?::\d+)?(?:/?|[/?]\S+)',
        'Domain': r'(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|edu|gov|mil|int|biz|info|name|pro|aero|coop|museum|arpa|local|onion|[a-z]{2})\b',
        'IPv4': r'\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b',
        'IPv6': r'\b(?:[A-F0-9]{1,4}:){7}[A-F0-9]{1,4}\b|\b(?:[A-F0-9]{1,4}:){1,7}:|\b:(?::[A-F0-9]{1,4}){1,7}\b',
        'Email': r'(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b',
        'MD5': r'(?i)\b[a-f0-9]{32}\b',
        'SHA1': r'(?i)\b[a-f0-9]{40}\b',
        'SHA256': r'(?i)\b[a-f0-9]{64}\b',
        'RegistryKey': r'(?i)\b(?:HKEY_LOCAL_MACHINE|HKLM|HKEY_CURRENT_USER|HKCU|HKEY_CLASSES_ROOT|HKCR|HKEY_USERS|HKU|HKEY_CURRENT_CONFIG|HKCC)\\[^\s]+',
        'PowerShell': r'(?i)(?:powershell(?:\.exe)?|pwsh(?:\.exe)?)\s+(?:-nop(?:rofile)?\s+)?(?:-w(?:indowstyle)?\s+hidden\s+)?(?:-ep\s+bypass\s+)?(?:-e(?:nc)?(?:odedcommand)?\s+[a-zA-Z0-9+/=]+|\s+-c(?:ommand)?\s+)',
        'CryptoWallet_BTC': r'\b(?:1|3|bc1)[a-zA-HJ-NP-Z0-9]{25,39}\b',
        'CryptoWallet_ETH': r'\b0x[a-fA-F0-9]{40}\b'
    }

    @classmethod
    def extract_all(cls, text_blob: str) -> List[Dict[str, str]]:
        """
        Scans a text blob for all supported IOC types.
        Returns a deduplicated list of IOC dictionaries.
        """
        if not text_blob or not isinstance(text_blob, str):
            return []
            
        iocs = []
        seen = set()
        
        for ioc_type, pattern in cls.PATTERNS.items():
            matches = re.finditer(pattern, text_blob)
            for match in matches:
                value = match.group(0).strip()
                
                # Deduplication key
                key = f"{ioc_type}:{value.lower()}"
                if key not in seen:
                    seen.add(key)
                    iocs.append({
                        "type": ioc_type,
                        "value": value
                    })
                    
        return iocs
