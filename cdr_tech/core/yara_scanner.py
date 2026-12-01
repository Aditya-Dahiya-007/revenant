import os
import yara
import glob
from typing import List, Dict, Any

class YaraScanner:
    """
    Modular YARA scanning engine.
    Compiles rules from the yara_rules directory and scans files.
    """
    def __init__(self, rules_dir: str = 'yara_rules'):
        self.rules_dir = rules_dir
        self.rules = None
        self._load_rules()
        
    def _load_rules(self):
        """Loads and compiles all .yar or .yara files in the rules directory."""
        if not os.path.exists(self.rules_dir):
            os.makedirs(self.rules_dir, exist_ok=True)
            return
            
        filepaths = {}
        for ext in ('**/*.yar', '**/*.yara'):
            for path in glob.glob(os.path.join(self.rules_dir, ext), recursive=True):
                # Use filename as namespace
                namespace = os.path.splitext(os.path.basename(path))[0]
                filepaths[namespace] = path
                
        if filepaths:
            try:
                self.rules = yara.compile(filepaths=filepaths)
            except yara.Error as e:
                print(f"Error compiling YARA rules: {e}")
                self.rules = None

    def scan_file(self, filepath: str) -> List[Dict[str, Any]]:
        """
        Scans a file against the loaded YARA rules.
        Returns a list of match dictionaries containing metadata and tags.
        """
        if not self.rules:
            self._load_rules()
            
        if not self.rules or not os.path.exists(filepath):
            return []
            
        try:
            matches = self.rules.match(filepath)
            
            results = []
            for match in matches:
                results.append({
                    "rule": match.rule,
                    "namespace": match.namespace,
                    "tags": match.tags,
                    "meta": match.meta
                })
            return results
            
        except yara.Error as e:
            print(f"Error scanning file with YARA: {e}")
            return []
