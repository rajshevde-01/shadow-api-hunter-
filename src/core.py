import re
import math
from collections import defaultdict

class ShadowAnalyzer:
    def __init__(self, config):
        self.config = config
        self.known_routes = set(config.get('known_endpoints', []))
        self.pii_patterns = {k: re.compile(v) for k, v in config.get('pii_patterns', {}).items()}
        self.ignored_ext = config.get('ignored_extensions', [])

    def _calculate_entropy(self, text):
        if not text: return 0
        probs = [float(text.count(c)) / len(text) for c in dict.fromkeys(list(text))]
        return -sum([p * math.log(p) / math.log(2.0) for p in probs])

    def process_line(self, line, fmt):
        # Simplified CLF parser for demonstration
        # Standard: 127.0.0.1 - - [01/Jan/2023:00:00:01 +0000] "GET /api/v2/secret HTTP/1.1" 200
        pattern = r'"(GET|POST|PUT|DELETE|PATCH) (\S+) HTTP'
        match = re.search(pattern, line)
        if not match: return None
        
        method, path = match.groups()
        clean_path = path.split('?')[0]
        query_str = path.split('?')[1] if '?' in path else ""

        if any(clean_path.endswith(ext) for ext in self.ignored_ext):
            return None

        pii_found = []
        for label, regex in self.pii_patterns.items():
            if regex.search(path):
                pii_found.append(label)

        is_shadow = clean_path not in self.known_routes
        entropy = self._calculate_entropy(query_str)

        return {
            "method": method,
            "path": clean_path,
            "is_shadow": is_shadow,
            "pii": pii_found,
            "high_entropy": entropy > self.config['global']['entropy_threshold']
        }

    def process_file(self, filepath, fmt):
        summary = {"shadow_endpoints": defaultdict(int), "pii_leaks": [], "total_requests": 0}
        with open(filepath, 'r') as f:
            for line in f:
                summary["total_requests"] += 1
                res = self.process_line(line, fmt)
                if res:
                    if res['is_shadow']:
                        summary["shadow_endpoints"][res['path']] += 1
                    if res['pii'] or res['high_entropy']:
                        summary["pii_leaks"].append(res)
        return summary