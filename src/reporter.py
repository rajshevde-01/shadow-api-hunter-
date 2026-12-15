import json
from datetime import datetime

def generate_report(results):
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"api_security_report_{timestamp}.json"
    
    report = {
        "generated_at": timestamp,
        "summary": {
            "total_processed": results['total_requests'],
            "unique_shadow_endpoints": len(results['shadow_endpoints']),
            "total_pii_alerts": len(results['pii_leaks'])
        },
        "shadow_endpoints": dict(results['shadow_endpoints']),
        "pii_leaks": results['pii_leaks'][:100] # Limit to top 100
    }

    with open(filename, 'w') as f:
        json.dump(report, f, indent=4)
    
    return filename