import cvss
from typing import Dict, Any, List

def calculate_cvss_v3_from_metrics(metrics: Dict[str, str]) -> Dict[str, Any]:
    """
    Calculates official CVSS v3.1 Base Score, Severity, and Vector String 
    from a dictionary of CVSS metrics according to FIRST.org specification.
    """
    required_keys = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"]
    missing = [k for k in required_keys if k not in metrics]
    if missing:
        raise ValueError(f"Missing required CVSS v3.1 metric keys: {missing}")

    vector_string = f"CVSS:3.1/AV:{metrics['AV']}/AC:{metrics['AC']}/PR:{metrics['PR']}/UI:{metrics['UI']}/S:{metrics['S']}/C:{metrics['C']}/I:{metrics['I']}/A:{metrics['A']}"
    
    try:
        c = cvss.CVSS3(vector_string)
        scores = c.scores()
        severities = c.severities()
        
        base_score = scores[0]
        severity = severities[0].capitalize()
        
        return {
            "severity": severity,
            "cvss_score": float(base_score),
            "vector_string": vector_string
        }
    except Exception as e:
        raise ValueError(f"Invalid CVSS v3.1 metric vector combination '{vector_string}': {str(e)}")

def evaluate_and_filter_false_positives(raw_findings: List[Dict[str, Any]], recon_data: Dict[str, Any]) -> List[Dict[str, Any]]:
    """
    Intelligently evaluates raw inspection findings against Reconnaissance evidence 
    to filter out false positives and duplicates.
    """
    validated = []
    seen_ids = set()
    
    headers_info = recon_data.get("headers", {})
    present_headers = headers_info.get("present_security_headers", {})
    missing_headers = headers_info.get("missing_security_headers", [])
    
    for finding in raw_findings:
        finding_id = finding.get("id", "")
        evidence_key = finding.get("evidence_key", "")
        
        # 1. Deduplication check
        if finding_id in seen_ids:
            continue
            
        # 2. Evidence validation check against Recon context:
        # If finding claims a header is missing, verify it is ACTUALLY in missing_headers
        if evidence_key:
            if evidence_key in present_headers:
                # FALSE POSITIVE: Header is actually present on target server! Filter out.
                continue
            if evidence_key not in missing_headers and missing_headers:
                # FALSE POSITIVE: Evidence does not support the finding! Filter out.
                continue
                
        seen_ids.add(finding_id)
        validated.append(finding)
            
    return validated
