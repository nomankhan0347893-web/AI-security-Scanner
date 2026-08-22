from ..core.state import ScannerState
from ..tools.triage_tools import calculate_cvss_v3_from_metrics, evaluate_and_filter_false_positives

async def triage_agent(state: ScannerState) -> ScannerState:
    """
    Analysis & Triage Agent Node.
    Evaluates raw scanner findings against Reconnaissance evidence to remove false positives,
    and calculates official CVSS v3.1 scores from finding-specific metric vectors.
    """
    state["current_step"] = "triage"
    raw = state.get("raw_findings", [])
    recon = state.get("recon_data", {})
    
    # 1. Genuine evidence-backed false positive filtering against Recon context
    validated_findings = evaluate_and_filter_false_positives(raw, recon)
    
    confirmed = []
    for item in validated_findings:
        # Extract finding-specific CVSS metrics dictionary
        metrics = item.get("cvss_metrics")
        if not metrics:
            metrics = {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "L", "I": "N", "A": "N"}
            
        # Calculate official CVSS v3.1 Base Score & Vector String
        cvss_res = calculate_cvss_v3_from_metrics(metrics)
        
        confirmed.append({
            "id": item.get("id", "SEC-UNKNOWN"),
            "title": item.get("title"),
            "severity": cvss_res["severity"],
            "cvss_score": cvss_res["cvss_score"],
            "vector_string": cvss_res["vector_string"],
            "description": item.get("description"),
            "remediation": item.get("remediation")
        })
        
    state["confirmed_findings"] = confirmed
    return state
