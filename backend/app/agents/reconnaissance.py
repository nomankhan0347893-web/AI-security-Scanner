from ..core.state import ScannerState
from ..tools.recon_tools import analyze_http_headers, get_ssl_certificate_info, detect_technology_wappalyzer

async def reconnaissance_agent(state: ScannerState) -> ScannerState:
    """
    Reconnaissance Agent Node.
    Collects target configuration, technology stack via Wappalyzer signatures, 
    and HTTP/SSL headers, filtering out irrelevant noise.
    """
    state["current_step"] = "reconnaissance"
    target_url = state["target_url"]
    
    # Tool 1: Wappalyzer Technology Detection
    tech_data = await detect_technology_wappalyzer(target_url)
    
    # Tool 2: HTTP Security Headers Audit
    header_data = await analyze_http_headers(target_url)
    
    # Tool 3: SSL Certificate Evaluation
    ssl_data = get_ssl_certificate_info(target_url)
    
    # Filter and decide what is worth passing to Vulnerability Scanner
    state["recon_data"] = {
        "technologies": tech_data.get("detected_technologies", []),
        "headers": header_data,
        "ssl": ssl_data,
        "recommended_scan_tags": ["headers", "misconfig", "exposure", "ssl", "cves", "vulnerabilities"]
    }
    
    return state
