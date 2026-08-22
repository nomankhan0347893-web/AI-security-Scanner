from typing import TypedDict, List, Dict, Any, Optional

class ScannerState(TypedDict):
    """
    Centralized data state structure passed across all LangGraph nodes.
    """
    target_url: str
    is_authorized: bool
    verification_method: str
    verification_token: str
    recon_data: Dict[str, Any]
    raw_findings: List[Dict[str, Any]]
    confirmed_findings: List[Dict[str, Any]]
    report_markdown: str
    current_step: str
    errors: List[str]
