from pydantic import BaseModel, Field, HttpUrl
from typing import List, Dict, Any, Optional

class ScanRequest(BaseModel):
    target_url: str = Field(..., example="https://example.com", description="Target website URL to analyze")
    verification_token: Optional[str] = Field(None, description="Domain authorization verification token")

class Finding(BaseModel):
    id: str = Field(..., description="Unique vulnerability identifier")
    title: str = Field(..., description="Short title of the finding")
    severity: str = Field(..., description="Severity level: Low, Medium, High, Critical")
    cvss_score: float = Field(..., ge=0.0, le=10.0, description="CVSS v3.1 score")
    description: str = Field(..., description="Detailed description of the issue")
    remediation: str = Field(..., description="Actionable fix or mitigation steps")

class ReconData(BaseModel):
    target_url: str
    status_code: Optional[int] = None
    server_header: Optional[str] = None
    missing_security_headers: List[str] = []
    detected_technologies: List[str] = []

class ScanResponse(BaseModel):
    scan_id: str
    status: str
    target_url: str
    findings_count: int
    report_markdown: Optional[str] = None
