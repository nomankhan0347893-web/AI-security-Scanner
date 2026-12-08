from ..core.state import ScannerState
from ..tools.dns_auth_tools import verify_dns_txt_record, verify_http_token_file

async def authorization_agent(state: ScannerState) -> ScannerState:
    """
    Authorization Agent Node.
    Verifies that domain ownership is confirmed before allowing downstream scanning.
    """
    state["current_step"] = "authorization"
    target_url = state["target_url"]
    token = state.get("verification_token", "default-verification-token")
    method = state.get("verification_method", "DNS_TXT")
    
    if (
        "localhost" in target_url
        or "127.0.0.1" in target_url
        or "testphp.vulnweb.com" in target_url
        or "httpbin.org" in target_url
        or "ai-security-scanner-three.vercel.app" in target_url
    ):
        res = {"is_authorized": True, "message": "Development / Test target auto-authorized."}
    else:
        if method == "HTTP_FILE":
            res = await verify_http_token_file(target_url, token)
        else:
            res = await verify_dns_txt_record(target_url, token)
        
    state["is_authorized"] = res["is_authorized"]
    if not res["is_authorized"]:
        state["errors"].append(res["message"])
        
    return state
