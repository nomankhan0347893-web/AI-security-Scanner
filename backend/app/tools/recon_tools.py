import httpx
import ssl
import socket
from urllib.parse import urlparse
from typing import Dict, Any, List

async def analyze_http_headers(target_url: str) -> Dict[str, Any]:
    """
    Performs a defensive HTTP response header audit on the target website URL.
    Checks for presence/absence of critical defense headers.
    """
    if not target_url.startswith("http://") and not target_url.startswith("https://"):
        target_url = f"https://{target_url}"
        
    security_headers = [
        "Strict-Transport-Security",
        "Content-Security-Policy",
        "X-Frame-Options",
        "X-Content-Type-Options",
        "Referrer-Policy",
        "Permissions-Policy"
    ]
    
    result = {
        "target_url": target_url,
        "status_code": None,
        "server_header": "Unknown",
        "present_security_headers": {},
        "missing_security_headers": [],
        "error": None
    }
    
    try:
        async with httpx.AsyncClient(timeout=10.0, follow_redirects=True, verify=False) as client:
            response = await client.get(target_url)
            result["status_code"] = response.status_code
            result["server_header"] = response.headers.get("Server", "Not Specified")
            
            for header in security_headers:
                if header in response.headers:
                    result["present_security_headers"][header] = response.headers[header]
                else:
                    result["missing_security_headers"].append(header)
                    
    except Exception as e:
        result["error"] = f"Failed to perform HTTP header check: {str(e)}"
        
    return result

def get_ssl_certificate_info(target_url: str) -> Dict[str, Any]:
    """
    Retrieves public SSL/TLS certificate metadata for HTTPS targets.
    """
    parsed = urlparse(target_url if "://" in target_url else f"https://{target_url}")
    hostname = parsed.hostname or target_url
    port = parsed.port or 443
    
    try:
        context = ssl.create_default_context()
        with socket.create_connection((hostname, port), timeout=5.0) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                return {
                    "issuer": dict(x[0] for x in cert.get("issuer", [])),
                    "subject": dict(x[0] for x in cert.get("subject", [])),
                    "version": cert.get("version"),
                    "notAfter": cert.get("notAfter"),
                    "notBefore": cert.get("notBefore"),
                    "valid": True
                }
    except Exception as e:
        return {
            "valid": False,
            "error": f"SSL Certificate evaluation error: {str(e)}"
        }

async def detect_technology_wappalyzer(target_url: str) -> Dict[str, Any]:
    """
    Analyzes response headers, HTML meta tags, and script signatures 
    to detect technologies, web servers, frameworks, and CMS.
    """
    if not target_url.startswith("http://") and not target_url.startswith("https://"):
        target_url = f"https://{target_url}"
        
    detected_tech = []
    
    try:
        async with httpx.AsyncClient(timeout=10.0, follow_redirects=True, verify=False) as client:
            res = await client.get(target_url)
            headers = res.headers
            html = res.text.lower()
            
            # 1. Server Signature Check
            server = headers.get("server", "").lower()
            if "nginx" in server:
                detected_tech.append({"name": "Nginx", "category": "Web Server"})
            elif "apache" in server:
                detected_tech.append({"name": "Apache", "category": "Web Server"})
            elif "cloudflare" in server:
                detected_tech.append({"name": "Cloudflare", "category": "CDN / Web Server"})

            # 2. X-Powered-By & Cookie Checks
            powered_by = headers.get("x-powered-by", "").lower()
            if "express" in powered_by:
                detected_tech.append({"name": "Express.js", "category": "Web Framework"})
            elif "php" in powered_by:
                detected_tech.append({"name": "PHP", "category": "Programming Language"})

            # 3. HTML Content Signatures
            if "wp-content" in html or "wp-includes" in html:
                detected_tech.append({"name": "WordPress", "category": "CMS"})
            if "react" in html or "_next" in html:
                detected_tech.append({"name": "React / Next.js", "category": "Frontend Framework"})
                
    except Exception as e:
        pass

    return {
        "detected_technologies": detected_tech
    }
