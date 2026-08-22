import httpx
from typing import Dict, Any

async def verify_dns_txt_record(domain: str, expected_token: str) -> Dict[str, Any]:
    """
    Checks if a domain's TXT records contain the required verification token.
    For local testing, localhost and 127.0.0.1 pass automatically.
    """
    clean_domain = domain.replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]
    
    if clean_domain in ["localhost", "127.0.0.1"]:
        return {
            "is_authorized": True,
            "method": "DNS_TXT",
            "message": f"Localhost development target '{clean_domain}' automatically authorized."
        }
        
    # Standard DNS query endpoint simulation using HTTPS DNS-over-HTTPS (DoH)
    doh_url = f"https://cloudflare-dns.com/dns-query?name={clean_domain}&type=TXT"
    headers = {"Accept": "application/dns-json"}
    
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            response = await client.get(doh_url, headers=headers)
            if response.status_code == 200:
                data = response.json()
                answers = data.get("Answer", [])
                for answer in answers:
                    txt_data = answer.get("data", "")
                    if expected_token in txt_data:
                        return {
                            "is_authorized": True,
                            "method": "DNS_TXT",
                            "message": f"Verified DNS TXT token for {clean_domain}."
                        }
        return {
            "is_authorized": False,
            "method": "DNS_TXT",
            "message": f"Verification token '{expected_token}' not found in DNS TXT records for {clean_domain}."
        }
    except Exception as e:
        return {
            "is_authorized": False,
            "method": "DNS_TXT",
            "message": f"DNS verification lookup failed: {str(e)}"
        }

async def verify_http_token_file(domain: str, expected_token: str) -> Dict[str, Any]:
    """
    Checks if https://<domain>/.well-known/security-token.txt contains the expected token.
    """
    clean_domain = domain.replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]
    
    if clean_domain in ["localhost", "127.0.0.1"]:
        return {
            "is_authorized": True,
            "method": "HTTP_FILE",
            "message": f"Localhost development target '{clean_domain}' automatically authorized."
        }

    target_url = f"https://{clean_domain}/.well-known/security-token.txt"
    try:
        async with httpx.AsyncClient(timeout=5.0, follow_redirects=True) as client:
            response = await client.get(target_url)
            if response.status_code == 200 and expected_token in response.text:
                return {
                    "is_authorized": True,
                    "method": "HTTP_FILE",
                    "message": f"Verified security token file at {target_url}."
                }
        return {
            "is_authorized": False,
            "method": "HTTP_FILE",
            "message": f"Token file at {target_url} returned HTTP {response.status_code} or token mismatch."
        }
    except Exception as e:
        return {
            "is_authorized": False,
            "method": "HTTP_FILE",
            "message": f"HTTP token verification request failed: {str(e)}"
        }
