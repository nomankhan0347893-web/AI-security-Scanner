import os
import re
import json
import shutil
import subprocess
from urllib.parse import urljoin
from typing import List, Dict, Any

import httpx


def parse_cvss_vector(vector_str: str) -> Dict[str, str]:
    """
    Parses a standard CVSS v3.1 vector string (e.g. 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N')
    into a key-value metric dictionary.
    """
    metrics = {}
    if not vector_str:
        return metrics

    parts = vector_str.split("/")
    for part in parts:
        if ":" in part and not part.startswith("CVSS"):
            key, val = part.split(":", 1)
            if key in ["AV", "AC", "PR", "UI", "S", "C", "I", "A"]:
                metrics[key] = val
    return metrics


def run_http_security_checks(target_url: str) -> List[Dict[str, Any]]:
    """
    Performs live, target-specific HTTP/TLS configuration and exposure checks
    when the Nuclei binary is unavailable (e.g. serverless environments).
    """
    if not target_url.startswith(("http://", "https://")):
        target_url = f"https://{target_url}"

    findings: List[Dict[str, Any]] = []

    try:
        with httpx.Client(timeout=10.0, follow_redirects=True, verify=False) as client:
            resp = client.get(target_url)
            headers = resp.headers
            final_url = str(resp.url)

            # 1. Unencrypted HTTP transport check
            if final_url.startswith("http://"):
                findings.append({
                    "id": "SEC-TLS-001",
                    "title": "Unencrypted HTTP Transport (No HTTPS Redirect)",
                    "description": f"Target {final_url} serves traffic over unencrypted HTTP without redirecting to HTTPS, exposing data in transit to interception.",
                    "remediation": "Configure TLS/SSL certificates and enforce a permanent 301 redirect from HTTP to HTTPS.",
                    "cvss_metrics": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "H", "I": "L", "A": "N"},
                    "matched_at": final_url,
                })

            # 2. Missing Content-Security-Policy
            csp_val = headers.get("content-security-policy", "")
            if not csp_val:
                findings.append({
                    "id": "SEC-CSP-001",
                    "title": "Missing Content-Security-Policy (CSP)",
                    "description": f"Target {final_url} returned HTTP {resp.status_code} without a Content-Security-Policy header.",
                    "remediation": "Add 'Content-Security-Policy: default-src 'self'' to HTTP response headers.",
                    "cvss_metrics": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "L", "I": "N", "A": "N"},
                    "evidence_key": "Content-Security-Policy",
                    "matched_at": final_url,
                })

            # 3. Missing HSTS (relevant for HTTPS)
            if final_url.startswith("https://") and "strict-transport-security" not in headers:
                findings.append({
                    "id": "SEC-HSTS-002",
                    "title": "Missing HTTP Strict Transport Security (HSTS)",
                    "description": f"HTTPS endpoint {final_url} does not send a Strict-Transport-Security header, allowing protocol downgrade risks.",
                    "remediation": "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains' header.",
                    "cvss_metrics": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "N", "I": "L", "A": "N"},
                    "evidence_key": "Strict-Transport-Security",
                    "matched_at": final_url,
                })

            # 4. Missing Clickjacking Protection
            if "x-frame-options" not in headers and "frame-ancestors" not in csp_val.lower():
                findings.append({
                    "id": "SEC-CLK-003",
                    "title": "Missing Clickjacking Protection (X-Frame-Options)",
                    "description": f"Target {final_url} omits X-Frame-Options and CSP frame-ancestors, allowing it to be framed by third-party sites.",
                    "remediation": "Set 'X-Frame-Options: DENY' or 'Content-Security-Policy: frame-ancestors 'self''.",
                    "cvss_metrics": {"AV": "N", "AC": "L", "PR": "N", "UI": "R", "S": "U", "C": "N", "I": "L", "A": "N"},
                    "evidence_key": "X-Frame-Options",
                    "matched_at": final_url,
                })

            # 5. Missing X-Content-Type-Options
            if headers.get("x-content-type-options", "").lower() != "nosniff":
                findings.append({
                    "id": "SEC-MIME-004",
                    "title": "Missing X-Content-Type-Options (nosniff)",
                    "description": f"Target {final_url} does not enforce 'X-Content-Type-Options: nosniff', permitting MIME-type sniffing.",
                    "remediation": "Add 'X-Content-Type-Options: nosniff' to all HTTP responses.",
                    "cvss_metrics": {"AV": "N", "AC": "H", "PR": "N", "UI": "R", "S": "U", "C": "N", "I": "L", "A": "N"},
                    "evidence_key": "X-Content-Type-Options",
                    "matched_at": final_url,
                })

            # 6. Server / X-Powered-By Version Disclosure
            server_hdr = headers.get("server", "")
            powered_by = headers.get("x-powered-by", "")
            disclosed = []
            if re.search(r"/\d+\.\d+", server_hdr):
                disclosed.append(f"Server: {server_hdr}")
            if powered_by:
                disclosed.append(f"X-Powered-By: {powered_by}")
            if disclosed:
                findings.append({
                    "id": "SEC-INFO-005",
                    "title": "Server & Runtime Version Disclosure",
                    "description": f"Target {final_url} exposes software version metadata ({', '.join(disclosed)}), aiding targeted exploit reconnaissance.",
                    "remediation": "Suppress version tokens in the 'Server' header and remove 'X-Powered-By' from web server/framework configuration.",
                    "cvss_metrics": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "L", "I": "N", "A": "N"},
                    "matched_at": final_url,
                })

            # 7. Overly Permissive CORS Policy
            acao = headers.get("access-control-allow-origin", "")
            acac = headers.get("access-control-allow-credentials", "").lower()
            if acao == "*" and acac == "true":
                findings.append({
                    "id": "SEC-CORS-006",
                    "title": "Wildcard CORS with Credentials Enabled",
                    "description": f"Target {final_url} sets Access-Control-Allow-Origin: * alongside Access-Control-Allow-Credentials: true.",
                    "remediation": "Restrict Access-Control-Allow-Origin to an explicit allowlist of trusted origins.",
                    "cvss_metrics": {"AV": "N", "AC": "L", "PR": "N", "UI": "R", "S": "U", "C": "H", "I": "L", "A": "N"},
                    "matched_at": final_url,
                })
            elif acao == "*":
                findings.append({
                    "id": "SEC-CORS-007",
                    "title": "Permissive Wildcard CORS Header",
                    "description": f"Target {final_url} returns 'Access-Control-Allow-Origin: *', allowing any origin to read responses.",
                    "remediation": "Verify whether public cross-origin read access is intentional; otherwise restrict to trusted domains.",
                    "cvss_metrics": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "L", "I": "N", "A": "N"},
                    "matched_at": final_url,
                })

            # 8. Cookie Security Flags Check
            set_cookies = resp.headers.get_list("set-cookie")
            insecure_cookies = []
            for cookie in set_cookies:
                cookie_lower = cookie.lower()
                cookie_name = cookie.split("=", 1)[0].strip()
                missing_flags = []
                if "httponly" not in cookie_lower:
                    missing_flags.append("HttpOnly")
                if final_url.startswith("https://") and "secure" not in cookie_lower:
                    missing_flags.append("Secure")
                if "samesite" not in cookie_lower:
                    missing_flags.append("SameSite")
                if missing_flags:
                    insecure_cookies.append(f"{cookie_name} (missing {', '.join(missing_flags)})")
            if insecure_cookies:
                findings.append({
                    "id": "SEC-COOKIE-008",
                    "title": "Cookies Missing Security Attributes",
                    "description": f"Target {final_url} sets cookies without recommended flags: {'; '.join(insecure_cookies[:3])}.",
                    "remediation": "Set HttpOnly, Secure, and SameSite=Lax/Strict attributes on all session and sensitive cookies.",
                    "cvss_metrics": {"AV": "N", "AC": "H", "PR": "N", "UI": "R", "S": "U", "C": "L", "I": "L", "A": "N"},
                    "matched_at": final_url,
                })

            # 9. Lightweight Sensitive File Exposure Probes
            probes = [
                ("/.env", "SEC-EXP-009", "Exposed Environment File (.env)", lambda r: "=" in r.text and "<html" not in r.text.lower()),
                ("/.git/HEAD", "SEC-EXP-010", "Exposed Git Repository Metadata (.git/HEAD)", lambda r: "ref: refs/" in r.text),
            ]
            for path, fid, title, validator in probes:
                try:
                    probe_url = urljoin(final_url, path)
                    p_resp = client.get(probe_url, timeout=3.0)
                    if p_resp.status_code == 200 and validator(p_resp):
                        findings.append({
                            "id": fid,
                            "title": title,
                            "description": f"Sensitive path {probe_url} returned HTTP 200 with verifiable signature content.",
                            "remediation": f"Block public access to {path} at the web server or CDN level and rotate any exposed secrets.",
                            "cvss_metrics": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "H", "I": "N", "A": "N"},
                            "matched_at": probe_url,
                        })
                except Exception:
                    continue

    except Exception as e:
        findings.append({
            "id": "SEC-CONN-000",
            "title": "Target HTTP Probe Failed",
            "description": f"Unable to complete HTTP security probe against {target_url}: {str(e)}",
            "remediation": "Verify the target URL is reachable and accepts inbound HTTP/HTTPS connections.",
            "cvss_metrics": {"AV": "N", "AC": "H", "PR": "N", "UI": "N", "S": "U", "C": "N", "I": "N", "A": "L"},
            "matched_at": target_url,
        })

    return findings


def run_nuclei_scanner(target_url: str, selected_tags: List[str]) -> List[Dict[str, Any]]:
    """
    Executes Nuclei CLI baseline templates based on technologies selected by Recon Agent.
    Falls back to live HTTP/TLS security checks when Nuclei binary is unavailable.
    """
    nuclei_bin = shutil.which("nuclei") or (
        "C:\\tools\\nuclei\\nuclei.exe" if os.path.exists("C:\\tools\\nuclei\\nuclei.exe") else None
    )

    if nuclei_bin:
        try:
            tags_list = list(selected_tags) if selected_tags else ["headers", "misconfig", "exposure", "cves", "vulnerabilities"]
            for req_tag in ["headers", "misconfig", "exposure", "cves", "vulnerabilities"]:
                if req_tag not in tags_list:
                    tags_list.append(req_tag)
            tags_arg = ",".join(tags_list)

            cmd = [
                nuclei_bin,
                "-u", target_url,
                "-tags", tags_arg,
                "-jsonl",
                "-silent",
                "-disable-update-check",
                "-no-interactsh",
                "-rate-limit", "50",
                "-timeout", "5",
            ]
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=300)

            raw_findings = []
            if proc.stdout:
                for line in proc.stdout.splitlines():
                    if line.strip():
                        try:
                            item = json.loads(line)
                            info = item.get("info", {})
                            classification = info.get("classification", {})
                            cvss_metrics_str = classification.get("cvss-metrics", "") or info.get("cvss-metrics", "")

                            parsed_metrics = parse_cvss_vector(cvss_metrics_str)
                            if not parsed_metrics:
                                template_id = item.get("template-id", "").lower()
                                if "ssl" in template_id or "tls" in template_id:
                                    parsed_metrics = {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "H", "I": "N", "A": "N"}
                                elif "csp" in template_id:
                                    parsed_metrics = {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "L", "I": "N", "A": "N"}
                                elif "hsts" in template_id:
                                    parsed_metrics = {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "N", "I": "L", "A": "N"}
                                elif "clickjacking" in template_id or "frame" in template_id:
                                    parsed_metrics = {"AV": "N", "AC": "L", "PR": "N", "UI": "R", "S": "U", "C": "N", "I": "L", "A": "N"}
                                else:
                                    parsed_metrics = {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "L", "I": "L", "A": "N"}

                            raw_findings.append({
                                "id": item.get("template-id", "NUCLEI-FINDING"),
                                "title": info.get("name", "Security Misconfiguration"),
                                "description": info.get("description", "Nuclei template match."),
                                "remediation": info.get("remediation", "Apply vendor security patches."),
                                "cvss_metrics": parsed_metrics,
                                "matched_at": item.get("matched-at", target_url),
                            })
                        except json.JSONDecodeError:
                            continue
            if raw_findings:
                return raw_findings
        except Exception as e:
            print(f"Nuclei Execution Error: {e}")

    return run_http_security_checks(target_url)
