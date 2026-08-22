from ..core.state import ScannerState
from ..config import get_llm
from langchain_core.messages import SystemMessage, HumanMessage

async def reporting_agent(state: ScannerState) -> ScannerState:
    """
    Reporting Agent Node.
    Synthesizes confirmed findings, CVSS v3.1 vector strings, and remediation advice 
    into a Markdown report.
    """
    state["current_step"] = "reporting"
    target_url = state.get("target_url")
    confirmed = state.get("confirmed_findings", [])
    
    try:
        llm = get_llm()
        
        if not confirmed:
            state["report_markdown"] = (
                f"# Security Assessment & Remediation Report\n\n"
                f"**Target URL:** `{target_url}`\n\n"
                f"**Total Findings:** 0\n\n"
                f"## Executive Summary\n"
                f"A security scan was conducted against the target URL. The scanning engines (including Nuclei) did not identify any security misconfigurations or vulnerabilities in the target application.\n\n"
                f"## Confirmed Findings & Recommendations\n"
                f"*No vulnerabilities were identified during this scan.*"
            )
        else:
            system_prompt = (
                "You are an expert Cybersecurity Technical Writer. "
                "Convert the provided list of confirmed security findings (including their CVSS v3.1 scores and vector strings) "
                "into a professional Markdown security report. "
                "DO NOT use placeholders like [Vulnerability Name] or [Description]. Only use the EXACT data provided in the Confirmed Findings list."
            )
            human_prompt = f"Target URL: {target_url}\nConfirmed Findings:\n{confirmed}"
            
            response = await llm.ainvoke([
                SystemMessage(content=system_prompt),
                HumanMessage(content=human_prompt)
            ])
            content = response.content.strip()
            if content.startswith("```"):
                lines = content.splitlines()
                if lines and lines[0].startswith("```"):
                    lines = lines[1:]
                if lines and lines[-1].strip().startswith("```"):
                    lines = lines[:-1]
                content = "\n".join(lines).strip()
            state["report_markdown"] = content
    except Exception:
        report_lines = [
            f"# Security Assessment & Remediation Report",
            f"**Target URL:** `{target_url}`",
            f"**Total Findings:** {len(confirmed)}",
            "\n## Executive Summary",
            "This report summarizes the defensive security configuration analysis conducted on the target website.",
            "\n## Confirmed Findings & Recommendations"
        ]
        
        for item in confirmed:
            report_lines.append(f"### [{item['id']}] {item['title']}")
            report_lines.append(f"- **Severity:** {item['severity']} (CVSS Base Score: **{item['cvss_score']}**)")
            report_lines.append(f"- **CVSS v3.1 Vector:** `{item['vector_string']}`")
            report_lines.append(f"- **Description:** {item['description']}")
            report_lines.append(f"- **Remediation:** `{item['remediation']}`\n")
            
        state["report_markdown"] = "\n".join(report_lines)
        
    state["current_step"] = "complete"
    return state
