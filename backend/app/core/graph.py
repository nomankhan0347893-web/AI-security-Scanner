from langgraph.graph import StateGraph, END
from .state import ScannerState
from ..agents.authorization import authorization_agent
from ..agents.orchestrator import orchestrator_agent
from ..agents.reconnaissance import reconnaissance_agent
from ..agents.vulnerability import vulnerability_scanning_agent
from ..agents.triage import triage_agent
from ..agents.reporting import reporting_agent

def create_scanner_graph():
    """
    Constructs and compiles the full multi-agent StateGraph pipeline using LangGraph.
    """
    workflow = StateGraph(ScannerState)
    
    # 1. Register Agent Nodes
    workflow.add_node("authorization", authorization_agent)
    workflow.add_node("orchestrator", orchestrator_agent)
    workflow.add_node("reconnaissance", reconnaissance_agent)
    workflow.add_node("vulnerability_scanning", vulnerability_scanning_agent)
    workflow.add_node("triage", triage_agent)
    workflow.add_node("reporting", reporting_agent)
    
    # 2. Define Entry Point and Conditional Verification Gate
    workflow.set_entry_point("authorization")
    
    def authorization_gate(state: ScannerState) -> str:
        """Enforces that execution halts immediately if authorization fails."""
        if state.get("is_authorized", False):
            return "orchestrator"
        return END

    workflow.add_conditional_edges("authorization", authorization_gate)
    
    # 3. Connect Sequential Execution Edges
    workflow.add_edge("orchestrator", "reconnaissance")
    workflow.add_edge("reconnaissance", "vulnerability_scanning")
    workflow.add_edge("vulnerability_scanning", "triage")
    workflow.add_edge("triage", "reporting")
    workflow.add_edge("reporting", END)
    
    return workflow.compile()

# Compile global state graph instance
scanner_graph = create_scanner_graph()
