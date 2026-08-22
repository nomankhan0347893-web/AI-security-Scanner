from ..core.state import ScannerState

async def orchestrator_agent(state: ScannerState) -> ScannerState:
    """
    Orchestrator Agent Node.
    Supervises pipeline progress, checks state completeness, and logs state transitions.
    """
    state["current_step"] = "orchestrator"
    
    # Gatekeeper check: Ensure authorization has passed
    if not state.get("is_authorized", False):
        state["errors"].append("Orchestrator Gatekeeper: Scan aborted because target authorization is false.")
        
    return state
