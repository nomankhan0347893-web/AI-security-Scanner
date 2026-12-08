import uuid
import json
import asyncio
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from typing import Dict, Any

from .models.schemas import ScanRequest, ScanResponse
from .core.state import ScannerState
from .core.graph import scanner_graph

app = FastAPI(
    title="AI Security Scanner Agent API",
    description="Multi-agent security configuration assessment & reporting engine built with LangGraph & FastAPI",
    version="1.0.0"
)

# Enable CORS for frontend clients (Avoid '*' when allow_credentials=True)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000", "http://localhost:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# In-memory store for active and completed scan states
scan_db: Dict[str, Dict[str, Any]] = {}

async def run_scan_pipeline(scan_id: str, initial_state: ScannerState):
    """
    Executes the compiled LangGraph state graph pipeline asynchronously.
    """
    try:
        async for output in scanner_graph.astream(initial_state):
            for node_name, updated_state in output.items():
                scan_db[scan_id]["state"] = updated_state
                scan_db[scan_id]["logs"].append({
                    "step": node_name,
                    "status": "completed",
                    "current_step": updated_state.get("current_step", node_name)
                })
        scan_db[scan_id]["status"] = "completed"
    except Exception as e:
        scan_db[scan_id]["status"] = "failed"
        scan_db[scan_id]["error"] = str(e)

@app.get("/")
async def root():
    return {"message": "AI Security Scanner Agent API is running", "docs": "/docs"}

@app.post("/api/scan", response_model=ScanResponse)
async def start_scan(request: ScanRequest):
    """
    Initiates a new multi-agent scan session for the specified target URL.
    """
    scan_id = str(uuid.uuid4())
    
    initial_state: ScannerState = {
        "target_url": request.target_url,
        "is_authorized": False,
        "verification_method": "DNS_TXT",
        "verification_token": request.verification_token or f"ai-security-token={scan_id[:8]}",
        "recon_data": {},
        "raw_findings": [],
        "confirmed_findings": [],
        "report_markdown": "",
        "current_step": "authorization",
        "errors": []
    }
    
    scan_db[scan_id] = {
        "scan_id": scan_id,
        "target_url": request.target_url,
        "status": "in_progress",
        "state": initial_state,
        "logs": [{"step": "authorization", "status": "started", "current_step": "authorization"}]
    }
    
    # Launch pipeline execution in background
    asyncio.create_task(run_scan_pipeline(scan_id, initial_state))
    
    return ScanResponse(
        scan_id=scan_id,
        status="in_progress",
        target_url=request.target_url,
        findings_count=0,
        report_markdown=None
    )

def _format_scan_payload(scan_id: str, target_url: str, status: str, state: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "scan_id": scan_id,
        "target_url": target_url,
        "status": status,
        "current_step": state.get("current_step", "unknown"),
        "is_authorized": state.get("is_authorized", False),
        "recon_data": state.get("recon_data", {}),
        "confirmed_findings": state.get("confirmed_findings", []),
        "report_markdown": state.get("report_markdown", ""),
        "errors": state.get("errors", [])
    }

@app.post("/api/scan/run")
async def run_scan_stream(request: ScanRequest, req: Request):
    """
    Stateless single-request SSE endpoint for serverless deployments (e.g. Vercel).
    Executes the LangGraph pipeline and streams full state updates without in-memory storage.
    """
    scan_id = str(uuid.uuid4())
    initial_state: ScannerState = {
        "target_url": request.target_url,
        "is_authorized": False,
        "verification_method": "DNS_TXT",
        "verification_token": request.verification_token or f"ai-security-token={scan_id[:8]}",
        "recon_data": {},
        "raw_findings": [],
        "confirmed_findings": [],
        "report_markdown": "",
        "current_step": "authorization",
        "errors": []
    }

    async def event_generator():
        latest_state: Dict[str, Any] = dict(initial_state)
        yield f"data: {json.dumps(_format_scan_payload(scan_id, request.target_url, 'in_progress', latest_state))}\n\n"

        try:
            async for output in scanner_graph.astream(initial_state):
                if await req.is_disconnected():
                    return
                for _, updated_state in output.items():
                    latest_state = updated_state
                    yield f"data: {json.dumps(_format_scan_payload(scan_id, request.target_url, 'in_progress', latest_state))}\n\n"

            final_status = "failed" if latest_state.get("errors") and not latest_state.get("is_authorized", True) else "completed"
            yield f"data: {json.dumps(_format_scan_payload(scan_id, request.target_url, final_status, latest_state))}\n\n"
        except Exception as e:
            latest_state.setdefault("errors", []).append(str(e))
            yield f"data: {json.dumps(_format_scan_payload(scan_id, request.target_url, 'failed', latest_state))}\n\n"

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )

@app.get("/api/scan/{scan_id}")
async def get_scan_status(scan_id: str):
    """
    Retrieves the current state and findings of an ongoing or completed scan.
    """
    if scan_id not in scan_db:
        raise HTTPException(status_code=404, detail="Scan ID not found")
        
    record = scan_db[scan_id]
    state = record.get("state", {})
    
    return {
        "scan_id": scan_id,
        "target_url": record.get("target_url"),
        "status": record.get("status"),
        "current_step": state.get("current_step", "unknown"),
        "is_authorized": state.get("is_authorized", False),
        "recon_data": state.get("recon_data", {}),
        "confirmed_findings": state.get("confirmed_findings", []),
        "report_markdown": state.get("report_markdown", ""),
        "errors": state.get("errors", [])
    }

@app.get("/api/scan/stream/{scan_id}")
async def stream_scan_progress(scan_id: str, request: Request):
    """
    Server-Sent Events (SSE) streaming endpoint delivering real-time progress updates.
    """
    if scan_id not in scan_db:
        raise HTTPException(status_code=404, detail="Scan ID not found")

    async def event_generator():
        last_step = ""
        while True:
            # Clean disconnect check for SSE
            if await request.is_disconnected():
                break

            record = scan_db.get(scan_id, {})
            status = record.get("status", "unknown")
            state = record.get("state", {})
            current_step = state.get("current_step", "")
            
            if current_step != last_step or status in ["completed", "failed"]:
                last_step = current_step
                payload = {
                    "scan_id": scan_id,
                    "status": status,
                    "current_step": current_step,
                    "is_authorized": state.get("is_authorized", False),
                    "confirmed_findings_count": len(state.get("confirmed_findings", [])),
                    "report_available": bool(state.get("report_markdown"))
                }
                yield f"data: {json.dumps(payload)}\n\n"
                
            if status in ["completed", "failed"]:
                break
                
            await asyncio.sleep(1)

    return StreamingResponse(event_generator(), media_type="text/event-stream")