import asyncio
import time
from datetime import datetime, timezone

from fastapi import APIRouter, HTTPException

from meli_api.api.schemas import AnalyzeRequest, AnalyzeResponse, Decision
from meli_api.orchestrator.graph import run as orchestrator_run

router = APIRouter()


@router.get("/health")
def health():
    return {
        "status": "ok",
        "version": "1.0.0",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


@router.post("/analyze", response_model=AnalyzeResponse)
async def analyze(request: AnalyzeRequest):
    start = time.time()

    logs = [log.model_dump() for log in request.logs]

    try:
        # Corre el pipeline síncrono (LangGraph + agentes) en un hilo separado
        # para no bloquear el event loop de FastAPI
        state = await asyncio.to_thread(orchestrator_run, logs)
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Error en el pipeline: {exc}")

    final_logs = state.get("logs_report", [])
    elapsed_ms = round((time.time() - start) * 1000, 2)

    decisions = []
    for record in final_logs:
        mitre = record.get("mitre_summary") or {}
        decisions.append(Decision(
            action           = record.get("action", "MONITOR"),
            confidence       = round(float(record.get("confidence") or 0.0), 4),
            mitre_technique  = ", ".join(mitre.get("attck_ids", [])) or "N/A",
            kill_chain_phase = ", ".join(mitre.get("kill_chain_stages", [])) or "N/A",
            narrative        = record.get("narrative", ""),
        ))

    return AnalyzeResponse(
        threat_detected    = any(r.get("is_attack") for r in final_logs),
        total_logs         = len(final_logs),
        anomalies_found    = sum(1 for r in final_logs if r.get("is_attack")),
        decisions          = decisions,
        processing_time_ms = elapsed_ms,
    )
