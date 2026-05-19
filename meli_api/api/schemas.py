from typing import Literal, Optional
from pydantic import BaseModel, Field


class LogRecord(BaseModel):
    network_packet_size: Optional[int]   = None
    protocol_type:       Optional[str]   = None
    login_attempts:      Optional[int]   = None
    session_duration:    Optional[float] = None
    encryption_used:     Optional[str]   = None
    ip_reputation_score: Optional[float] = None
    failed_logins:       Optional[int]   = None
    browser_type:        Optional[str]   = None
    unusual_time_access: Optional[int]   = None


class AnalyzeRequest(BaseModel):
    logs: list[LogRecord] = Field(..., max_length=1000)


class Decision(BaseModel):
    action: Literal["BLOCK", "ALERT", "MONITOR"]
    confidence: float
    mitre_technique: str
    kill_chain_phase: str
    narrative: str


class AnalyzeResponse(BaseModel):
    threat_detected: bool
    total_logs: int
    anomalies_found: int
    decisions: list[Decision]
    processing_time_ms: float
