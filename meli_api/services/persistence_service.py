import json
import logging
import math
from datetime import datetime

from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from meli_api.core.config import DATABASE_URL
from meli_api.db.models import BatchSummary, IntrusionLog

logger = logging.getLogger(__name__)

# asyncpg es para el driver async; psycopg2 es para el driver sync
_SYNC_URL = DATABASE_URL.replace("postgresql+asyncpg://", "postgresql+psycopg2://") if DATABASE_URL else ""


class PersistenceService:

    def __init__(self):
        self._session_factory = None
        if _SYNC_URL:
            try:
                engine = create_engine(_SYNC_URL, pool_pre_ping=True)
                self._session_factory = sessionmaker(engine)
            except Exception as exc:
                logger.error("Motor de base de datos no inicializado: %s", exc)

    def validate_input(self, state: dict) -> bool:
        return (
            isinstance(state, dict)
            and "logs_report" in state
            and isinstance(state["logs_report"], list)
        )

    def process(self, state: dict) -> dict:
        if not self._session_factory:
            return {
                **state,
                "persisted":         False,
                "persisted_count":   0,
                "persistence_error": "DATABASE_URL no configurada o motor no disponible.",
            }
        try:
            self._persist(state)
            return {
                **state,
                "persisted":         True,
                "persisted_count":   len(state.get("logs_report", [])),
                "persistence_error": None,
            }
        except Exception as exc:
            logger.error("Error en persistencia: %s", exc)
            return {
                **state,
                "persisted":         False,
                "persisted_count":   0,
                "persistence_error": str(exc),
            }

    def _persist(self, state: dict) -> None:
        logs    = state.get("logs_report", [])
        summary = state.get("decision_summary", {})

        with self._session_factory() as session:
            with session.begin():
                for record in logs:
                    session.add(_to_intrusion_log(record))
                session.add(BatchSummary(
                    timestamp          = datetime.utcnow(),
                    total_logs         = summary.get("total", len(logs)),
                    anomalies_found    = sum(1 for r in logs if r.get("is_attack")),
                    blocks             = summary.get("BLOCK", 0),
                    alerts             = summary.get("ALERT", 0),
                    monitors           = summary.get("MONITOR", 0),
                    processing_time_ms = state.get("processing_time_ms", 0.0),
                ))


def _to_intrusion_log(record: dict) -> IntrusionLog:
    mitre = record.get("mitre_summary") or {}
    rules = record.get("ioc_rules_triggered", [])

    return IntrusionLog(
        timestamp           = datetime.utcnow(),
        network_packet_size = _safe_int(record.get("network_packet_size")),
        protocol_type       = record.get("protocol_type"),
        login_attempts      = _safe_int(record.get("login_attempts")),
        session_duration    = _safe_float(record.get("session_duration")),
        encryption_used     = record.get("encryption_used"),
        ip_reputation_score = _safe_float(record.get("ip_reputation_score")),
        failed_logins       = _safe_int(record.get("failed_logins")),
        browser_type        = record.get("browser_type"),
        unusual_time_access = _safe_int(record.get("unusual_time_access")),
        is_attack           = record.get("is_attack"),
        action              = record.get("action"),
        confidence          = _safe_float(record.get("confidence")),
        detection_source    = record.get("detection_source"),
        ioc_count           = record.get("ioc_count", 0),
        ioc_rules_triggered = json.dumps([r["regla"] for r in rules]),
        blocked_by_quality  = record.get("blocked_by_quality", False),
        narrative           = record.get("narrative"),
        narrative_source    = record.get("narrative_source"),
        attck_id            = ", ".join(mitre.get("attck_ids", [])),
        attck_tecnica       = ", ".join(mitre.get("attck_tecnicas", [])),
        kill_chain_stage    = ", ".join(mitre.get("kill_chain_stages", [])),
    )


def _safe_int(v) -> int | None:
    try:
        f = float(v)
        return None if math.isnan(f) else int(f)
    except (TypeError, ValueError):
        return None


def _safe_float(v) -> float | None:
    try:
        f = float(v)
        return None if math.isnan(f) else f
    except (TypeError, ValueError):
        return None
