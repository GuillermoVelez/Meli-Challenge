from datetime import datetime

from sqlalchemy import Boolean, DateTime, Float, Index, Integer, String, Text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    pass


class IntrusionLog(Base):
    __tablename__ = "intrusion_logs"

    id:        Mapped[int]      = mapped_column(Integer, primary_key=True, autoincrement=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)

    # Campos originales del log
    network_packet_size: Mapped[int | None]   = mapped_column(Integer,  nullable=True)
    protocol_type:       Mapped[str | None]   = mapped_column(String,   nullable=True)
    login_attempts:      Mapped[int | None]   = mapped_column(Integer,  nullable=True)
    session_duration:    Mapped[float | None] = mapped_column(Float,    nullable=True)
    encryption_used:     Mapped[str | None]   = mapped_column(String,   nullable=True)
    ip_reputation_score: Mapped[float | None] = mapped_column(Float,    nullable=True)
    failed_logins:       Mapped[int | None]   = mapped_column(Integer,  nullable=True)
    browser_type:        Mapped[str | None]   = mapped_column(String,   nullable=True)
    unusual_time_access: Mapped[int | None]   = mapped_column(Integer,  nullable=True)

    # Resultados de detección y decisión
    is_attack:           Mapped[bool | None]  = mapped_column(Boolean,  nullable=True)
    action:              Mapped[str | None]   = mapped_column(String(10), nullable=True)
    confidence:          Mapped[float | None] = mapped_column(Float,    nullable=True)
    detection_source:    Mapped[str | None]   = mapped_column(String,   nullable=True)
    ioc_count:           Mapped[int | None]   = mapped_column(Integer,  nullable=True)
    ioc_rules_triggered: Mapped[str | None]   = mapped_column(Text,     nullable=True)
    blocked_by_quality:  Mapped[bool | None]  = mapped_column(Boolean,  nullable=True)

    # Narrativa generada por el LLM
    narrative:           Mapped[str | None]   = mapped_column(Text,   nullable=True)
    narrative_source:    Mapped[str | None]   = mapped_column(String, nullable=True)

    # MITRE ATT&CK (valores combinados de todas las reglas disparadas)
    attck_id:            Mapped[str | None]   = mapped_column(String, nullable=True)
    attck_tecnica:       Mapped[str | None]   = mapped_column(String, nullable=True)
    kill_chain_stage:    Mapped[str | None]   = mapped_column(String, nullable=True)

    __table_args__ = (
        Index("ix_intrusion_logs_timestamp", "timestamp"),
        Index("ix_intrusion_logs_action",    "action"),
    )


class BatchSummary(Base):
    __tablename__ = "batch_summary"

    id:                Mapped[int]      = mapped_column(Integer, primary_key=True, autoincrement=True)
    timestamp:         Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    total_logs:        Mapped[int]      = mapped_column(Integer)
    anomalies_found:   Mapped[int]      = mapped_column(Integer)
    blocks:            Mapped[int]      = mapped_column(Integer)
    alerts:            Mapped[int]      = mapped_column(Integer)
    monitors:          Mapped[int]      = mapped_column(Integer)
    processing_time_ms: Mapped[float]   = mapped_column(Float, default=0.0)
