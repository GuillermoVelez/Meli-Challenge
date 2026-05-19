import math

from meli_api.core.config import load_artifact


def _is_none_val(v) -> bool:
    if v is None:
        return True
    if isinstance(v, str):
        return v.strip().lower() == "none"
    try:
        return math.isnan(float(v))
    except (TypeError, ValueError):
        return False


def _safe(record: dict, field: str, default):
    val = record.get(field, default)
    if val is None:
        return default
    try:
        f = float(val)
        return default if math.isnan(f) else f
    except (TypeError, ValueError):
        return default


_IOC_RULES = {
    "brute_force":
        lambda r: _safe(r, "failed_logins", 0) > 3,
    "unencrypted_traffic":
        lambda r: _is_none_val(r.get("encryption_used")),
    "exfiltration":
        lambda r: _safe(r, "network_packet_size", 0) > 830,
    "protocol_abuse":
        lambda r: r.get("protocol_type") == "ICMP" and _safe(r, "network_packet_size", 0) > 830,
    "reconnaissance":
        lambda r: _safe(r, "login_attempts", 0) > 5,
    "session_hijacking":
        lambda r: _safe(r, "session_duration", 60) > 2312 or _safe(r, "session_duration", 60) < 43,
    "ip_spoofing":
        lambda r: _safe(r, "ip_reputation_score", 1.0) < 0.30,
    "user_agent_spoofing":
        lambda r: r.get("browser_type") == "Unknown",
    "temporal_anomaly":
        lambda r: _safe(r, "unusual_time_access", 0) == 1,
    "credential_attack":
        lambda r: (
            _safe(r, "failed_logins", 0) > 3
            and _safe(r, "login_attempts", 0) > 5
            and _safe(r, "ip_reputation_score", 1.0) < 0.30
        ),
    "data_exfiltration":
        lambda r: (
            _safe(r, "network_packet_size", 0) > 830
            and _is_none_val(r.get("encryption_used"))
            and _safe(r, "session_duration", 60) > 2312
        ),
}


class DecisionService:

    def __init__(self):
        df = load_artifact("ioc_killchain.csv")
        self._ioc_meta = df.set_index("regla_ioc").to_dict(orient="index")

    def validate_input(self, state: dict) -> bool:
        return (
            isinstance(state, dict)
            and "logs_detected" in state
            and isinstance(state["logs_detected"], list)
            and len(state["logs_detected"]) > 0
        )

    def process(self, state: dict) -> dict:
        results = []

        for record in state["logs_detected"]:
            if record.get("detection_source") == "calidad_datos":
                results.append(_block_quality(record))
                continue

            triggered  = self._evaluate_iocs(record)
            ioc_count  = len(triggered)
            is_attack  = record.get("is_attack", False)
            confidence = record.get("confidence", 0.0)

            action, reasoning = _decide(is_attack, confidence, ioc_count, triggered)

            results.append({
                **record,
                "action":              action,
                "ioc_rules_triggered": triggered,
                "ioc_count":           ioc_count,
                "decision_reasoning":  reasoning,
                "blocked_by_quality":  False,
            })

        return {
            **state,
            "logs_final": results,
            "decision_summary": {
                "total":   len(results),
                "BLOCK":   sum(1 for r in results if r["action"] == "BLOCK"),
                "ALERT":   sum(1 for r in results if r["action"] == "ALERT"),
                "MONITOR": sum(1 for r in results if r["action"] == "MONITOR"),
            },
        }

    def _evaluate_iocs(self, record: dict) -> list:
        triggered = []
        for rule_name, evaluator in _IOC_RULES.items():
            try:
                if evaluator(record):
                    meta = self._ioc_meta.get(rule_name, {})
                    triggered.append({
                        "regla":            rule_name,
                        "attck_id":         meta.get("attck_id", ""),
                        "attck_tecnica":    meta.get("attck_tecnica", ""),
                        "kill_chain_stage": meta.get("kill_chain_stage", ""),
                        "narrativa":        meta.get("narrativa", ""),
                    })
            except Exception:
                pass
        return triggered


def _block_quality(record: dict) -> dict:
    return {
        **record,
        "action":              "BLOCK",
        "ioc_rules_triggered": [],
        "ioc_count":           0,
        "decision_reasoning":  (
            "Registro bloqueado: campo crítico ausente o inválido detectado por el Agente 1. "
            "Los datos no son confiables para análisis de seguridad."
        ),
        "blocked_by_quality":  True,
    }


def _decide(is_attack: bool, confidence: float, ioc_count: int, triggered: list) -> tuple:
    names = [t["regla"] for t in triggered]

    if is_attack and ioc_count >= 3:
        return "BLOCK", (
            f"Bloqueo inmediato: el modelo detectó ataque con confianza {confidence:.0%} "
            f"y {ioc_count} reglas IoC confirmaron la amenaza ({', '.join(names)})."
        )

    if is_attack and 1 <= ioc_count <= 2:
        if confidence >= 0.7:
            return "BLOCK", (
                f"Bloqueo por consenso: modelo ({confidence:.0%} confianza) respaldado "
                f"por {ioc_count} regla(s) IoC ({', '.join(names)})."
            )
        return "ALERT", (
            f"Alerta: modelo detectó ataque con confianza baja ({confidence:.0%}) "
            f"y {ioc_count} regla(s) IoC ({', '.join(names)}). Requiere revisión manual."
        )

    if is_attack and ioc_count == 0:
        return "ALERT", (
            f"Alerta: el modelo detectó un patrón anómalo ({confidence:.0%} confianza) "
            "pero ninguna regla IoC conocida lo confirma. "
            "Posible amenaza nueva o falso positivo."
        )

    if not is_attack and ioc_count >= 2:
        return "ALERT", (
            f"Alerta: el modelo no detectó ataque pero {ioc_count} reglas IoC dispararon "
            f"({', '.join(names)}). Indicadores presentes que el modelo no reconoció."
        )

    if not is_attack and ioc_count == 1:
        return "MONITOR", (
            f"Monitoreo preventivo: 1 regla IoC disparó ({names[0]}) "
            "pero el modelo no confirma amenaza."
        )

    return "MONITOR", (
        "Tráfico dentro de parámetros normales. "
        "Modelo y reglas IoC coinciden en ausencia de amenaza."
    )
