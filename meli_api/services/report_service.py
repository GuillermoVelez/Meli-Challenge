import logging
from concurrent.futures import ThreadPoolExecutor, as_completed

from openai import OpenAI

from meli_api.core.config import OPENAI_API_KEY

logger = logging.getLogger(__name__)

_SYSTEM_PROMPT = (
    "Eres un analista de seguridad. "
    "Genera UNA sola oración concisa en español describiendo la amenaza detectada. "
    "Máximo 25 palabras. "
    "Sin puntos suspensivos. "
    "Sin introducciones. "
    "Solo la oración, nada más."
)


class ReportService:

    def __init__(self):
        if not OPENAI_API_KEY:
            raise EnvironmentError(
                "OPENAI_API_KEY no encontrada. "
                "Agregala en ids/.env.local con el formato: OPENAI_API_KEY=sk-..."
            )
        self._client = OpenAI(api_key=OPENAI_API_KEY)

    def validate_input(self, state: dict) -> bool:
        return (
            isinstance(state, dict)
            and "logs_final" in state
            and isinstance(state["logs_final"], list)
            and len(state["logs_final"]) > 0
        )

    def process(self, state: dict) -> dict:
        records    = state["logs_final"]
        narratives = [None] * len(records)

        for i, record in enumerate(records):
            if record.get("blocked_by_quality") or record.get("action") != "BLOCK":
                narratives[i] = (_template_narrative(record), "template")

        block_indices = [
            i for i, r in enumerate(records)
            if r.get("action") == "BLOCK" and not r.get("blocked_by_quality")
        ]
        if block_indices:
            with ThreadPoolExecutor(max_workers=min(len(block_indices), 10)) as pool:
                futures = {pool.submit(self._call_llm, records[i]): i for i in block_indices}
                for future in as_completed(futures):
                    narratives[futures[future]] = future.result()

        results = []
        for record, (narrative, source) in zip(records, narratives):
            results.append({
                **record,
                "narrative":        narrative,
                "narrative_source": source,
                "mitre_summary":    _build_mitre_summary(record),
                "report_ready":     True,
            })
        return {**state, "logs_report": results}

    def _call_llm(self, record: dict) -> tuple:
        try:
            response = self._client.chat.completions.create(
                model="gpt-4o-mini",
                messages=[
                    {"role": "system", "content": _SYSTEM_PROMPT},
                    {"role": "user",   "content": _build_prompt(record)},
                ],
                max_tokens=60,
                temperature=0,
            )
            return response.choices[0].message.content.strip(), "llm"
        except Exception as exc:
            logger.error("LLM falló, usando plantilla. Error: %s", exc)
            return _template_narrative(record), "template"


def _build_prompt(record: dict) -> str:
    rules  = record.get("ioc_rules_triggered", [])
    names  = [r["regla"] for r in rules]
    ids    = sorted({r["attck_id"]         for r in rules if r.get("attck_id")})
    stages = sorted({r["kill_chain_stage"] for r in rules if r.get("kill_chain_stage")})

    return (
        f"Amenaza detectada:\n"
        f"- Acción: {record.get('action')}\n"
        f"- Confianza: {record.get('confidence', 0):.0%}\n"
        f"- Reglas IoC disparadas: {', '.join(names) or 'ninguna'}\n"
        f"- Número de reglas: {record.get('ioc_count', 0)}\n"
        f"- Técnicas MITRE: {', '.join(ids) or 'N/A'}\n"
        f"- Fases Kill Chain: {', '.join(stages) or 'N/A'}\n"
        f"- Fuente detección: {record.get('detection_source')}\n"
        "Genera una oración de máximo 25 palabras describiendo el tipo de ataque "
        "basándote en las reglas IoC y técnicas MITRE."
    )


def _template_narrative(record: dict) -> str:
    action        = record.get("action", "MONITOR")
    ioc_count     = record.get("ioc_count", 0)
    rules         = record.get("ioc_rules_triggered", [])
    attck_ids     = ", ".join(sorted({r["attck_id"]      for r in rules if r.get("attck_id")}))
    attck_tecnica = ", ".join(sorted({r["attck_tecnica"] for r in rules if r.get("attck_tecnica")}))

    if record.get("blocked_by_quality"):
        notas  = record.get("suspicious_notes", [])
        campos = ", ".join(n.split(":")[-1] for n in notas) if notas else "desconocidos"
        return (
            f"Registro bloqueado por datos inválidos. "
            f"Campos críticos ausentes o con valores atípicos: {campos}. "
            "No se procesó por modelo de detección."
        )

    if action == "ALERT":
        ioc_names  = ", ".join(r["regla"] for r in rules) if rules else "ninguno"
        anomalos   = record.get("imputed_fields", []) + [
            n.split(":")[-1] for n in record.get("suspicious_notes", [])
        ]
        campos_str = ", ".join(sorted(set(anomalos))) if anomalos else "ninguno"
        base = (
            f"Actividad sospechosa detectada. "
            f"{ioc_count} indicadores de compromiso disparados: {ioc_names}."
        )
        if attck_ids:
            return f"{base} Técnica {attck_ids} — {attck_tecnica}. Campos con valores anómalos: {campos_str}. Requiere revisión."
        return f"{base} Patrón anómalo no catalogado en reglas IoC. Campos con valores anómalos: {campos_str}. Requiere revisión."

    return "Tráfico dentro de parámetros normales. Sin indicadores de compromiso activos."


def _build_mitre_summary(record: dict) -> dict:
    rules = record.get("ioc_rules_triggered", [])
    return {
        "attck_ids":         sorted({r["attck_id"]        for r in rules if r.get("attck_id")}),
        "attck_tecnicas":    sorted({r["attck_tecnica"]    for r in rules if r.get("attck_tecnica")}),
        "kill_chain_stages": sorted({r["kill_chain_stage"] for r in rules if r.get("kill_chain_stage")}),
    }
