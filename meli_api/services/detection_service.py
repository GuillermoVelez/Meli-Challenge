import pandas as pd

from meli_api.core.config import load_model

MODEL_FEATURES = [
    "network_packet_size", "protocol_type", "login_attempts",
    "session_duration", "encryption_used", "ip_reputation_score",
    "failed_logins", "browser_type", "unusual_time_access",
]

_XGB_HIGH_CONFIDENCE = 0.6
_XGB_LOW_CONFIDENCE  = 0.4
_XGB_ENSEMBLE_SPLIT  = 0.5


class DetectionService:

    def __init__(self):
        self._xgb = load_model("xgboost_pipeline.pkl")
        self._iso = load_model("isolation_forest_pipeline.pkl")

    def validate_input(self, state: dict) -> bool:
        return (
            isinstance(state, dict)
            and "logs_clean" in state
            and isinstance(state["logs_clean"], list)
            and len(state["logs_clean"]) > 0
        )

    def process(self, state: dict) -> dict:
        results = []

        for record in state["logs_clean"]:
            if record.get("datos_sospechosos", False):
                results.append(_flag_quality(record))
                continue

            features = pd.DataFrame([{f: record.get(f) for f in MODEL_FEATURES}])

            try:
                xgb_prob = float(self._xgb.predict_proba(features)[0][1])
                results.append(self._decide(record, xgb_prob, features))
            except Exception:
                results.append(self._iso_fallback(record, features))

        attacks = sum(1 for r in results if r.get("is_attack"))

        return {
            **state,
            "logs_detected": results,
            "detection_summary": {
                "total_records":    len(results),
                "attacks_detected": attacks,
                "by_source":        _count_by_source(results),
            },
        }

    def _decide(self, record: dict, xgb_prob: float, features: pd.DataFrame) -> dict:
        base = {**record, "requires_model": True, "xgb_probability": round(xgb_prob, 4)}

        if xgb_prob >= _XGB_HIGH_CONFIDENCE:
            return {**base, "is_attack": True,  "confidence": round(xgb_prob, 4),     "detection_source": "xgboost"}

        if xgb_prob < _XGB_LOW_CONFIDENCE:
            return {**base, "is_attack": False, "confidence": round(1 - xgb_prob, 4), "detection_source": "xgboost"}

        return self._ensemble(base, xgb_prob, features)

    def _ensemble(self, base: dict, xgb_prob: float, features: pd.DataFrame) -> dict:
        try:
            iso_pred      = int(self._iso.predict(features)[0])
            iso_is_attack = iso_pred == -1
            xgb_is_attack = xgb_prob >= _XGB_ENSEMBLE_SPLIT

            if iso_is_attack == xgb_is_attack:
                return {**base, "is_attack": iso_is_attack, "confidence": 0.75, "detection_source": "ensemble"}

            return {**base, "is_attack": True, "confidence": 0.55, "detection_source": "ensemble"}

        except Exception:
            return self._iso_fallback_from_base(base, features)

    def _iso_fallback(self, record: dict, features: pd.DataFrame) -> dict:
        base = {**record, "requires_model": True, "xgb_probability": None}
        return self._iso_fallback_from_base(base, features)

    def _iso_fallback_from_base(self, base: dict, features: pd.DataFrame) -> dict:
        try:
            iso_pred = int(self._iso.predict(features)[0])
            return {**base, "is_attack": iso_pred == -1, "confidence": 0.60, "detection_source": "isolation_forest"}
        except Exception:
            return {**base, "is_attack": True, "confidence": 0.50, "detection_source": "fallback_error"}


def _flag_quality(record: dict) -> dict:
    return {
        **record,
        "requires_model":   False,
        "xgb_probability":  None,
        "is_attack":        True,
        "confidence":       1.0,
        "detection_source": "calidad_datos",
    }


def _count_by_source(results: list) -> dict:
    counts: dict = {}
    for r in results:
        src = r.get("detection_source", "unknown")
        counts[src] = counts.get(src, 0) + 1
    return counts
