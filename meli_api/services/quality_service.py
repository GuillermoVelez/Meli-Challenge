import numpy as np
import pandas as pd

CRITICAL_FIELDS = {"failed_logins", "login_attempts", "ip_reputation_score", "unusual_time_access"}

NON_CRITICAL_FALLBACKS = {
    "browser_type":    "Unknown",
    "protocol_type":   "TCP",
    "encryption_used": "None",
}

NON_CRITICAL_MEDIAN_FIELDS = {"network_packet_size", "session_duration"}

NUMERIC_RANGES = {
    "network_packet_size": (0, 65535),
    "login_attempts":      (0, 100),
    "session_duration":    (0.0, 86400.0),
    "ip_reputation_score": (0.0, 1.0),
    "failed_logins":       (0, 100),
    "unusual_time_access": (0, 1),
}

KNOWN_PROTOCOLS = {"TCP", "UDP", "ICMP", "HTTP", "HTTPS", "FTP", "SSH"}
KNOWN_BROWSERS  = {"Chrome", "Firefox", "Safari", "Edge", "Opera", "Unknown"}

_CATEGORICAL_VALIDATORS = {
    "protocol_type": KNOWN_PROTOCOLS,
    "browser_type":  KNOWN_BROWSERS,
}


class QualityService:

    def __init__(
        self,
        numeric_ranges: dict = None,
        known_protocols: set = None,
        known_browsers: set  = None,
    ):
        self._ranges    = numeric_ranges  or NUMERIC_RANGES
        self._protocols = known_protocols or KNOWN_PROTOCOLS
        self._browsers  = known_browsers  or KNOWN_BROWSERS

    def validate_input(self, state: dict) -> bool:
        return (
            isinstance(state, dict)
            and "logs" in state
            and isinstance(state["logs"], list)
            and len(state["logs"]) > 0
        )

    def process(self, state: dict) -> dict:
        df     = pd.DataFrame(state["logs"])
        issues = []

        df["datos_sospechosos"] = False
        df["suspicious_notes"]  = [[] for _ in range(len(df))]
        df["imputed_fields"]    = [[] for _ in range(len(df))]

        for field in CRITICAL_FIELDS:
            if field not in df.columns:
                df[field] = np.nan
                df["datos_sospechosos"] = True
                for i in df.index:
                    df.at[i, "suspicious_notes"].append(f"campo_critico_ausente:{field}")
                issues.append({"type": "critical_missing_column", "field": field, "action": "flagged"})
                continue

            if field in self._ranges:
                low, high = self._ranges[field]
                mask  = df[field].isna() | (df[field] < low) | (df[field] > high)
                count = int(mask.sum())
                if count:
                    df.loc[mask, "datos_sospechosos"] = True
                    for i in df.index[mask]:
                        df.at[i, "suspicious_notes"].append(f"campo_critico_invalido:{field}")
                    issues.append({"type": "critical_out_of_range", "field": field, "count": count, "action": "flagged"})

        for field, fallback in NON_CRITICAL_FALLBACKS.items():
            if field not in df.columns:
                df[field] = fallback
                issues.append({"type": "non_critical_imputed", "field": field, "count": len(df), "value": fallback})
                continue

            if field in _CATEGORICAL_VALIDATORS:
                valid_set = self._protocols if field == "protocol_type" else self._browsers
                mask      = ~df[field].isin(valid_set) | df[field].isna()
            else:
                mask = df[field].isna()

            count = int(mask.sum())
            if count:
                df.loc[mask, field] = fallback
                for i in df.index[mask]:
                    df.at[i, "imputed_fields"].append(field)
                issues.append({"type": "non_critical_imputed", "field": field, "count": count, "value": fallback})

        for field in NON_CRITICAL_MEDIAN_FIELDS:
            if field not in df.columns:
                df[field] = np.nan

            if field in self._ranges:
                low, high = self._ranges[field]
                mask  = (df[field] < low) | (df[field] > high)
                count = int(mask.sum())
                if count:
                    df.loc[mask, field] = np.nan
                    issues.append({"type": "non_critical_out_of_range", "field": field, "count": count})

            null_count = int(df[field].isna().sum())
            if null_count:
                median    = df[field].median()
                median    = float(median) if not pd.isna(median) else 0.0
                null_mask = df[field].isna()
                df[field] = df[field].fillna(median)
                for i in df.index[null_mask]:
                    df.at[i, "imputed_fields"].append(field)
                issues.append({"type": "non_critical_imputed", "field": field, "count": null_count, "value": round(median, 4)})

        return {
            **state,
            "logs_clean": df.to_dict(orient="records"),
            "quality_report": {
                "total_records":      len(df),
                "suspicious_records": int(df["datos_sospechosos"].sum()),
                "issues_found":       len(issues),
                "passed":             len(issues) == 0,
                "issues":             issues,
            },
        }
