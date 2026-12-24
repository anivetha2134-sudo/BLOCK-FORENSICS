from typing import List, Optional, Literal
import math
import numpy as np
from fastapi import FastAPI
from pydantic import BaseModel, Field
from sklearn.ensemble import IsolationForest

MODEL_VERSION = "iforest-1.0"

app = FastAPI(title="BlockForensics AI Analysis Service", version=MODEL_VERSION)

# Train deterministic synthetic baseline IsolationForest models at startup.
# NOTE: These models perform statistical anomaly & risk scoring over metadata and
# investigator activity features. They do NOT perform malware signature detection.
rng = np.random.default_rng(42)

# File features: [log1p(size), entropy (0..8), ext_mismatch (0/1), is_exec (0/1), integrity_flag (0/1)]
_file_baseline = np.column_stack([
    rng.normal(12.0, 2.2, 600).clip(2.0, 20.0),
    rng.normal(5.0, 1.4, 600).clip(0.5, 7.6),
    rng.binomial(1, 0.02, 600),
    rng.binomial(1, 0.05, 600),
    np.zeros(600),
])
FILE_MODEL = IsolationForest(n_estimators=100, contamination=0.05, random_state=42)
FILE_MODEL.fit(_file_baseline)

# Activity features: [actions_per_hour, failed_attempts, off_hours_ratio (0..1), distinct_evidence, denied_ratio (0..1)]
_act_baseline = np.column_stack([
    rng.gamma(2.0, 3.0, 600).clip(0.0, 25.0),
    rng.poisson(0.3, 600).clip(0, 3),
    rng.beta(1.5, 8.0, 600),
    rng.poisson(2.5, 600).clip(0, 12),
    rng.beta(1.0, 15.0, 600),
])
ACTIVITY_MODEL = IsolationForest(n_estimators=100, contamination=0.05, random_state=42)
ACTIVITY_MODEL.fit(_act_baseline)


class AnomalyRequest(BaseModel):
    mode: Literal["file", "activity"]
    features: List[float] = Field(..., min_length=5, max_length=5)
    history: Optional[List[List[float]]] = None


@app.get("/health")
def health():
    return {
        "status": "ok",
        "engine": "ML_MODEL",
        "modelVersion": MODEL_VERSION,
        "modelsLoaded": ["file_isolation_forest", "activity_isolation_forest"],
        "disclaimer": "Statistical anomaly & risk scoring over metadata/activity; not a malware scanner.",
    }


@app.post("/analyze/anomaly")
def analyze_anomaly(req: AnomalyRequest):
    vec = np.array([req.features], dtype=float)
    model = FILE_MODEL if req.mode == "file" else ACTIVITY_MODEL

    # decision_function > 0 means inlier, < 0 means outlier
    raw_score = float(model.decision_function(vec)[0])
    # Map decision_function roughly [-0.35, +0.25] -> risk [100, 0]
    base_risk = float(np.clip((0.20 - raw_score) / 0.50 * 100.0, 0.0, 100.0))

    # Optional workspace-local z-score blending when >= 10 historical samples exist
    blended_risk = base_risk
    workspace_blended = False
    if req.history and len(req.history) >= 10:
        hist = np.array(req.history, dtype=float)
        if hist.ndim == 2 and hist.shape[1] == 5:
            mean = hist.mean(axis=0)
            std = hist.std(axis=0) + 1e-6
            z = float(np.abs((vec[0] - mean) / std).mean())
            local_risk = float(np.clip(z / 4.0 * 100.0, 0.0, 100.0))
            blended_risk = 0.65 * base_risk + 0.35 * local_risk
            workspace_blended = True

    risk_score = int(round(blended_risk))
    is_anomaly = raw_score < 0.0 or risk_score >= 65
    confidence = round(float(min(0.98, 0.55 + abs(raw_score) * 1.2)), 3)

    findings = []
    if req.mode == "file":
        log_size, entropy, mismatch, is_exec, integrity_bad = req.features
        if mismatch >= 1:
            findings.append({"code": "ML_EXT_MISMATCH", "severity": "HIGH", "detail": "Declared extension mismatches detected magic bytes"})
        if entropy >= 7.5:
            findings.append({"code": "ML_HIGH_ENTROPY", "severity": "MEDIUM", "detail": f"High byte entropy ({entropy:.2f}/8.0) indicates encrypted/packed/compressed data"})
        if is_exec >= 1:
            findings.append({"code": "ML_EXECUTABLE_HEADER", "severity": "MEDIUM", "detail": "Executable header detected (PE/ELF); static metadata check only"})
        if integrity_bad >= 1:
            findings.append({"code": "ML_INTEGRITY_FLAG", "severity": "CRITICAL", "detail": "Evidence integrity is compromised or failed"})
        if is_anomaly and not findings:
            findings.append({"code": "ML_STATISTICAL_OUTLIER", "severity": "MEDIUM", "detail": "File metadata profile deviates from baseline distribution"})
    else:
        aph, failed, off_hours, distinct_ev, denied = req.features
        if failed >= 3:
            findings.append({"code": "ML_FAILED_ATTEMPTS", "severity": "HIGH", "detail": f"Elevated failed/denied actions ({int(failed)})"})
        if aph >= 30:
            findings.append({"code": "ML_HIGH_RATE", "severity": "MEDIUM", "detail": f"High activity velocity ({aph:.1f} actions/hr)"})
        if off_hours >= 0.5:
            findings.append({"code": "ML_OFF_HOURS", "severity": "MEDIUM", "detail": f"Unusual off-hours activity ratio ({off_hours:.0%})"})
        if is_anomaly and not findings:
            findings.append({"code": "ML_BEHAVIOR_OUTLIER", "severity": "MEDIUM", "detail": "Investigator activity pattern deviates from baseline"})

    return {
        "engine": "ML_MODEL",
        "modelVersion": MODEL_VERSION,
        "anomaly": is_anomaly,
        "riskScore": risk_score,
        "confidence": confidence,
        "rawScore": round(raw_score, 4),
        "workspaceBlended": workspace_blended,
        "findings": findings,
    }
