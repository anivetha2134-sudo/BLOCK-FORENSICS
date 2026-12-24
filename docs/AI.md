# BlockForensics AI Analysis Engine

## Architecture
BlockForensics uses a two-tier AI analysis architecture:

1. **Python FastAPI ML Service (`ai-service/`)**:
   - Powered by `scikit-learn` (`IsolationForest`), `numpy`, and `FastAPI`.
   - Trains two deterministic `IsolationForest` models at startup on a documented synthetic baseline distribution:
     - **File Metadata Model**: `[log1p(fileSize), entropy, extensionMismatch, isExecutableHeader, integrityFlag]`
     - **Activity Model**: `[actionsPerHour, failedAttempts, offHoursRatio, distinctEvidenceTouched, deniedRatio]`
   - When a workspace supplies 10+ historical feature vectors, the service blends the baseline IsolationForest score (65%) with a workspace-local z-score anomaly score (35%).
   - Every response reports `engine: "ML_MODEL"`, `modelVersion: "iforest-1.0"`, `riskScore` (0–100), and `confidence`.

2. **Rule-Based Fallback Engine (`backend/src/services/ai.js`)**:
   - Automatically activates when `AI_SERVICE_URL` is unreachable or for purely deterministic analyses (`METADATA_ANALYSIS`, `CORRELATION`, `INSIGHTS`).
   - Clearly labelled in every database record and API response as `engine: "RULE_BASED"`, `modelVersion: "rules-1.0"`, with explicit rule IDs (`R-FILE-01`, `R-ACT-01`, etc.).

## Important Forensic Accuracy Notice
- The models perform **statistical anomaly detection and risk assessment** over extracted file metadata (byte entropy, magic bytes, declared extension) and workspace audit activity.
- The service **does not** perform antivirus/malware signature scanning or sandboxing, and never claims to detect malware.
- `contentAnalyzed` is set to `true` only when byte-level metadata (magic bytes and Shannon entropy computed during ingestion) was inspected.

## Running the AI Service
```powershell
cd ai-service
.\.venv\Scripts\uvicorn app.main:app --host 127.0.0.1 --port 8001
```
