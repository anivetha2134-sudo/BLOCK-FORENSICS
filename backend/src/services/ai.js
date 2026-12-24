const config = require("../config");
const M = require("../models");
const { raiseAlert } = require("./core");

const RULE_VERSION = "rules-1.0";
const aiBase = () => {
  const u = (config.aiServiceUrl || "").replace(/\/$/, "");
  return /^https?:\/\//i.test(u) ? u : `http://${u}`;
};

async function checkServiceHealth() {
  try {
    const r = await fetch(`${aiBase()}/health`, { signal: AbortSignal.timeout(2500) });
    if (!r.ok) return { available: false, url: aiBase(), fallback: RULE_VERSION };
    const j = await r.json();
    return { available: true, url: aiBase(), ...j, fallback: RULE_VERSION };
  } catch {
    return { available: false, url: aiBase(), engine: "RULE_BASED", fallback: RULE_VERSION };
  }
}

async function callMlService(mode, features, history = null) {
  const r = await fetch(`${aiBase()}/analyze/anomaly`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ mode, features, history }),
    signal: AbortSignal.timeout(4000),
  });
  if (!r.ok) throw new Error(`AI service HTTP ${r.status}`);
  return r.json();
}

function ruleFileAnalysis(ev, meta) {
  const findings = [];
  let risk = 5;
  if (meta?.extensionMismatch) {
    risk += 35;
    findings.push({ ruleId: "R-FILE-01", severity: "HIGH", detail: `Extension .${meta.extension} mismatches detected type ${meta.detectedType}` });
  }
  if (meta && meta.entropy >= 7.5) {
    risk += 20;
    findings.push({ ruleId: "R-FILE-02", severity: "MEDIUM", detail: `High entropy (${meta.entropy}/8.0): likely encrypted, packed, or compressed` });
  }
  if (meta && /executable/i.test(meta.detectedType || "")) {
    risk += 20;
    findings.push({ ruleId: "R-FILE-03", severity: "MEDIUM", detail: `Detected executable binary header (${meta.detectedType}); no malware scan performed` });
  }
  if (ev.integrity === "COMPROMISED") {
    risk += 50;
    findings.push({ ruleId: "R-FILE-04", severity: "CRITICAL", detail: "Evidence integrity status is COMPROMISED" });
  } else if (ev.integrity === "VERIFICATION_FAILED") {
    risk += 25;
    findings.push({ ruleId: "R-FILE-05", severity: "HIGH", detail: "Evidence integrity verification failed" });
  }
  if (ev.status === "PENDING_CHAIN") {
    risk += 10;
    findings.push({ ruleId: "R-FILE-06", severity: "LOW", detail: "Evidence is not yet committed on blockchain" });
  }
  if (!findings.length) {
    findings.push({ ruleId: "R-FILE-00", severity: "LOW", detail: "No metadata or integrity anomalies detected by rule-based checks" });
  }
  return { engine: "RULE_BASED", modelVersion: RULE_VERSION, riskScore: Math.min(100, risk), confidence: null, findings };
}

function ruleActivityAnalysis(stats) {
  const findings = [];
  let risk = 5;
  if (stats.failedAttempts >= 3) {
    risk += 35;
    findings.push({ ruleId: "R-ACT-01", severity: "HIGH", detail: `${stats.failedAttempts} denied/failed actions in last 24h` });
  }
  if (stats.actionsPerHour >= 30) {
    risk += 25;
    findings.push({ ruleId: "R-ACT-02", severity: "MEDIUM", detail: `High action velocity: ${stats.actionsPerHour.toFixed(1)} actions/hr` });
  }
  if (stats.offHoursRatio >= 0.5 && stats.totalActions >= 4) {
    risk += 20;
    findings.push({ ruleId: "R-ACT-03", severity: "MEDIUM", detail: `${Math.round(stats.offHoursRatio * 100)}% of actions occurred outside 06:00-22:00 UTC` });
  }
  if (!findings.length) {
    findings.push({ ruleId: "R-ACT-00", severity: "LOW", detail: "Investigator activity within normal rule thresholds" });
  }
  return { engine: "RULE_BASED", modelVersion: RULE_VERSION, riskScore: Math.min(100, risk), confidence: null, findings };
}

async function runAnalysis(req, { type, evidenceId }) {
  const wsId = req.ws.workspaceId;

  if (["METADATA_ANALYSIS", "FILE_ANOMALY", "EVIDENCE_RISK"].includes(type)) {
    const ev = await M.Evidence.findOne({ workspaceId: wsId, id: evidenceId });
    if (!ev) return null;
    const meta = await M.EvidenceMetadata.findOne({ workspaceId: wsId, evidenceId: ev.id });

    const isExec = meta && /executable/i.test(meta.detectedType || "") ? 1 : 0;
    const integrityBad = ["COMPROMISED", "VERIFICATION_FAILED"].includes(ev.integrity) ? 1 : 0;
    const features = [
      Math.log1p(ev.fileSize || 0),
      meta?.entropy ?? 4.0,
      meta?.extensionMismatch ? 1 : 0,
      isExec,
      integrityBad,
    ];

    let out;
    if (type !== "METADATA_ANALYSIS") {
      try {
        const ml = await callMlService("file", features);
        out = { engine: ml.engine, modelVersion: ml.modelVersion, riskScore: ml.riskScore, confidence: ml.confidence, findings: ml.findings };
      } catch {
        out = ruleFileAnalysis(ev, meta);
      }
    } else {
      out = ruleFileAnalysis(ev, meta);
    }

    const rec = await M.AIAnalysis.create({
      workspaceId: wsId,
      evidenceId: ev.id,
      caseId: ev.caseId,
      analysisType: type,
      engine: out.engine,
      modelVersion: out.modelVersion,
      findings: out.findings,
      riskScore: out.riskScore,
      confidence: out.confidence,
      status: "COMPLETED",
      requestedBy: req.user.id,
      contentAnalyzed: !!meta, // byte-level entropy/magic bytes computed during upload; never claims malware scan
      summary: `${type} (${out.engine}/${out.modelVersion}): risk ${out.riskScore}/100, ${out.findings.length} finding(s). Metadata & byte-header analysis only (not malware scanning).`,
    });

    if (out.riskScore >= 70) {
      await raiseAlert(wsId, {
        category: "SUSPICIOUS_INVESTIGATOR_ACTIVITY",
        severity: out.riskScore >= 85 ? "CRITICAL" : "HIGH",
        description: `High risk score (${out.riskScore}/100) for ${ev.fileName} via ${out.engine}`,
        evidenceId: ev.id,
        caseId: ev.caseId,
        source: out.engine === "ML_MODEL" ? "ML_MODEL" : "RULE",
      });
    }
    return rec;
  }

  if (["INVESTIGATOR_ACTIVITY", "ACCESS_PATTERN"].includes(type)) {
    const since = new Date(Date.now() - 24 * 3600 * 1000);
    const logs = await M.AuditLog.find({ workspaceId: wsId, createdAt: { $gte: since } });
    const totalActions = logs.length;
    const failedAttempts = logs.filter((l) => l.outcome === "DENIED" || l.outcome === "FAILED").length;
    const offHours = logs.filter((l) => { const h = new Date(l.createdAt).getUTCHours(); return h < 6 || h >= 22; }).length;
    const distinctEv = new Set(logs.filter((l) => l.resource === "evidence" && l.resourceId).map((l) => l.resourceId)).size;
    const stats = {
      totalActions,
      actionsPerHour: totalActions / 24,
      failedAttempts,
      offHoursRatio: totalActions ? offHours / totalActions : 0,
      distinctEv,
      deniedRatio: totalActions ? failedAttempts / totalActions : 0,
    };

    let out;
    try {
      const ml = await callMlService("activity", [stats.actionsPerHour, stats.failedAttempts, stats.offHoursRatio, stats.distinctEv, stats.deniedRatio]);
      out = { engine: ml.engine, modelVersion: ml.modelVersion, riskScore: ml.riskScore, confidence: ml.confidence, findings: ml.findings };
    } catch {
      out = ruleActivityAnalysis(stats);
    }

    return M.AIAnalysis.create({
      workspaceId: wsId,
      evidenceId: evidenceId || null,
      analysisType: type,
      engine: out.engine,
      modelVersion: out.modelVersion,
      findings: out.findings,
      riskScore: out.riskScore,
      confidence: out.confidence,
      status: "COMPLETED",
      requestedBy: req.user.id,
      contentAnalyzed: false,
      summary: `${type} (${out.engine}/${out.modelVersion}): ${totalActions} actions in 24h, ${failedAttempts} denied/failed, risk ${out.riskScore}/100.`,
    });
  }

  if (type === "CORRELATION") {
    const evs = await M.Evidence.find({ workspaceId: wsId }).select("-crypto");
    const bySha = {};
    const byUploader = {};
    for (const e of evs) {
      (bySha[e.sha256] ||= []).push(e);
      (byUploader[e.uploadedBy] ||= []).push(e);
    }
    const findings = [];
    for (const [sha, list] of Object.entries(bySha)) {
      if (list.length > 1) {
        findings.push({ ruleId: "R-CORR-SHA", severity: "MEDIUM", detail: `Identical SHA-256 (${sha.slice(0, 12)}...) appears across ${list.length} cases: ${list.map((x) => x.caseId).join(", ")}` });
      }
    }
    const riskScore = findings.length ? Math.min(100, 30 + findings.length * 20) : 5;
    if (!findings.length) findings.push({ ruleId: "R-CORR-00", severity: "LOW", detail: `Analyzed ${evs.length} evidence items across workspace; no cross-case duplicate hashes found` });
    return M.AIAnalysis.create({
      workspaceId: wsId,
      evidenceId: evidenceId || null,
      analysisType: "CORRELATION",
      engine: "RULE_BASED",
      modelVersion: RULE_VERSION,
      findings,
      riskScore,
      confidence: null,
      status: "COMPLETED",
      requestedBy: req.user.id,
      contentAnalyzed: false,
      summary: `Correlated ${evs.length} workspace evidence items; ${findings.length} correlation finding(s).`,
    });
  }

  if (type === "INSIGHTS") {
    const [cases, evs, alerts] = await Promise.all([
      M.Case.countDocuments({ workspaceId: wsId }),
      M.Evidence.find({ workspaceId: wsId }).select("integrity status frozen"),
      M.AIAlert.find({ workspaceId: wsId, status: "OPEN" }),
    ]);
    const comp = evs.filter((e) => e.integrity === "COMPROMISED").length;
    const pend = evs.filter((e) => e.status === "PENDING_CHAIN").length;
    const findings = [
      { ruleId: "R-INS-1", severity: comp ? "CRITICAL" : "LOW", detail: `${comp} of ${evs.length} evidence item(s) compromised across ${cases} case(s)` },
      { ruleId: "R-INS-2", severity: pend ? "MEDIUM" : "LOW", detail: `${pend} evidence item(s) awaiting blockchain registration` },
      { ruleId: "R-INS-3", severity: alerts.length ? "HIGH" : "LOW", detail: `${alerts.length} open security alert(s) require triage` },
    ];
    const riskScore = Math.min(100, comp * 40 + alerts.length * 10 + pend * 5);
    return M.AIAnalysis.create({
      workspaceId: wsId,
      analysisType: "INSIGHTS",
      engine: "RULE_BASED",
      modelVersion: RULE_VERSION,
      findings,
      riskScore,
      confidence: null,
      status: "COMPLETED",
      requestedBy: req.user.id,
      contentAnalyzed: false,
      summary: `Workspace insights across ${cases} cases and ${evs.length} evidence items.`,
    });
  }

  return null;
}

module.exports = { checkServiceHealth, runAnalysis, RULE_VERSION };
