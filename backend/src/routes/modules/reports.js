const express = require("express");
const fs = require("fs");
const path = require("path");
const PDFDocument = require("pdfkit");
const { z } = require("zod");
const config = require("../../config");
const M = require("../../models");
const { sha256Hex } = require("../../services/crypto");
const { wrap, parse, HttpError, clean, publicEvidence } = require("../../middleware");
const { audit } = require("../../services/core");
const { getAuthorizedCase, getAuthorizedEvidence } = require("../../services/access");

const router = express.Router();

const REPORT_TYPES = [
  "CASE",
  "EVIDENCE",
  "INTEGRITY",
  "CUSTODY",
  "INVESTIGATOR_ACTIVITY",
  "TRANSFERS",
  "FREEZE_HISTORY",
  "AI_INVESTIGATION",
  "SECURITY_ALERTS",
  "PRESERVATION",
];

const ADMIN_ONLY_TYPES = new Set(["INVESTIGATOR_ACTIVITY", "SECURITY_ALERTS", "PRESERVATION"]);

async function buildReportData(req, type, subjectId) {
  const wsId = req.ws.workspaceId;
  const base = {
    project: "BlockForensics - Blockchain-Based Digital Evidence Lifecycle and Forensic Process Attestation Framework",
    reportType: type,
    generatedAt: new Date().toISOString(),
    generatedBy: { id: req.user.id, wallet: req.user.wallet, role: req.user.role, displayName: req.user.displayName },
    workspace: { workspaceId: wsId, name: req.ws.name, contractAddress: req.ws.contractAddress, chainId: req.ws.chainId, networkName: req.ws.networkName },
  };

  if (type === "CASE") {
    if (!subjectId) throw new HttpError(400, "subjectId (caseId) is required for CASE report", "VALIDATION");
    const c = await getAuthorizedCase(req, subjectId);
    if (!c) throw new HttpError(404, "Case not found", "NOT_FOUND");
    const [evs, custody, verifications, ai, alerts, users] = await Promise.all([
      M.Evidence.find({ workspaceId: wsId, caseId: c.id }).select("-crypto"),
      M.CustodyEvent.find({ workspaceId: wsId, caseId: c.id }).sort({ timestamp: 1 }),
      M.Verification.find({ workspaceId: wsId }).sort({ verifiedAt: -1 }),
      M.AIAnalysis.find({ workspaceId: wsId, caseId: c.id }).sort({ createdAt: -1 }),
      M.AIAlert.find({ workspaceId: wsId, caseId: c.id }).sort({ createdAt: -1 }),
      M.User.find({ workspaceId: wsId, id: { $in: [c.createdBy, ...c.assignedInvestigators] } }).select("id wallet displayName role status"),
    ]);
    const evIds = new Set(evs.map((e) => e.id));
    return {
      ...base,
      case: clean(c),
      investigators: users.map(clean),
      evidence: evs.map(publicEvidence),
      verifications: verifications.filter((v) => evIds.has(v.evidenceId)).map(clean),
      custodyTimeline: custody.map(clean),
      aiFindings: ai.map(clean),
      alerts: alerts.map(clean),
    };
  }

  if (type === "EVIDENCE" || type === "INTEGRITY" || type === "CUSTODY") {
    if (!subjectId) throw new HttpError(400, `subjectId (evidenceId) is required for ${type} report`, "VALIDATION");
    const ev = await getAuthorizedEvidence(req, subjectId);
    if (!ev) throw new HttpError(404, "Evidence not found", "NOT_FOUND");
    const [c, meta, custody, verifications, attestations, ai, freezes] = await Promise.all([
      M.Case.findOne({ workspaceId: wsId, id: ev.caseId }),
      M.EvidenceMetadata.findOne({ workspaceId: wsId, evidenceId: ev.id }),
      M.CustodyEvent.find({ workspaceId: wsId, evidenceId: ev.id }).sort({ seq: 1 }),
      M.Verification.find({ workspaceId: wsId, evidenceId: ev.id }).sort({ verifiedAt: -1 }),
      M.ProcessAttestation.find({ workspaceId: wsId, evidenceId: ev.id }).sort({ executedAt: 1 }),
      M.AIAnalysis.find({ workspaceId: wsId, evidenceId: ev.id }).sort({ createdAt: -1 }),
      M.FreezeRecord.find({ workspaceId: wsId, evidenceId: ev.id }).sort({ frozenAt: -1 }),
    ]);
    return {
      ...base,
      case: c && clean(c),
      evidence: publicEvidence(ev),
      metadata: meta && clean(meta),
      blockchainDetails: { contractAddress: req.ws.contractAddress, chainId: req.ws.chainId, txHash: ev.txHash, blockNumber: ev.blockNumber, chainTimestamp: ev.chainTimestamp },
      verifications: verifications.map(clean),
      custodyTimeline: custody.map(clean),
      attestations: attestations.map(clean),
      freezes: freezes.map(clean),
      aiFindings: ai.map(clean),
    };
  }

  if (type === "INVESTIGATOR_ACTIVITY") {
    const f = { workspaceId: wsId };
    if (subjectId) f.actorId = subjectId;
    const [logs, users] = await Promise.all([
      M.AuditLog.find(f).sort({ createdAt: -1 }).limit(200),
      M.User.find({ workspaceId: wsId, role: "INVESTIGATOR" }).select("id wallet displayName status lastLoginAt"),
    ]);
    return { ...base, investigators: users.map(clean), activities: logs.map(clean) };
  }

  if (type === "TRANSFERS") {
    const f = { workspaceId: wsId };
    if (req.user.role === "INVESTIGATOR") f.$or = [{ fromId: req.user.id }, { toId: req.user.id }];
    if (subjectId) f.evidenceId = subjectId;
    const transfers = await M.TransferRequest.find(f).sort({ createdAt: -1 }).limit(200);
    return { ...base, transfers: transfers.map(clean) };
  }

  if (type === "FREEZE_HISTORY") {
    const f = { workspaceId: wsId };
    if (req.user.role === "INVESTIGATOR") {
      const mine = await M.Case.find({ workspaceId: wsId, assignedInvestigators: req.user.id }).select("id");
      f.caseId = { $in: mine.map((c) => c.id) };
    }
    if (subjectId) f.evidenceId = subjectId;
    const freezes = await M.FreezeRecord.find(f).sort({ frozenAt: -1 }).limit(200);
    return { ...base, freezes: freezes.map(clean) };
  }

  if (type === "AI_INVESTIGATION") {
    const f = { workspaceId: wsId };
    if (req.user.role === "INVESTIGATOR") {
      const mine = await M.Case.find({ workspaceId: wsId, assignedInvestigators: req.user.id }).select("id");
      f.caseId = { $in: mine.map((c) => c.id) };
    }
    if (subjectId) f.evidenceId = subjectId;
    const analyses = await M.AIAnalysis.find(f).sort({ createdAt: -1 }).limit(200);
    return { ...base, aiFindings: analyses.map(clean) };
  }

  if (type === "SECURITY_ALERTS") {
    const alerts = await M.AIAlert.find({ workspaceId: wsId }).sort({ createdAt: -1 }).limit(200);
    return { ...base, alerts: alerts.map(clean) };
  }

  if (type === "PRESERVATION") {
    const records = await M.PreservationRecord.find({ workspaceId: wsId }).sort({ checkedAt: -1 }).limit(200);
    return { ...base, preservationRecords: records.map(clean) };
  }

  throw new HttpError(400, "Unsupported report type", "VALIDATION");
}

function renderPdf(data) {
  return new Promise((resolve, reject) => {
    const doc = new PDFDocument({ margin: 45, size: "A4" });
    const chunks = [];
    doc.on("data", (c) => chunks.push(c));
    doc.on("end", () => resolve(Buffer.concat(chunks)));
    doc.on("error", reject);

    doc.fontSize(18).text("BlockForensics Forensic Report", { align: "left" });
    doc.fontSize(10).fillColor("#555555").text(data.project);
    doc.moveDown(0.5);
    doc.fillColor("#000000").fontSize(11).text(`Report Type: ${data.reportType}`);
    doc.text(`Generated At: ${data.generatedAt}`);
    doc.text(`Generated By: ${data.generatedBy.displayName || data.generatedBy.wallet} (${data.generatedBy.role})`);
    doc.text(`Workspace: ${data.workspace.name} (${data.workspace.workspaceId})`);
    doc.text(`Smart Contract: ${data.workspace.contractAddress} (Chain ID: ${data.workspace.chainId})`);
    doc.moveDown();

    const section = (title, obj) => {
      if (!obj || (Array.isArray(obj) && !obj.length)) return;
      doc.fontSize(13).fillColor("#0f172a").text(title, { underline: true });
      doc.moveDown(0.3);
      doc.fontSize(9).fillColor("#1e293b");
      const text = JSON.stringify(obj, null, 2);
      const lines = text.split("\n").slice(0, 120);
      doc.text(lines.join("\n"));
      if (text.split("\n").length > 120) doc.text("... (truncated in PDF; export JSON for full payload)");
      doc.moveDown(0.8);
    };

    if (data.case) section("Case Details", data.case);
    if (data.evidence) section("Evidence Details (SHA-256, CID, Blockchain Tx)", data.evidence);
    if (data.blockchainDetails) section("Blockchain Commitment Details", data.blockchainDetails);
    if (data.verifications) section("Integrity Verification Results", data.verifications);
    if (data.custodyTimeline) section("Chain of Custody Timeline", data.custodyTimeline);
    if (data.investigators) section("Investigator Information", data.investigators);
    if (data.transfers) section("Evidence Transfers", data.transfers);
    if (data.freezes) section("Evidence Freeze History", data.freezes);
    if (data.aiFindings) section("AI Investigation Findings", data.aiFindings);
    if (data.alerts) section("Security Alerts", data.alerts);
    if (data.preservationRecords) section("Preservation Monitoring Records", data.preservationRecords);
    if (data.activities) section("Investigator Activities", data.activities);

    doc.end();
  });
}

router.get("/", wrap(async (req, res) => {
  const f = { workspaceId: req.ws.workspaceId };
  if (req.user.role === "INVESTIGATOR") f.generatedBy = req.user.id;
  const items = await M.Report.find(f).sort({ createdAt: -1 }).limit(100);
  res.json({ items: items.map(clean) });
}));

router.post("/", wrap(async (req, res) => {
  const b = parse(z.object({
    type: z.enum(REPORT_TYPES),
    format: z.enum(["PDF", "JSON"]).default("PDF"),
    subjectId: z.string().optional(),
  }).strict(), req.body);

  if (req.user.role !== "ADMIN" && ADMIN_ONLY_TYPES.has(b.type)) {
    throw new HttpError(403, `Report type ${b.type} requires Admin privileges`, "FORBIDDEN");
  }

  const data = await buildReportData(req, b.type, b.subjectId);
  const buf = b.format === "PDF" ? await renderPdf(data) : Buffer.from(JSON.stringify(data, null, 2), "utf8");

  const id = M.uid("REP");
  const wsDir = path.join(config.dirs.reports, req.ws.workspaceId.replace(/[^a-zA-Z0-9_-]/g, "_"));
  fs.mkdirSync(wsDir, { recursive: true });
  const ext = b.format === "PDF" ? "pdf" : "json";
  const filePath = path.join(wsDir, `${id}.${ext}`);
  fs.writeFileSync(filePath, buf);

  const rec = await M.Report.create({
    workspaceId: req.ws.workspaceId,
    id,
    type: b.type,
    format: b.format,
    subjectId: b.subjectId || null,
    generatedBy: req.user.id,
    filePath,
    sha256: sha256Hex(buf),
    size: buf.length,
  });

  await audit(req, "REPORT_GENERATED", { resource: "report", resourceId: rec.id, details: { type: b.type, format: b.format } });
  res.status(201).json(clean(rec));
}));

router.get("/:id/download", wrap(async (req, res) => {
  const f = { workspaceId: req.ws.workspaceId, id: req.params.id };
  if (req.user.role === "INVESTIGATOR") f.generatedBy = req.user.id;
  const rec = await M.Report.findOne(f);
  if (!rec) throw new HttpError(404, "Report not found", "NOT_FOUND");
  if (!rec.filePath || !fs.existsSync(rec.filePath)) throw new HttpError(404, "Report file missing on disk", "FILE_MISSING");

  const buf = fs.readFileSync(rec.filePath);
  await audit(req, "REPORT_DOWNLOADED", { resource: "report", resourceId: rec.id });
  const ext = rec.format === "PDF" ? "pdf" : "json";
  res.setHeader("Content-Type", rec.format === "PDF" ? "application/pdf" : "application/json");
  res.setHeader("Content-Disposition", `attachment; filename="${rec.id}-${rec.type.toLowerCase()}.${ext}"`);
  res.setHeader("X-Report-SHA256", rec.sha256);
  res.send(buf);
}));

module.exports = router;
