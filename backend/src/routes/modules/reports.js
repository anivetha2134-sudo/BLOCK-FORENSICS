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

function fmtDate(d) {
  if (!d) return "N/A";
  try { return new Date(d).toISOString().replace("T", " ").replace(/\.\d+Z$/, " UTC"); } catch { return String(d); }
}

function fmtBytes(n) {
  if (typeof n !== "number") return "N/A";
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(2)} KB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
}

function renderPdf(data) {
  return new Promise((resolve, reject) => {
    const doc = new PDFDocument({ margin: 45, size: "A4", bufferPages: true });
    const chunks = [];
    doc.on("data", (c) => chunks.push(c));
    doc.on("end", () => resolve(Buffer.concat(chunks)));
    doc.on("error", reject);

    const pageW = doc.page.width - 90;

    // Header banner
    doc.rect(0, 0, doc.page.width, 86).fill("#0f172a");
    doc.fillColor("#38bdf8").font("Helvetica-Bold").fontSize(18).text("BLOCKFORENSICS", 45, 22);
    doc.fillColor("#e2e8f0").font("Helvetica").fontSize(9.5)
      .text("Digital Evidence Lifecycle & Forensic Process Attestation Report", 45, 44);
    doc.fillColor("#94a3b8").fontSize(8.5)
      .text(`Report Type: ${data.reportType}   |   Generated: ${fmtDate(data.generatedAt)}`, 45, 62);
    doc.moveDown(2.2);
    doc.y = 102;

    const ensureSpace = (needed = 90) => {
      if (doc.y + needed > doc.page.height - 55) doc.addPage();
    };

    const heading = (title) => {
      ensureSpace(60);
      doc.moveDown(0.5);
      const y = doc.y;
      doc.rect(45, y, pageW, 20).fill("#e2e8f0");
      doc.fillColor("#0f172a").font("Helvetica-Bold").fontSize(10.5).text(title.toUpperCase(), 52, y + 5);
      doc.y = y + 26;
      doc.fillColor("#1e293b").font("Helvetica").fontSize(9.5);
    };

    const kv = (label, value, mono = false) => {
      ensureSpace(22);
      const y = doc.y;
      doc.font("Helvetica-Bold").fontSize(9).fillColor("#475569").text(`${label}:`, 48, y, { width: 135 });
      doc.font(mono ? "Courier" : "Helvetica").fontSize(mono ? 8.2 : 9.2).fillColor("#0f172a")
        .text(value != null && value !== "" ? String(value) : "N/A", 185, y, { width: pageW - 140 });
      doc.moveDown(0.25);
    };

    const divider = () => {
      doc.moveDown(0.2);
      doc.moveTo(48, doc.y).lineTo(45 + pageW, doc.y).strokeColor("#cbd5e1").lineWidth(0.5).stroke();
      doc.moveDown(0.35);
    };

    // 1. Report & Workspace Metadata
    heading("1. Report & Workspace Overview");
    kv("Workspace Name", data.workspace?.name);
    kv("Workspace ID", data.workspace?.workspaceId, true);
    kv("Smart Contract", `${data.workspace?.contractAddress} (Chain ID: ${data.workspace?.chainId}, ${data.workspace?.networkName || "Ethereum"})`, true);
    kv("Generated By", `${data.generatedBy?.displayName || "User"} (${data.generatedBy?.role})`);
    kv("Author Wallet", data.generatedBy?.wallet, true);
    kv("Generated At", fmtDate(data.generatedAt));

    // 2. Case Details
    if (data.case) {
      heading("2. Investigation Case Details");
      kv("Case ID", data.case.id, true);
      kv("Case Title", data.case.title);
      kv("Category", data.case.category || "GENERAL");
      kv("Current Status", data.case.status);
      kv("Investigation Start", fmtDate(data.case.investigationStart || data.case.createdAt));
      if (data.case.investigationEnd) kv("Investigation End", fmtDate(data.case.investigationEnd));
      kv("Last Updated", fmtDate(data.case.updatedAt));
      kv("Description", data.case.description || "No description recorded.");
    }

    // 3. Personnel / Investigators
    if (Array.isArray(data.investigators) && data.investigators.length) {
      heading("3. Investigators & Case Personnel");
      data.investigators.forEach((u, i) => {
        ensureSpace(45);
        doc.font("Helvetica-Bold").fontSize(9.5).fillColor("#0f172a")
          .text(`${i + 1}. ${u.displayName || "Unnamed User"} (${u.role || "INVESTIGATOR"}) — Status: ${u.status || "ACTIVE"}`, 48);
        doc.font("Courier").fontSize(8.2).fillColor("#334155").text(`   Wallet: ${u.wallet}`, 48);
        if (u.lastLoginAt) doc.font("Helvetica").fontSize(8.5).fillColor("#64748b").text(`   Last Login: ${fmtDate(u.lastLoginAt)}`, 48);
        doc.moveDown(0.3);
      });
    }

    // 4. Digital Evidence Inventory
    const evList = Array.isArray(data.evidence) ? data.evidence : data.evidence ? [data.evidence] : [];
    if (evList.length) {
      heading(`4. Digital Evidence Records (${evList.length})`);
      evList.forEach((e, i) => {
        ensureSpace(125);
        doc.font("Helvetica-Bold").fontSize(10).fillColor("#0369a1")
          .text(`Evidence #${i + 1}: ${e.fileName}`, 48);
        doc.moveDown(0.2);
        kv("Evidence ID", e.id, true);
        kv("Category / Size", `${e.category || "GENERAL"} • ${fmtBytes(e.fileSize)} • MIME: ${e.mimeType || "unknown"}`);
        kv("Status / Integrity", `Status: ${e.status}   |   Integrity: ${e.integrity}   |   Frozen: ${e.frozen ? "YES" : "NO"}`);
        kv("Original SHA-256", e.sha256, true);
        kv("Encrypted SHA-256", e.encryptedSha256, true);
        kv("IPFS CID", `${e.cid} (${e.storageProvider})`, true);
        kv("Blockchain Tx", e.txHash || "Pending On-Chain Registration", true);
        if (e.blockNumber) kv("Block / Timestamp", `Block #${e.blockNumber} • ${fmtDate(e.chainTimestamp)}`);
        kv("Uploaded By", `${e.uploadedByWallet || e.uploadedBy} at ${fmtDate(e.createdAt)}`);
        if (i < evList.length - 1) divider();
      });
    }

    // 5. Integrity Verifications
    if (Array.isArray(data.verifications) && data.verifications.length) {
      heading(`5. Integrity Verification History (${data.verifications.length})`);
      data.verifications.forEach((v, i) => {
        ensureSpace(75);
        doc.font("Helvetica-Bold").fontSize(9.5).fillColor(v.result === "INTACT" ? "#047857" : "#be123c")
          .text(`${i + 1}. Result: ${v.result}  (${fmtDate(v.verifiedAt)})`, 48);
        kv("Evidence ID", v.evidenceId, true);
        kv("Verified By", v.verifiedByWallet || v.verifiedBy, true);
        kv("Chain Match", v.chainMatch ? "YES — Matches Ethereum commitment" : "NO / Unavailable");
        kv("Summary", v.reason || "N/A");
        if (i < data.verifications.length - 1) divider();
      });
    }

    // 6. Chain of Custody Timeline
    if (Array.isArray(data.custodyTimeline) && data.custodyTimeline.length) {
      heading(`6. Chain of Custody Timeline (${data.custodyTimeline.length} Events)`);
      data.custodyTimeline.forEach((ev) => {
        ensureSpace(45);
        doc.font("Helvetica-Bold").fontSize(9).fillColor("#0f172a")
          .text(`#${ev.seq}  [${fmtDate(ev.timestamp)}]  ${ev.action}`, 48);
        doc.font("Courier").fontSize(8).fillColor("#334155")
          .text(`    Evidence: ${ev.evidenceId}  |  Actor: ${ev.actorWallet || "system"}`, 48);
        doc.font("Courier").fontSize(7.8).fillColor("#64748b")
          .text(`    Event Hash: ${ev.eventHash}${ev.txHash ? `  |  Tx: ${ev.txHash}` : ""}`, 48);
        doc.moveDown(0.25);
      });
    }

    // 7. Process Attestations
    if (Array.isArray(data.attestations) && data.attestations.length) {
      heading(`7. Forensic Process Attestations (${data.attestations.length})`);
      data.attestations.forEach((a, i) => {
        ensureSpace(55);
        doc.font("Helvetica-Bold").fontSize(9.2).fillColor("#0f172a")
          .text(`${i + 1}. ${a.processName} — ${a.tool} (${a.executedBy}) [${a.status}]`, 48);
        kv("Executed At", fmtDate(a.executedAt));
        kv("Input Hash", a.inputHash, true);
        if (a.txHash) kv("Blockchain Tx", a.txHash, true);
        if (i < data.attestations.length - 1) divider();
      });
    }

    // 8. Transfers & Freeze History
    if (Array.isArray(data.transfers) && data.transfers.length) {
      heading(`Evidence Transfer History (${data.transfers.length})`);
      data.transfers.forEach((t, i) => {
        ensureSpace(50);
        doc.font("Helvetica-Bold").fontSize(9.2).fillColor("#0f172a")
          .text(`${i + 1}. Transfer ${t.id} — Status: ${t.status}${t.highRisk ? " (HIGH RISK)" : ""}`, 48);
        kv("Evidence ID", t.evidenceId, true);
        kv("From → To", `${t.fromId} → ${t.toId}`);
        kv("Reason", t.reason);
        if (i < data.transfers.length - 1) divider();
      });
    }

    if (Array.isArray(data.freezes) && data.freezes.length) {
      heading(`Evidence Freeze & Legal Hold History (${data.freezes.length})`);
      data.freezes.forEach((fr, i) => {
        ensureSpace(50);
        doc.font("Helvetica-Bold").fontSize(9.2).fillColor("#0f172a")
          .text(`${i + 1}. ${fr.evidenceId} — ${fr.active ? "ACTIVE FREEZE" : "UNFROZEN"}`, 48);
        kv("Reason", fr.reason);
        kv("Frozen At", fmtDate(fr.frozenAt));
        if (fr.unfrozenAt) kv("Unfrozen At", `${fmtDate(fr.unfrozenAt)} (${fr.unfreezeReason || ""})`);
        if (i < data.freezes.length - 1) divider();
      });
    }

    // 9. AI Findings & Security Alerts
    if (Array.isArray(data.aiFindings) && data.aiFindings.length) {
      heading(`AI Forensic Analysis Findings (${data.aiFindings.length})`);
      data.aiFindings.forEach((a, i) => {
        ensureSpace(65);
        doc.font("Helvetica-Bold").fontSize(9.5).fillColor("#0f172a")
          .text(`${i + 1}. ${a.analysisType} — Risk Score: ${a.riskScore}/100  (${a.engine} / ${a.modelVersion})`, 48);
        kv("Summary", a.summary);
        (a.findings || []).forEach((f) => {
          ensureSpace(18);
          doc.font("Helvetica").fontSize(8.5).fillColor("#334155")
            .text(`   • [${f.severity || "INFO"}] ${f.ruleId || f.code || ""}: ${f.detail}`, 52);
        });
        if (i < data.aiFindings.length - 1) divider();
      });
    }

    if (Array.isArray(data.alerts) && data.alerts.length) {
      heading(`Security & AI Alerts (${data.alerts.length})`);
      data.alerts.forEach((a, i) => {
        ensureSpace(50);
        doc.font("Helvetica-Bold").fontSize(9.2).fillColor(a.severity === "CRITICAL" ? "#be123c" : "#0f172a")
          .text(`${i + 1}. [${a.severity}] ${a.category} — Status: ${a.status} (${fmtDate(a.createdAt)})`, 48);
        doc.font("Helvetica").fontSize(8.8).fillColor("#334155").text(`   ${a.description}`, 48);
        if (a.resolutionNotes) doc.fillColor("#047857").text(`   Resolution: ${a.resolutionNotes}`, 48);
        doc.moveDown(0.25);
      });
    }

    // 10. Preservation & Activity logs
    if (Array.isArray(data.preservationRecords) && data.preservationRecords.length) {
      heading(`Preservation Monitoring Records (${data.preservationRecords.length})`);
      data.preservationRecords.forEach((p, i) => {
        ensureSpace(35);
        doc.font("Helvetica-Bold").fontSize(9).fillColor("#0f172a")
          .text(`${i + 1}. ${p.evidenceId} — Health: ${p.health} (${fmtDate(p.checkedAt)})`, 48);
        doc.font("Helvetica").fontSize(8.5).fillColor("#475569")
          .text(`   IPFS: ${p.ipfsAvailable ? "OK" : "FAILED"} | Chain: ${p.chainRegistered ? "OK" : "PENDING"} | ${p.detail}`, 48);
        doc.moveDown(0.2);
      });
    }

    if (Array.isArray(data.activities) && data.activities.length) {
      heading(`Investigator Audit Activities (${data.activities.length})`);
      data.activities.slice(0, 60).forEach((act) => {
        ensureSpace(22);
        doc.font("Helvetica").fontSize(8.5).fillColor("#1e293b")
          .text(`• [${fmtDate(act.createdAt)}] ${act.action} (${act.outcome}) — ${act.actorWallet || act.actorId}`, 48);
      });
    }

    // Add page numbers & footer to every page
    const range = doc.bufferedPageRange();
    for (let i = range.start; i < range.start + range.count; i++) {
      doc.switchToPage(i);
      doc.font("Helvetica").fontSize(8).fillColor("#64748b").text(
        `BlockForensics Official Forensic Report — Confidential  |  Page ${i + 1} of ${range.count}`,
        45,
        doc.page.height - 35,
        { align: "center", width: pageW }
      );
    }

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
