const express = require("express");
const { z } = require("zod");
const M = require("../../models");
const aiSvc = require("../../services/ai");
const { wrap, parse, HttpError, clean } = require("../../middleware");
const { audit } = require("../../services/core");
const { getAuthorizedEvidence } = require("../../services/access");

const router = express.Router();

const TYPES = [
  "METADATA_ANALYSIS",
  "FILE_ANOMALY",
  "EVIDENCE_RISK",
  "INVESTIGATOR_ACTIVITY",
  "ACCESS_PATTERN",
  "CORRELATION",
  "INSIGHTS",
];

router.get("/status", wrap(async (req, res) => {
  res.json(await aiSvc.checkServiceHealth());
}));

router.get("/analyses", wrap(async (req, res) => {
  const q = parse(z.object({ evidenceId: z.string().optional(), type: z.enum(TYPES).optional() }), req.query);
  const f = { workspaceId: req.ws.workspaceId };
  if (req.user.role === "INVESTIGATOR") {
    const mine = await M.Case.find({ workspaceId: req.ws.workspaceId, assignedInvestigators: req.user.id }).select("id");
    f.caseId = { $in: mine.map((c) => c.id) };
  }
  if (q.evidenceId) f.evidenceId = q.evidenceId;
  if (q.type) f.analysisType = q.type;
  const items = await M.AIAnalysis.find(f).sort({ createdAt: -1 }).limit(100);
  res.json({ items: items.map(clean) });
}));

router.post("/analyze", wrap(async (req, res) => {
  const b = parse(z.object({
    type: z.enum(TYPES),
    evidenceId: z.string().optional(),
  }).strict(), req.body);

  if (["METADATA_ANALYSIS", "FILE_ANOMALY", "EVIDENCE_RISK"].includes(b.type)) {
    if (!b.evidenceId) throw new HttpError(400, "evidenceId is required for file/evidence analysis", "VALIDATION");
    const ev = await getAuthorizedEvidence(req, b.evidenceId);
    if (!ev) throw new HttpError(404, "Evidence not found", "NOT_FOUND");
  } else if (req.user.role !== "ADMIN" && ["INVESTIGATOR_ACTIVITY", "ACCESS_PATTERN", "CORRELATION"].includes(b.type)) {
    throw new HttpError(403, `Analysis type ${b.type} requires Admin privileges`, "FORBIDDEN");
  }

  const rec = await aiSvc.runAnalysis(req, b);
  if (!rec) throw new HttpError(404, "Target not found", "NOT_FOUND");
  await audit(req, "AI_ANALYSIS_RUN", { resource: "ai_analysis", resourceId: rec.id, details: { type: b.type, engine: rec.engine, riskScore: rec.riskScore } });
  res.status(201).json(clean(rec));
}));

module.exports = router;
