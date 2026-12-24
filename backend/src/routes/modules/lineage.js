const express = require("express");
const multer = require("multer");
const { z } = require("zod");
const config = require("../../config");
const M = require("../../models");
const { wrap, parse, HttpError, clean } = require("../../middleware");
const { getAuthorizedEvidence, getAuthorizedCase } = require("../../services/access");
const { createEvidenceFromUpload } = require("../../services/upload");

const router = express.Router();
const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: config.maxUploadBytes, files: 1 } });

// Build connected lineage graph (ancestors + descendants) for an authorized evidence item
router.get("/:evidenceId", wrap(async (req, res) => {
  const startEv = await getAuthorizedEvidence(req, req.params.evidenceId);
  if (!startEv) throw new HttpError(404, "Evidence not found", "NOT_FOUND");

  const wsId = req.ws.workspaceId;
  const visited = new Set([startEv.id]);
  const queue = [startEv.id];
  const lineageRows = [];

  while (queue.length) {
    const cur = queue.shift();
    const rows = await M.EvidenceLineage.find({
      workspaceId: wsId,
      $or: [{ evidenceId: cur }, { parentId: cur }],
    });
    for (const r of rows) {
      lineageRows.push(r);
      if (r.parentId && !visited.has(r.parentId)) { visited.add(r.parentId); queue.push(r.parentId); }
      if (r.evidenceId && !visited.has(r.evidenceId)) { visited.add(r.evidenceId); queue.push(r.evidenceId); }
    }
  }

  const evs = await M.Evidence.find({ workspaceId: wsId, id: { $in: [...visited] } }).select("-crypto");
  const evMap = Object.fromEntries(evs.map((e) => [e.id, e]));
  const linByEv = Object.fromEntries(lineageRows.map((r) => [r.evidenceId, r]));

  const nodes = [...visited]
    .filter((id) => evMap[id])
    .map((id) => {
      const e = evMap[id];
      const l = linByEv[id];
      return {
        id: e.id,
        evidenceId: e.id,
        fileName: e.fileName,
        sha256: e.sha256,
        status: e.status,
        integrity: e.integrity,
        relation: l?.relation || "ORIGINAL",
        operation: l?.operation || "ACQUISITION_UPLOAD",
        createdBy: l?.createdBy || e.uploadedBy,
        notes: l?.notes || "",
        createdAt: e.createdAt,
      };
    });

  const edgeSet = new Set();
  const edges = [];
  for (const r of lineageRows) {
    if (r.parentId && evMap[r.parentId] && evMap[r.evidenceId]) {
      const key = `${r.parentId}->${r.evidenceId}`;
      if (!edgeSet.has(key)) {
        edgeSet.add(key);
        edges.push({ id: r.id, source: r.parentId, target: r.evidenceId, relation: r.relation, operation: r.operation });
      }
    }
  }

  res.json({ rootEvidenceId: startEv.id, nodes, edges });
}));

// Upload a derived/copy/analysis-output/related artifact linked to a parent evidence item
router.post("/", upload.single("file"), wrap(async (req, res) => {
  const b = parse(z.object({
    parentEvidenceId: z.string().min(1),
    relation: z.enum(["COPY", "DERIVED", "ANALYSIS_OUTPUT", "RELATED_ARTIFACT"]),
    operation: z.string().trim().min(2).max(120),
    category: z.string().max(60).default("DERIVED"),
    description: z.string().max(2000).default(""),
    notes: z.string().max(1000).default(""),
  }), req.body);

  const parentEv = await getAuthorizedEvidence(req, b.parentEvidenceId);
  if (!parentEv) throw new HttpError(404, "Parent evidence not found", "NOT_FOUND");
  const caseDoc = await getAuthorizedCase(req, parentEv.caseId);
  if (!caseDoc) throw new HttpError(404, "Case not found", "NOT_FOUND");

  const out = await createEvidenceFromUpload(req, {
    caseDoc,
    file: req.file,
    category: b.category,
    description: b.description || `${b.relation} from ${parentEv.fileName} (${b.operation})`,
    lineage: { parentId: parentEv.id, relation: b.relation, operation: b.operation, notes: b.notes },
  });

  res.status(201).json({
    evidence: out.evidence,
    lineage: clean(out.lineage),
    registration: out.registration,
  });
}));

module.exports = router;
