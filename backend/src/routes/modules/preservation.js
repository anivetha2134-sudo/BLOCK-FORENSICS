const express = require("express");
const M = require("../../models");
const { wrap, requireRole, HttpError, clean } = require("../../middleware");
const { audit } = require("../../services/core");
const { getAuthorizedEvidence } = require("../../services/access");
const { runWorkspaceCheck } = require("../../services/preservation");

const router = express.Router();

router.get("/", wrap(async (req, res) => {
  const workspaceId = req.ws.workspaceId;
  const evFilter = { workspaceId };
  if (req.user.role === "INVESTIGATOR") {
    const mine = await M.Case.find({ workspaceId, assignedInvestigators: req.user.id }).select("id");
    evFilter.caseId = { $in: mine.map((c) => c.id) };
  }

  const evidences = await M.Evidence.find(evFilter).select("-crypto").sort({ createdAt: -1 });
  const latest = await M.PreservationRecord.aggregate([
    { $match: { workspaceId } },
    { $sort: { checkedAt: -1 } },
    {
      $group: {
        _id: "$evidenceId",
        health: { $first: "$health" },
        ipfsAvailable: { $first: "$ipfsAvailable" },
        storageRefOk: { $first: "$storageRefOk" },
        chainRegistered: { $first: "$chainRegistered" },
        integrityOk: { $first: "$integrityOk" },
        detail: { $first: "$detail" },
        checkedAt: { $first: "$checkedAt" },
      },
    },
  ]);
  const lMap = Object.fromEntries(latest.map((x) => [x._id, x]));
  const failedRetrievals = await M.PreservationRecord.countDocuments({ workspaceId, ipfsAvailable: false });

  const summary = { total: evidences.length, healthy: 0, attention: 0, failed: 0, unknown: 0, failedRetrievals, lastRunAt: null };
  const items = evidences.map((e) => {
    const r = lMap[e.id];
    const health = r ? r.health : "UNKNOWN";
    summary[health.toLowerCase()] = (summary[health.toLowerCase()] || 0) + 1;
    if (r?.checkedAt && (!summary.lastRunAt || r.checkedAt > summary.lastRunAt)) summary.lastRunAt = r.checkedAt;
    return {
      evidenceId: e.id,
      caseId: e.caseId,
      fileName: e.fileName,
      cid: e.cid,
      storageProvider: e.storageProvider,
      status: e.status,
      integrity: e.integrity,
      health,
      ipfsAvailable: r ? r.ipfsAvailable : null,
      storageRefOk: r ? r.storageRefOk : null,
      chainRegistered: r ? r.chainRegistered : null,
      integrityOk: r ? r.integrityOk : null,
      detail: r ? r.detail : "Not yet checked",
      checkedAt: r ? r.checkedAt : null,
    };
  });

  res.json({ summary, items });
}));

router.post("/run", requireRole("ADMIN"), wrap(async (req, res) => {
  const results = await runWorkspaceCheck(req.ws, "MANUAL");
  await audit(req, "PRESERVATION_CHECK_RUN", { resource: "preservation", details: { checked: results.length } });
  res.json({ checked: results.length, records: results.map(clean) });
}));

router.get("/:evidenceId", wrap(async (req, res) => {
  const ev = await getAuthorizedEvidence(req, req.params.evidenceId);
  if (!ev) throw new HttpError(404, "Evidence not found", "NOT_FOUND");
  const history = await M.PreservationRecord.find({ workspaceId: req.ws.workspaceId, evidenceId: ev.id }).sort({ checkedAt: -1 }).limit(30);
  res.json({ evidenceId: ev.id, history: history.map(clean) });
}));

module.exports = router;
