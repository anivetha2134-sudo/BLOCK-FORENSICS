const express = require("express");
const M = require("../../models");
const { wrap, clean } = require("../../middleware");

const router = express.Router();

router.get("/", wrap(async (req, res) => {
  const workspaceId = req.ws.workspaceId;
  const isInv = req.user.role === "INVESTIGATOR";

  let caseFilter = { workspaceId };
  let evFilter = { workspaceId };
  let alertFilter = { workspaceId };

  if (isInv) {
    caseFilter.assignedInvestigators = req.user.id;
    const assigned = await M.Case.find(caseFilter).select("id");
    const caseIds = assigned.map((c) => c.id);
    evFilter.caseId = { $in: caseIds };
    alertFilter.$or = [{ caseId: { $in: caseIds } }, { actorId: req.user.id }];
  }

  const [
    cases,
    evidences,
    activeInvestigators,
    pendingAccessRequests,
    pendingTransfers,
    pendingApprovals,
    openAlerts,
    allAlerts,
    recentCustody,
    recentActivity,
    latestPreservation,
  ] = await Promise.all([
    M.Case.find(caseFilter).sort({ updatedAt: -1 }),
    M.Evidence.find(evFilter).select("-crypto").sort({ createdAt: -1 }),
    isInv ? Promise.resolve(0) : M.User.countDocuments({ workspaceId, role: "INVESTIGATOR", status: "ACTIVE" }),
    M.AccessRequest.countDocuments({ workspaceId, status: "PENDING", ...(isInv ? { investigatorId: req.user.id } : {}) }),
    M.TransferRequest.countDocuments({ workspaceId, status: { $in: ["PENDING", "AWAITING_SECOND_APPROVAL"] }, ...(isInv ? { $or: [{ fromId: req.user.id }, { toId: req.user.id }] } : {}) }),
    isInv ? Promise.resolve(0) : M.AdminApproval.countDocuments({ workspaceId, status: "PENDING" }),
    M.AIAlert.countDocuments({ ...alertFilter, status: "OPEN" }),
    M.AIAlert.find(alertFilter).sort({ createdAt: -1 }).limit(20),
    M.CustodyEvent.find({ workspaceId, ...(isInv ? { caseId: evFilter.caseId } : {}) }).sort({ timestamp: -1 }).limit(15),
    M.AuditLog.find({ workspaceId, ...(isInv ? { actorId: req.user.id } : {}) }).sort({ createdAt: -1 }).limit(15),
    M.PreservationRecord.aggregate([
      { $match: { workspaceId } },
      { $sort: { checkedAt: -1 } },
      { $group: { _id: "$evidenceId", health: { $first: "$health" } } },
    ]),
  ]);

  const activeInvestigations = cases.filter((c) => ["OPEN", "IN_PROGRESS", "ON_HOLD"].includes(c.status)).length;
  const closedInvestigations = cases.filter((c) => ["CLOSED", "ARCHIVED"].includes(c.status)).length;
  const verified = evidences.filter((e) => e.integrity === "INTACT").length;
  const compromised = evidences.filter((e) => e.integrity === "COMPROMISED").length;
  const registered = evidences.filter((e) => e.status === "REGISTERED" || !!e.txHash).length;
  const pendingChain = evidences.filter((e) => e.status === "PENDING_CHAIN").length;

  const presMap = Object.fromEntries(latestPreservation.map((p) => [p._id, p.health]));
  const preservation = { healthy: 0, attention: 0, failed: 0, unknown: 0 };
  for (const e of evidences) {
    const h = (presMap[e.id] || "UNKNOWN").toLowerCase();
    if (preservation[h] !== undefined) preservation[h]++;
    else preservation.unknown++;
  }

  const countBy = (arr, key) => {
    const m = {};
    for (const x of arr) { const v = x[key] || "UNKNOWN"; m[v] = (m[v] || 0) + 1; }
    return Object.entries(m).map(([name, value]) => ({ name, value }));
  };

  // Uploads over time (last 14 days)
  const dayBuckets = {};
  for (let i = 13; i >= 0; i--) {
    const d = new Date(Date.now() - i * 86400000).toISOString().slice(0, 10);
    dayBuckets[d] = 0;
  }
  for (const e of evidences) {
    const d = new Date(e.createdAt).toISOString().slice(0, 10);
    if (dayBuckets[d] !== undefined) dayBuckets[d]++;
  }
  const uploadsOverTime = Object.entries(dayBuckets).map(([date, count]) => ({ date, count }));

  // Risk indicator derived strictly from actual workspace state
  const factors = [];
  let riskScore = 0;
  if (compromised > 0) { riskScore += 50; factors.push(`${compromised} compromised evidence item(s)`); }
  if (preservation.failed > 0) { riskScore += 25; factors.push(`${preservation.failed} failed preservation check(s)`); }
  const critAlerts = allAlerts.filter((a) => a.status === "OPEN" && a.severity === "CRITICAL").length;
  if (critAlerts > 0) { riskScore += 25; factors.push(`${critAlerts} open CRITICAL alert(s)`); }
  if (pendingChain > 0) { riskScore += 10; factors.push(`${pendingChain} evidence item(s) pending blockchain registration`); }
  riskScore = Math.min(100, riskScore);
  const riskLevel = riskScore >= 60 ? "CRITICAL" : riskScore >= 35 ? "HIGH" : riskScore >= 15 ? "MEDIUM" : "LOW";

  res.json({
    role: req.user.role,
    totals: {
      cases: cases.length,
      activeInvestigations,
      closedInvestigations,
      evidence: evidences.length,
      verified,
      compromised,
      pendingEvidenceApprovals: pendingTransfers + pendingApprovals,
      activeInvestigators,
      pendingAccessRequests,
      openAlerts,
    },
    blockchain: {
      registered,
      pendingChain,
      contractAddress: req.ws.contractAddress,
      chainId: req.ws.chainId,
      network: req.ws.networkName,
    },
    preservation,
    charts: {
      evidenceByIntegrity: countBy(evidences, "integrity"),
      casesByStatus: countBy(cases, "status"),
      alertsBySeverity: countBy(allAlerts, "severity"),
      uploadsOverTime,
    },
    recentCases: cases.slice(0, 6).map(clean),
    recentAlerts: allAlerts.slice(0, 8).map(clean),
    recentCustody: recentCustody.map(clean),
    recentInvestigatorActivity: recentActivity.map(clean),
    risk: { level: riskLevel, score: riskScore, factors },
  });
}));

module.exports = router;
