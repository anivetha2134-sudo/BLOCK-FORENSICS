const M = require("../models");
const { raiseAlert } = require("./core");

/** Scans recent workspace AuditLog/CustodyEvent records for suspicious patterns and raises AIAlerts. */
async function scanWorkspaceAlerts(workspaceId) {
  const since = new Date(Date.now() - 3600 * 1000);
  const logs = await M.AuditLog.find({ workspaceId, createdAt: { $gte: since } });

  const deniedByActor = {};
  const downloadsByActor = {};
  for (const l of logs) {
    if (!l.actorId) continue;
    if (l.outcome === "DENIED") deniedByActor[l.actorId] = (deniedByActor[l.actorId] || 0) + 1;
    if (l.action === "EVIDENCE_DOWNLOADED") downloadsByActor[l.actorId] = (downloadsByActor[l.actorId] || 0) + 1;
  }

  const created = [];
  for (const [actorId, count] of Object.entries(deniedByActor)) {
    if (count >= 3) {
      created.push(await raiseAlert(workspaceId, {
        category: "SUSPICIOUS_INVESTIGATOR_ACTIVITY",
        severity: "HIGH",
        description: `User ${actorId} triggered ${count} denied access attempts in the last hour`,
        actorId,
        source: "RULE",
      }));
    }
  }
  for (const [actorId, count] of Object.entries(downloadsByActor)) {
    if (count >= 10) {
      created.push(await raiseAlert(workspaceId, {
        category: "UNUSUAL_ACCESS_PATTERN",
        severity: "MEDIUM",
        description: `User ${actorId} downloaded evidence ${count} times in the last hour`,
        actorId,
        source: "RULE",
      }));
    }
  }
  return created;
}

module.exports = { scanWorkspaceAlerts };
