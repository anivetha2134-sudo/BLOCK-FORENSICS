const M = require("../models");

/** Case-level authorization. Admins: any case in their workspace. Investigators: only assigned cases. */
async function getAuthorizedCase(req, caseId) {
  if (typeof caseId !== "string") return null;
  const c = await M.Case.findOne({ workspaceId: req.ws.workspaceId, id: caseId });
  if (!c) return null;
  if (req.user.role === "ADMIN") return c;
  return c.assignedInvestigators.includes(req.user.id) ? c : null;
}

async function getAuthorizedEvidence(req, evidenceId) {
  if (typeof evidenceId !== "string") return null;
  const ev = await M.Evidence.findOne({ workspaceId: req.ws.workspaceId, id: evidenceId });
  if (!ev) return null;
  if (req.user.role === "ADMIN") return ev;
  const c = await getAuthorizedCase(req, ev.caseId);
  return c ? ev : null;
}

/** Active, unexpired, unrevoked temporary-access grant. Expiry enforced here on every call. */
async function activeGrant(workspaceId, userId, evidenceId) {
  const now = new Date();
  const g = await M.AccessRequest.findOne({ workspaceId, investigatorId: userId, evidenceId, status: "APPROVED", revoked: false, startTime: { $lte: now }, expiryTime: { $gt: now } });
  return g;
}
/** Marks lapsed approvals as EXPIRED (called lazily and by monitor). */
async function expireGrants(workspaceId) {
  await M.AccessRequest.updateMany({ workspaceId, status: "APPROVED", revoked: false, expiryTime: { $lte: new Date() } }, { $set: { status: "EXPIRED" } });
}

/** Content access (decrypt/verify/download). Returns {ok, reason}. */
async function canAccessContent(req, ev) {
  if (req.user.role === "ADMIN") return { ok: true };
  if (!(await getAuthorizedCase(req, ev.caseId))) return { ok: false, reason: "NOT_ASSIGNED" };
  if (!req.ws.settings.requireTempAccess) return { ok: true };
  const g = await activeGrant(req.ws.workspaceId, req.user.id, ev.id);
  if (g) return { ok: true, grant: g };
  const expired = await M.AccessRequest.findOne({ workspaceId: req.ws.workspaceId, investigatorId: req.user.id, evidenceId: ev.id, status: { $in: ["APPROVED", "EXPIRED"] }, expiryTime: { $lte: new Date() } });
  return { ok: false, reason: expired ? "ACCESS_EXPIRED" : "NO_ACCESS_GRANT" };
}

module.exports = { getAuthorizedCase, getAuthorizedEvidence, canAccessContent, activeGrant, expireGrants };
