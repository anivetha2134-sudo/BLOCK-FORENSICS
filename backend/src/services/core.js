const M = require("../models");
const { sha256Hex, canonical } = require("./crypto");

const ZERO = "0".repeat(64);

const ip = (req) => (req && (req.ip || req.socket?.remoteAddress)) || "";

async function audit(req, action, { resource, resourceId, outcome = "SUCCESS", details = {}, workspaceId } = {}) {
  const u = req.user;
  const ws = workspaceId || req.ws?.workspaceId;
  if (!ws) return; // nothing to attribute to a workspace
  await M.AuditLog.create({ workspaceId: ws, actorId: u?.id, actorWallet: u?.wallet, role: u?.role, action, resource, resourceId, outcome, ip: ip(req), details });
}

async function notify(workspaceId, userIds, title, message, { type = "INFO", link } = {}) {
  const ids = [...new Set([].concat(userIds).filter(Boolean))];
  if (!ids.length) return;
  await M.Notification.insertMany(ids.map((userId) => ({ workspaceId, userId, title, message, type, link })));
}
async function notifyAdmins(workspaceId, title, message, opts) {
  const admins = await M.User.find({ workspaceId, role: "ADMIN", status: "ACTIVE" });
  await notify(workspaceId, admins.map((a) => a.id), title, message, opts);
}

/** Creates an alert (dedupes identical OPEN alerts within 10 minutes) and notifies admins for HIGH/CRITICAL. */
async function raiseAlert(workspaceId, a) {
  const dedupeKey = a.dedupeKey || sha256Hex(`${a.category}|${a.evidenceId || ""}|${a.actorId || ""}|${a.description}`);
  const since = new Date(Date.now() - 10 * 60 * 1000);
  const dup = await M.AIAlert.findOne({ workspaceId, dedupeKey, status: "OPEN", createdAt: { $gte: since } });
  if (dup) return dup;
  const alert = await M.AIAlert.create({ workspaceId, ...a, dedupeKey });
  if (["CRITICAL", "HIGH"].includes(a.severity)) await notifyAdmins(workspaceId, `${a.severity} alert: ${a.category}`, a.description, { type: "ALERT", link: "/ai-alerts" });
  return alert;
}

/** Append a tamper-evident custody event: eventHash = SHA256(canonical(content) incl. previousHash). */
async function addCustody(workspaceId, evidence, action, { actor, details = {}, txHash } = {}) {
  for (let attempt = 0; attempt < 5; attempt++) {
    const last = await M.CustodyEvent.findOne({ workspaceId, evidenceId: evidence.id }).sort({ seq: -1 });
    const seq = last ? last.seq + 1 : 1;
    const previousHash = last ? last.eventHash : ZERO;
    const timestamp = new Date();
    const content = { id: null, workspaceId, evidenceId: evidence.id, caseId: evidence.caseId, action, actorWallet: actor?.wallet || "system", timestamp: timestamp.toISOString(), seq, previousHash, details: JSON.stringify(details) };
    const eventHash = sha256Hex(canonical(content));
    try {
      return await M.CustodyEvent.create({ workspaceId, evidenceId: evidence.id, caseId: evidence.caseId, action, actorWallet: actor?.wallet, actorId: actor?.id, details, timestamp, seq, previousHash, eventHash, txHash });
    } catch (e) { if (e.code !== 11000) throw e; /* concurrent append: retry */ }
  }
  throw new Error("Could not append custody event");
}

function custodyHash(ev) {
  return sha256Hex(canonical({ id: null, workspaceId: ev.workspaceId, evidenceId: ev.evidenceId, caseId: ev.caseId, action: ev.action, actorWallet: ev.actorWallet || "system", timestamp: new Date(ev.timestamp).toISOString(), seq: ev.seq, previousHash: ev.previousHash, details: JSON.stringify(ev.details || {}) }));
}

/** Recompute the hash chain; returns {valid, brokenAt}. */
async function verifyCustodyChain(workspaceId, evidenceId) {
  const evs = await M.CustodyEvent.find({ workspaceId, evidenceId }).sort({ seq: 1 });
  let prev = ZERO;
  for (const e of evs) {
    if (e.previousHash !== prev || custodyHash(e) !== e.eventHash) return { valid: false, brokenAt: e.seq, count: evs.length };
    prev = e.eventHash;
  }
  return { valid: true, count: evs.length, head: prev };
}

module.exports = { audit, notify, notifyAdmins, raiseAlert, addCustody, verifyCustodyChain, custodyHash, ZERO, ip };
