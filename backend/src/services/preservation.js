const M = require("../models");
const storage = require("./storage");
const chain = require("./chain");
const cryptoSvc = require("./crypto");
const { raiseAlert } = require("./core");

/**
 * Real preservation check for a single evidence item.
 * Never marks HEALTHY unless storage retrieval + encrypted-hash check AND on-chain commitment check succeed.
 */
async function checkEvidence(ws, ev, checkType = "MANUAL") {
  let ipfsAvailable = false;
  let storageRefOk = !!(ev.cid && ev.encryptedSha256);
  let chainRegistered = false;
  let integrityOk = false;
  const issues = [];

  if (!storageRefOk) {
    issues.push("Missing CID or encrypted hash reference");
  } else {
    try {
      const enc = await storage.get(ev.cid, ev.storageProvider);
      ipfsAvailable = true;
      const encHash = cryptoSvc.sha256Hex(enc);
      if (encHash === ev.encryptedSha256) {
        integrityOk = ev.integrity !== "COMPROMISED";
      } else {
        integrityOk = false;
        issues.push("Stored encrypted object hash mismatch");
      }
    } catch (e) {
      ipfsAvailable = false;
      issues.push(`Storage retrieval failed: ${e.message}`);
    }
  }

  if (ev.status === "REGISTERED" || ev.txHash) {
    try {
      const c = await chain.getCommitment(ws, ev.evidenceIdHash);
      chainRegistered = c.sha256Hash.replace(/^0x/, "") === ev.sha256 && c.cid === ev.cid;
      if (!chainRegistered) issues.push("On-chain commitment mismatch");
    } catch (e) {
      chainRegistered = false;
      issues.push(`Blockchain lookup failed: ${e.shortMessage || e.message}`);
    }
  } else {
    issues.push("Pending blockchain registration");
  }

  let health = "HEALTHY";
  if (!ipfsAvailable || !storageRefOk || ev.integrity === "COMPROMISED") {
    health = "FAILED";
  } else if (!chainRegistered || !integrityOk || ev.integrity === "PENDING" || ev.integrity === "VERIFICATION_FAILED") {
    health = "ATTENTION";
  }

  const rec = await M.PreservationRecord.create({
    workspaceId: ws.workspaceId,
    evidenceId: ev.id,
    checkType,
    ipfsAvailable,
    storageRefOk,
    chainRegistered,
    integrityOk,
    health,
    detail: issues.length ? issues.join("; ") : "All preservation checks passed",
    checkedAt: new Date(),
  });

  if (health === "FAILED") {
    await raiseAlert(ws.workspaceId, {
      category: "EVIDENCE_PRESERVATION_ISSUE",
      severity: "CRITICAL",
      description: `Preservation check FAILED for ${ev.fileName}: ${rec.detail}`,
      evidenceId: ev.id,
      caseId: ev.caseId,
      source: "SYSTEM",
    });
  } else if (health === "ATTENTION") {
    await raiseAlert(ws.workspaceId, {
      category: "EVIDENCE_PRESERVATION_ISSUE",
      severity: "MEDIUM",
      description: `Preservation check requires attention for ${ev.fileName}: ${rec.detail}`,
      evidenceId: ev.id,
      caseId: ev.caseId,
      source: "SYSTEM",
    });
  }

  return rec;
}

async function runWorkspaceCheck(ws, checkType = "MANUAL") {
  const evidences = await M.Evidence.find({ workspaceId: ws.workspaceId });
  const results = [];
  for (const ev of evidences) {
    results.push(await checkEvidence(ws, ev, checkType));
  }
  return results;
}

module.exports = { checkEvidence, runWorkspaceCheck };
