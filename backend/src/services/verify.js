const M = require("../models");
const storage = require("./storage");
const chain = require("./chain");
const cryptoSvc = require("./crypto");
const { raiseAlert } = require("./core");

/**
 * Real integrity verification. INTACT only if ALL hold:
 *  1. encrypted object retrieved from storage matches stored encrypted hash
 *  2. AES-GCM authenticated decryption succeeds
 *  3. SHA-256 of recovered plaintext == original SHA-256 recorded
 *  4. on-chain commitment exists and equals the original SHA-256
 */
async function verifyEvidence(ws, ev, user) {
  const base = { workspaceId: ws.workspaceId, evidenceId: ev.id, originalHash: ev.sha256, cid: ev.cid, encryptedHashStored: ev.encryptedSha256, verifiedBy: user?.id, verifiedByWallet: user?.wallet };
  let result = "INTACT", reason = "All cryptographic checks passed", recalculatedHash, encHash, chainCommitment, chainMatch;
  try {
    let enc;
    try { enc = await storage.get(ev.cid, ev.storageProvider); }
    catch (e) { throw Object.assign(new Error(`Retrieval failed: ${e.message}`), { kind: "FAILED" }); }
    encHash = cryptoSvc.sha256Hex(enc);
    if (encHash !== ev.encryptedSha256) throw Object.assign(new Error("Encrypted object hash differs from recorded hash"), { kind: "COMPROMISED" });
    let plain;
    try { plain = cryptoSvc.decryptEvidence(ws.workspaceId, ev.id, enc, ev.crypto); }
    catch { throw Object.assign(new Error("Authenticated decryption failed (ciphertext altered or key mismatch)"), { kind: "COMPROMISED" }); }
    recalculatedHash = cryptoSvc.sha256Hex(plain);
    if (recalculatedHash !== ev.sha256) throw Object.assign(new Error("Recalculated SHA-256 differs from original"), { kind: "COMPROMISED" });
    try {
      const c = await chain.getCommitment(ws, ev.evidenceIdHash);
      chainCommitment = c.sha256Hash.replace(/^0x/, "");
      chainMatch = chainCommitment === ev.sha256 && c.cid === ev.cid;
    } catch (e) { throw Object.assign(new Error(`Blockchain commitment unavailable: ${e.shortMessage || e.message}`), { kind: "FAILED" }); }
    if (!chainMatch) throw Object.assign(new Error("On-chain commitment does not match original hash/CID"), { kind: "COMPROMISED" });
  } catch (e) {
    result = e.kind || "VERIFICATION_FAILED"; if (result === "FAILED") result = "VERIFICATION_FAILED";
    reason = e.message;
  }
  const v = await M.Verification.create({ ...base, result, reason, recalculatedHash, encryptedHashRecalculated: encHash, chainCommitment, chainMatch });
  await M.Evidence.updateOne({ workspaceId: ws.workspaceId, id: ev.id }, { $set: { integrity: result, lastVerifiedAt: new Date() } });
  if (result === "COMPROMISED") {
    await raiseAlert(ws.workspaceId, { category: "INTEGRITY_MISMATCH", severity: "CRITICAL", description: `Integrity check COMPROMISED for ${ev.fileName}: ${reason}`, evidenceId: ev.id, caseId: ev.caseId, source: "SYSTEM" });
  } else if (result === "VERIFICATION_FAILED") {
    const recent = await M.Verification.countDocuments({ workspaceId: ws.workspaceId, evidenceId: ev.id, result: "VERIFICATION_FAILED", verifiedAt: { $gte: new Date(Date.now() - 3600 * 1000) } });
    if (recent >= 3) await raiseAlert(ws.workspaceId, { category: "REPEATED_VERIFICATION_FAILURE", severity: "HIGH", description: `${recent} failed verifications in the last hour for ${ev.fileName}`, evidenceId: ev.id, caseId: ev.caseId, source: "SYSTEM" });
  }
  return v;
}
module.exports = { verifyEvidence };
