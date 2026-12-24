const mongoose = require("mongoose");
const crypto = require("crypto");
const { Schema } = mongoose;

const uid = (prefix) => `${prefix}-${crypto.randomUUID()}`;
const addr = { type: String, lowercase: true, trim: true, match: /^0x[0-9a-f]{40}$/ };

/**
 * Tenant guard: every query/update/delete on a tenant collection MUST contain workspaceId.
 * Defense in depth against cross-workspace access (IDOR). Bypass only explicitly via
 * .setOptions({ allowCrossWorkspace: true }) (used for login lookups, public verification, monitors).
 */
function tenantGuard(schema) {
  const ops = ["find", "findOne", "findOneAndUpdate", "findOneAndDelete", "updateOne", "updateMany", "deleteOne", "deleteMany", "countDocuments"];
  for (const op of ops) {
    schema.pre(op, function () {
      if (this.getOptions().allowCrossWorkspace) return;
      const q = this.getFilter();
      if (!q || typeof q.workspaceId !== "string" || !q.workspaceId) {
        throw new Error(`Tenant isolation violation: ${this.model.modelName}.${op} without workspaceId`);
      }
    });
  }
  schema.pre("aggregate", function () {
    const first = this.pipeline()[0];
    if (!first || !first.$match || typeof first.$match.workspaceId !== "string") {
      throw new Error("Tenant isolation violation: aggregate without leading $match on workspaceId");
    }
  });
}

function tenantModel(name, def, indexes = [], idPrefix) {
  const fields = { workspaceId: { type: String, required: true, index: true }, ...def };
  if (idPrefix) fields.id = { type: String, default: () => uid(idPrefix), required: true };
  const s = new Schema(fields, { timestamps: true, strict: true });
  if (idPrefix) s.index({ workspaceId: 1, id: 1 }, { unique: true });
  for (const [spec, opts] of indexes) s.index(spec, opts || {});
  tenantGuard(s);
  return mongoose.model(name, s);
}

const Workspace = mongoose.model("Workspace", new Schema({
  workspaceId: { type: String, unique: true, required: true }, // bytes32 hex from contract
  name: { type: String, required: true, maxlength: 120 },
  contractAddress: { ...addr, required: true },
  chainId: { type: Number, required: true },
  networkName: String,
  initialAdmin: { ...addr, required: true },
  deploymentTx: String,
  status: { type: String, enum: ["ACTIVE", "SUSPENDED"], default: "ACTIVE" },
  settings: {
    twoAdminApproval: { type: Boolean, default: false },
    requireTempAccess: { type: Boolean, default: true },
    maxTempAccessHours: { type: Number, default: 72 },
    highRiskTransferApproval: { type: Boolean, default: true },
    blockFrozenTransfers: { type: Boolean, default: true },
    allowedExtensions: { type: [String], default: [] }, // empty = all allowed
    maxUploadMb: { type: Number, default: 100 },
    notifications: { email: { type: Boolean, default: false }, inApp: { type: Boolean, default: true } },
    monitorIntervalMin: { type: Number, default: 60 },
  },
}, { timestamps: true }));

// User = authentication identity (one per workspace+wallet). Admin / Investigator hold role profiles.
const User = tenantModel("User", {
  wallet: { ...addr, required: true },
  role: { type: String, enum: ["ADMIN", "INVESTIGATOR"], required: true },
  displayName: { type: String, maxlength: 80, default: "" },
  email: { type: String, maxlength: 120, default: "" },
  status: { type: String, enum: ["ACTIVE", "SUSPENDED", "REVOKED"], default: "ACTIVE" },
  lastLoginAt: Date,
  notificationPrefs: { type: Schema.Types.Mixed, default: { inApp: true, email: false } },
}, [[{ workspaceId: 1, wallet: 1 }, { unique: true }], [{ wallet: 1 }]], "USR");

const Admin = tenantModel("Admin", {
  userId: { type: String, required: true },
  wallet: addr,
  isInitial: { type: Boolean, default: false },
  addedBy: String,
  status: { type: String, enum: ["ACTIVE", "REVOKED"], default: "ACTIVE" },
  revokedAt: Date,
}, [[{ workspaceId: 1, userId: 1 }, { unique: true }]], "ADM");

const Investigator = tenantModel("Investigator", {
  userId: { type: String, required: true },
  wallet: addr,
  department: { type: String, default: "" },
  permissions: { type: [String], default: ["UPLOAD", "VERIFY", "REQUEST_ACCESS", "REQUEST_TRANSFER", "ATTEST"] },
  status: { type: String, enum: ["ACTIVE", "SUSPENDED", "REVOKED"], default: "ACTIVE" },
  authorizedBy: String,
  authorizeTx: String,
}, [[{ workspaceId: 1, userId: 1 }, { unique: true }]], "INV");

const Case = tenantModel("Case", {
  title: { type: String, required: true, maxlength: 200 },
  description: { type: String, default: "", maxlength: 5000 },
  category: { type: String, default: "GENERAL", maxlength: 60 },
  status: { type: String, enum: ["OPEN", "IN_PROGRESS", "ON_HOLD", "CLOSED", "ARCHIVED"], default: "OPEN" },
  createdBy: { type: String, required: true }, // userId
  assignedInvestigators: { type: [String], default: [] }, // userIds
  investigationStart: Date,
  investigationEnd: Date,
}, [[{ workspaceId: 1, status: 1 }], [{ workspaceId: 1, title: "text", description: "text" }]], "CASE");

const Evidence = tenantModel("Evidence", {
  caseId: { type: String, required: true },
  fileName: { type: String, required: true },
  mimeType: String,
  fileSize: Number,
  category: { type: String, default: "GENERAL" },
  description: { type: String, default: "" },
  sha256: { type: String, required: true }, // original, hex
  encryptedSha256: { type: String, required: true },
  cid: { type: String, required: true },
  storageProvider: { type: String, enum: ["pinata", "local"], required: true },
  crypto: { // secrets: DEK wrapped under workspace key; never returned by API
    fileIv: String, fileTag: String, dekIv: String, dekTag: String, dekWrapped: String, alg: { type: String, default: "AES-256-GCM" },
  },
  evidenceIdHash: String, // bytes32 used on-chain
  txHash: { type: String, index: true },
  blockNumber: Number,
  chainTimestamp: Date,
  status: { type: String, enum: ["PENDING_CHAIN", "REGISTERED", "FROZEN", "TRANSFER_PENDING"], default: "PENDING_CHAIN" },
  integrity: { type: String, enum: ["PENDING", "INTACT", "COMPROMISED", "VERIFICATION_FAILED"], default: "PENDING" },
  lastVerifiedAt: Date,
  frozen: { type: Boolean, default: false },
  custodianId: String, // userId currently responsible
  uploadedBy: { type: String, required: true },
  uploadedByWallet: addr,
  metadata: { type: Schema.Types.Mixed, default: {} },
}, [[{ workspaceId: 1, caseId: 1 }], [{ workspaceId: 1, sha256: 1, caseId: 1 }, { unique: true }], [{ workspaceId: 1, txHash: 1 }, { unique: true, partialFilterExpression: { txHash: { $type: "string" } } }], [{ workspaceId: 1, fileName: "text", description: "text" }]], "EV");

const EvidenceMetadata = tenantModel("EvidenceMetadata", {
  evidenceId: { type: String, required: true },
  extension: String, magicBytesHex: String, entropy: Number, lineCount: Number,
  detectedType: String, mimeDeclared: String, extensionMismatch: Boolean,
  computedAt: Date,
}, [[{ workspaceId: 1, evidenceId: 1 }, { unique: true }]]);

const Verification = tenantModel("Verification", {
  evidenceId: { type: String, required: true },
  result: { type: String, enum: ["INTACT", "COMPROMISED", "VERIFICATION_FAILED", "PENDING"], required: true },
  originalHash: String, recalculatedHash: String, encryptedHashStored: String, encryptedHashRecalculated: String,
  chainCommitment: String, chainMatch: Boolean, cid: String, reason: String,
  verifiedBy: String, verifiedByWallet: addr, verifiedAt: { type: Date, default: Date.now },
}, [[{ workspaceId: 1, evidenceId: 1, verifiedAt: -1 }]], "VER");

const CustodyEvent = tenantModel("CustodyEvent", {
  evidenceId: { type: String, required: true },
  caseId: String,
  action: { type: String, required: true },
  actorWallet: addr,
  actorId: String,
  details: { type: Schema.Types.Mixed, default: {} },
  timestamp: { type: Date, default: Date.now },
  seq: { type: Number, required: true },
  previousHash: { type: String, required: true }, // previous event's eventHash ("0"*64 for first)
  eventHash: { type: String, required: true },
  txHash: String,
}, [[{ workspaceId: 1, evidenceId: 1, seq: 1 }, { unique: true }]], "CE");

const EvidenceLineage = tenantModel("EvidenceLineage", {
  evidenceId: { type: String, required: true }, // this node
  parentId: String, // source evidence id (null for original)
  relation: { type: String, enum: ["ORIGINAL", "COPY", "DERIVED", "ANALYSIS_OUTPUT", "RELATED_ARTIFACT"], required: true },
  operation: String, // operation that created it
  createdBy: String, notes: String,
}, [[{ workspaceId: 1, evidenceId: 1 }], [{ workspaceId: 1, parentId: 1 }]], "LIN");

const ProcessAttestation = tenantModel("ProcessAttestation", {
  evidenceId: { type: String, required: true },
  caseId: String,
  processName: { type: String, required: true },
  tool: String, toolVersion: String,
  investigatorId: String, investigatorWallet: addr,
  inputHash: { type: String, required: true }, outputHash: String,
  status: { type: String, enum: ["RECORDED", "COMMITTED", "FAILED"], default: "RECORDED" },
  executedBy: { type: String, enum: ["PLATFORM", "INVESTIGATOR_DECLARED"], default: "INVESTIGATOR_DECLARED" }, // platform = backend actually executed it
  attestationHash: String,
  txHash: String,
  executedAt: { type: Date, default: Date.now },
  notes: String,
}, [[{ workspaceId: 1, evidenceId: 1 }]], "PRC");

const AccessRequest = tenantModel("AccessRequest", {
  investigatorId: { type: String, required: true }, investigatorWallet: addr,
  evidenceId: { type: String, required: true }, caseId: String,
  reason: { type: String, required: true, maxlength: 1000 },
  requestedHours: { type: Number, default: 24 },
  status: { type: String, enum: ["PENDING", "APPROVED", "REJECTED", "REVOKED", "EXPIRED"], default: "PENDING" },
  approvedBy: String, decidedAt: Date, decisionNote: String,
  startTime: Date, expiryTime: Date,
  revoked: { type: Boolean, default: false }, revokedAt: Date, revokedBy: String,
}, [[{ workspaceId: 1, investigatorId: 1, evidenceId: 1, status: 1 }]], "AR");

const TransferRequest = tenantModel("TransferRequest", {
  evidenceId: { type: String, required: true }, caseId: String,
  fromId: { type: String, required: true }, toId: { type: String, required: true },
  reason: { type: String, required: true, maxlength: 1000 },
  highRisk: { type: Boolean, default: false },
  status: { type: String, enum: ["PENDING", "AWAITING_SECOND_APPROVAL", "APPROVED", "REJECTED", "CANCELLED"], default: "PENDING" },
  approvalId: String, decidedBy: String, decidedAt: Date, decisionNote: String, txHash: String,
}, [[{ workspaceId: 1, evidenceId: 1, status: 1 }]], "TR");

const FreezeRecord = tenantModel("FreezeRecord", {
  evidenceId: { type: String, required: true }, caseId: String,
  reason: { type: String, required: true, maxlength: 1000 },
  frozenBy: String, frozenAt: { type: Date, default: Date.now }, freezeTx: String,
  active: { type: Boolean, default: true },
  unfrozenBy: String, unfrozenAt: Date, unfreezeReason: String, unfreezeTx: String,
}, [[{ workspaceId: 1, evidenceId: 1, active: 1 }]], "FRZ");

const AIAnalysis = tenantModel("AIAnalysis", {
  evidenceId: String, caseId: String,
  analysisType: { type: String, required: true },
  engine: { type: String, enum: ["ML_MODEL", "RULE_BASED"], required: true },
  modelVersion: { type: String, required: true },
  findings: { type: [Schema.Types.Mixed], default: [] },
  riskScore: { type: Number, min: 0, max: 100 },
  confidence: Number,
  status: { type: String, enum: ["COMPLETED", "FAILED"], default: "COMPLETED" },
  requestedBy: String,
  contentAnalyzed: { type: Boolean, default: false }, // true only if file bytes were actually inspected
  summary: String,
}, [[{ workspaceId: 1, evidenceId: 1, createdAt: -1 }]], "AI");

const AIAlert = tenantModel("AIAlert", {
  category: { type: String, required: true },
  severity: { type: String, enum: ["CRITICAL", "HIGH", "MEDIUM", "LOW"], required: true },
  description: { type: String, required: true },
  evidenceId: String, caseId: String, actorId: String, actorWallet: addr,
  source: { type: String, enum: ["RULE", "ML_MODEL", "SYSTEM"], default: "RULE" },
  status: { type: String, enum: ["OPEN", "ACKNOWLEDGED", "RESOLVED"], default: "OPEN" },
  resolutionNotes: String, resolvedBy: String, resolvedAt: Date,
  dedupeKey: String,
}, [[{ workspaceId: 1, status: 1, severity: 1 }], [{ workspaceId: 1, dedupeKey: 1 }]], "ALR");

const PreservationRecord = tenantModel("PreservationRecord", {
  evidenceId: { type: String, required: true },
  checkType: { type: String, required: true },
  ipfsAvailable: Boolean, storageRefOk: Boolean, chainRegistered: Boolean, integrityOk: Boolean,
  health: { type: String, enum: ["HEALTHY", "ATTENTION", "FAILED", "UNKNOWN"], default: "UNKNOWN" },
  detail: String, checkedAt: { type: Date, default: Date.now },
}, [[{ workspaceId: 1, evidenceId: 1, checkedAt: -1 }]], "PRS");

const Report = tenantModel("Report", {
  type: { type: String, required: true }, format: { type: String, enum: ["PDF", "JSON"], required: true },
  subjectId: String, generatedBy: String, filePath: String, sha256: String, size: Number,
}, [[{ workspaceId: 1, createdAt: -1 }]], "REP");

const Notification = tenantModel("Notification", {
  userId: { type: String, required: true }, title: String, message: String, type: { type: String, default: "INFO" },
  link: String, read: { type: Boolean, default: false },
}, [[{ workspaceId: 1, userId: 1, read: 1, createdAt: -1 }]], "NTF");

const AdminApproval = tenantModel("AdminApproval", {
  operation: { type: String, enum: ["ADD_ADMIN", "REMOVE_ADMIN", "CHANGE_SECURITY_SETTING", "HIGH_RISK_TRANSFER", "REVOKE_PRIVILEGE"], required: true },
  payload: { type: Schema.Types.Mixed, default: {} },
  payloadHash: { type: String, required: true },
  requiredApprovals: { type: Number, required: true },
  status: { type: String, enum: ["PENDING", "APPROVED", "REJECTED", "EXPIRED"], default: "PENDING" },
  proposedBy: String,
  approvals: [{ adminId: String, wallet: addr, at: Date, decision: { type: String, enum: ["APPROVE", "REJECT"] }, signature: String }],
  expiresAt: { type: Date, required: true },
  executedAt: Date, onchainTx: String,
}, [[{ workspaceId: 1, status: 1 }]], "APR");

const AuditLog = tenantModel("AuditLog", {
  actorId: String, actorWallet: addr, role: String, action: { type: String, required: true },
  resource: String, resourceId: String, outcome: { type: String, default: "SUCCESS" },
  ip: String, details: { type: Schema.Types.Mixed, default: {} },
}, [[{ workspaceId: 1, createdAt: -1 }]], "AUD");

// Global (not tenant-scoped) infrastructure collections
const AuthNonce = mongoose.model("AuthNonce", new Schema({
  wallet: { ...addr, required: true }, nonce: { type: String, required: true, unique: true },
  message: String, expiresAt: { type: Date, required: true, index: { expires: 0 } }, used: { type: Boolean, default: false },
}));
const Session = mongoose.model("Session", new Schema({
  jti: { type: String, unique: true, required: true }, userId: String, workspaceId: String, wallet: addr,
  ip: String, userAgent: String, revoked: { type: Boolean, default: false },
  expiresAt: { type: Date, required: true, index: { expires: 0 } },
}, { timestamps: true }));

module.exports = {
  mongoose, uid, Workspace, User, Admin, Investigator, Case, Evidence, EvidenceMetadata, Verification, CustodyEvent,
  EvidenceLineage, ProcessAttestation, AccessRequest, TransferRequest, FreezeRecord, AIAnalysis, AIAlert,
  PreservationRecord, Report, Notification, AdminApproval, AuditLog, AuthNonce, Session,
};

