const jwt = require("jsonwebtoken");
const { ZodError } = require("zod");
const config = require("./config");
const M = require("./models");

class HttpError extends Error {
  constructor(status, message, code) { super(message); this.status = status; this.code = code; }
}
const wrap = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

/** Authenticates the session and derives workspace ONLY from the server-side session/user record. */
const authenticate = wrap(async (req, res, next) => {
  const token = req.cookies?.bf_session || (req.headers.authorization || "").replace(/^Bearer /, "");
  if (!token) throw new HttpError(401, "Authentication required", "UNAUTHENTICATED");
  let payload;
  try { payload = jwt.verify(token, config.jwtSecret, { algorithms: ["HS256"] }); } catch { throw new HttpError(401, "Invalid or expired session", "BAD_SESSION"); }
  const session = await M.Session.findOne({ jti: payload.jti, revoked: false, expiresAt: { $gt: new Date() } });
  if (!session) throw new HttpError(401, "Session revoked or expired", "BAD_SESSION");
  const user = await M.User.findOne({ workspaceId: session.workspaceId, id: session.userId });
  if (!user || user.status !== "ACTIVE") throw new HttpError(403, "Account is not active", "ACCOUNT_INACTIVE");
  const ws = await M.Workspace.findOne({ workspaceId: session.workspaceId });
  if (!ws || ws.status !== "ACTIVE") throw new HttpError(403, "Workspace is not active", "WORKSPACE_INACTIVE");
  req.user = user; req.ws = ws; req.session = session;
  next();
});

const requireRole = (...roles) => (req, res, next) => {
  if (!roles.includes(req.user.role)) return next(new HttpError(403, "Insufficient role", "FORBIDDEN"));
  next();
};

/** Parses with zod; throws 400 on failure. */
const parse = (schema, data) => schema.parse(data);

function errorHandler(err, req, res, _next) {
  if (err instanceof ZodError) return res.status(400).json({ error: "Validation failed", code: "VALIDATION", issues: err.issues.map((i) => ({ path: i.path.join("."), message: i.message })) });
  if (err instanceof HttpError) return res.status(err.status).json({ error: err.message, code: err.code });
  if (err.name === "MulterError") return res.status(400).json({ error: err.message, code: "UPLOAD_ERROR" });
  if (err.code === 11000) return res.status(409).json({ error: "Duplicate record", code: "DUPLICATE" });
  if (err.name === "CastError") return res.status(400).json({ error: "Invalid identifier", code: "VALIDATION" });
  if (!config.isTest) console.error(err);
  res.status(500).json({ error: "Internal server error", code: "INTERNAL" });
}

/** Strips internal secrets from evidence docs. */
const publicEvidence = (e) => {
  const o = e.toObject ? e.toObject() : { ...e };
  delete o.crypto; delete o._id; delete o.__v;
  return o;
};
const clean = (d) => { const o = d.toObject ? d.toObject() : { ...d }; delete o._id; delete o.__v; return o; };

module.exports = { HttpError, wrap, authenticate, requireRole, parse, errorHandler, publicEvidence, clean };
