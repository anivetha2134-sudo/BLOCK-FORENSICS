const express = require("express");
const fs = require("fs");
const path = require("path");
const helmet = require("helmet");
const cors = require("cors");
const cookieParser = require("cookie-parser");
const rateLimit = require("express-rate-limit");
const mongoose = require("mongoose");
const config = require("./config");
const { authenticate, errorHandler, wrap } = require("./middleware");
const chain = require("./services/chain");
const storage = require("./services/storage");

function mountDir(app, dir, prefix, ...mw) {
  if (!fs.existsSync(dir)) return;
  for (const f of fs.readdirSync(dir).filter((x) => x.endsWith(".js")).sort()) {
    const name = f.replace(/\.js$/, "");
    app.use(`${prefix}/${name}`, ...mw, require(path.join(dir, f)));
  }
}

function createApp() {
  const app = express();
  app.set("trust proxy", config.cookieSecure ? 1 : false);
  app.use(helmet({ contentSecurityPolicy: false, crossOriginResourcePolicy: { policy: "same-site" } }));
  app.use(cors({ origin: config.corsOrigins, credentials: true }));
  app.use(express.json({ limit: "1mb" }));
  app.use(cookieParser());
  const lim = (windowMs, max) => rateLimit({ windowMs, max: config.isTest ? 100000 : max, standardHeaders: true, legacyHeaders: false, message: { error: "Too many requests", code: "RATE_LIMITED" } });
  app.use("/api", lim(60 * 1000, 600));
  app.use("/api/auth", lim(15 * 60 * 1000, 60));
  app.use("/api/public", lim(60 * 1000, 60));

  app.get("/api/health", wrap(async (req, res) => {
    res.json({ status: "ok", db: mongoose.connection.readyState === 1, chain: await chain.networkInfo(), storage: storage.status(), time: new Date() });
  }));

  app.use("/api/auth", require("./routes/auth"));
  mountDir(app, path.join(__dirname, "routes", "public"), "/api/public"); // unauthenticated, non-sensitive only
  app.use("/api", authenticate); // everything below requires a valid session; workspace derived server-side
  app.use("/api/cases", require("./routes/cases"));
  app.use("/api/evidence", require("./routes/evidence"));
  app.use("/api/investigators", require("./routes/investigators"));
  mountDir(app, path.join(__dirname, "routes", "modules"), "/api"); // module routers (file name = path)

  app.use("/api", (req, res) => res.status(404).json({ error: "Not found", code: "NOT_FOUND" }));
  if (config.staticDir && fs.existsSync(config.staticDir)) {
    app.use(express.static(config.staticDir));
    app.get(/^\/(?!api).*/, (req, res) => res.sendFile(path.join(config.staticDir, "index.html")));
  }
  app.use(errorHandler);
  return app;
}
module.exports = { createApp };
