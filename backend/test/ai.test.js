const { test, before, after, describe } = require("node:test");
const assert = require("node:assert/strict");
const http = require("http");
const { boot, login, bootstrap } = require("./helpers");

let T, M, adminA, adminB, invWallet, ctxA, ctxB, A, B, invAgent, caseA, ev1;

before(async () => {
  T = await boot();
  M = require("../src/models");
  [adminA, adminB, invWallet] = T.accounts;
  ctxA = await T.deploy(adminA, "AiA");
  ctxB = await T.deploy(adminB, "AiB");
  A = await bootstrap(T.app, adminA, ctxA, "AI Workspace A");
  B = await bootstrap(T.app, adminB, ctxB, "AI Workspace B");
  caseA = (await A.agent.post("/api/cases").send({ title: "AI Case A" })).body;

  const inv = (await A.agent.post("/api/investigators").send({ wallet: invWallet.address, displayName: "AI Inv" })).body;
  await A.agent.post(`/api/cases/${caseA.id}/assign`).send({ investigatorIds: [inv.id] });
  invAgent = (await login(T.app, invWallet)).agent;

  // Upload a PE header disguised as .pdf to trigger mismatch + executable rules
  const fakePdf = Buffer.concat([Buffer.from("4d5a900003000000", "hex"), Buffer.from("MZ disguised as pdf")]);
  const up = await A.agent.post("/api/evidence").field("caseId", caseA.id).attach("file", fakePdf, "report.pdf");
  assert.equal(up.status, 201);
  ev1 = up.body.evidence;
});
after(async () => { await T.stop(); });

describe("AI analysis and alerts", () => {
  test("rule-based fallback runs when Python AI service is unreachable and flags extension mismatch", async () => {
    const st = await A.agent.get("/api/ai/status");
    assert.equal(st.status, 200);
    assert.equal(st.body.available, false);

    const r = await A.agent.post("/api/ai/analyze").send({ type: "FILE_ANOMALY", evidenceId: ev1.id });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    assert.equal(r.body.engine, "RULE_BASED");
    assert.equal(r.body.modelVersion, "rules-1.0");
    assert.equal(r.body.contentAnalyzed, true);
    assert.ok(r.body.riskScore >= 40);
    assert.ok(r.body.findings.some((f) => f.ruleId === "R-FILE-01"));

    // Workspace B cannot see Workspace A's analyses
    const bList = await B.agent.get("/api/ai/analyses");
    assert.equal(bList.body.items.length, 0);
  });

  test("ML_MODEL path works when AI service responds", async () => {
    const srv = http.createServer((req, res) => {
      res.setHeader("Content-Type", "application/json");
      if (req.url === "/health") return res.end(JSON.stringify({ status: "ok", engine: "ML_MODEL", modelVersion: "iforest-1.0" }));
      if (req.url === "/analyze/anomaly") {
        return res.end(JSON.stringify({ engine: "ML_MODEL", modelVersion: "iforest-1.0", anomaly: true, riskScore: 82, confidence: 0.91, findings: [{ code: "ML_TEST", severity: "HIGH", detail: "Statistical outlier" }] }));
      }
      res.statusCode = 404; res.end();
    });
    await new Promise((r) => srv.listen(0, "127.0.0.1", r));
    const port = srv.address().port;
    const config = require("../src/config");
    const prev = config.aiServiceUrl;
    config.aiServiceUrl = `http://127.0.0.1:${port}`;
    try {
      const r = await A.agent.post("/api/ai/analyze").send({ type: "EVIDENCE_RISK", evidenceId: ev1.id });
      assert.equal(r.status, 201);
      assert.equal(r.body.engine, "ML_MODEL");
      assert.equal(r.body.modelVersion, "iforest-1.0");
      assert.equal(r.body.riskScore, 82);
      assert.equal(r.body.confidence, 0.91);
    } finally {
      config.aiServiceUrl = prev;
      srv.close();
    }
  });

  test("alerts filter, acknowledge, resolve (admin only) and isolate workspaces", async () => {
    const alerts = await A.agent.get("/api/alerts");
    assert.ok(alerts.body.items.length >= 1);
    const id = alerts.body.items[0].id;

    // Investigator cannot resolve
    assert.equal((await invAgent.post(`/api/alerts/${id}/resolve`).send({ notes: "trying" })).status, 403);
    // Workspace B cannot see or resolve
    assert.equal((await B.agent.get("/api/alerts")).body.items.length, 0);
    assert.equal((await B.agent.post(`/api/alerts/${id}/resolve`).send({ notes: "cross-ws" })).status, 404);

    // Admin acknowledges and resolves
    assert.equal((await A.agent.post(`/api/alerts/${id}/acknowledge`)).body.status, "ACKNOWLEDGED");
    const res = await A.agent.post(`/api/alerts/${id}/resolve`).send({ notes: "Reviewed metadata mismatch; confirmed benign test artifact" });
    assert.equal(res.status, 200);
    assert.equal(res.body.status, "RESOLVED");
    assert.ok(res.body.resolvedAt);
  });
});
