import { test } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";

process.env.BROKER_SECRET = "broker-test";
process.env.APPROVAL_SECRET = "approval-test";
process.env.ALLOWED_REPO = "HackrLife/Privilege-Action-Agent";

const { default: handler } = await import("../api/execute.js");
const { requestDigest, signApproval } = await import("../lib/auth.js");

function call(body, auth = "Bearer broker-test") {
  return new Promise((resolve) => {
    const req = { method: "POST", headers: { authorization: auth }, body };
    const res = {
      code: 0,
      status(c) { this.code = c; return this; },
      json(b) { resolve({ code: this.code, body: b }); },
    };
    handler(req, res);
  });
}

const approve = { verdict: "approve", reason: "ok" };
const repo = process.env.ALLOWED_REPO;

test("rejects unknown caller", async () => {
  const r = await call({}, "Bearer wrong");
  assert.equal(r.code, 401);
});

test("blocks when reviewer rejects", async () => {
  const r = await call({ action: "stripe.refund", params: { payment_intent: "pi_1", amount_cents: 100 }, review: { verdict: "reject", reason: "looks off" } });
  assert.equal(r.body.status, "blocked_by_reviewer");
});

test("denies a repo outside scope", async () => {
  const r = await call({ action: "github.merge_pr", params: { repo: "HackrLife/other", pr_number: 1, base_branch: "staging" }, review: approve });
  assert.equal(r.body.status, "denied");
});

test("merge into main needs approval", async () => {
  const r = await call({ action: "github.merge_pr", params: { repo, pr_number: 2, base_branch: "main" }, review: approve });
  assert.equal(r.code, 202);
  assert.equal(r.body.status, "needs_approval");
});

test("refund over cap needs approval", async () => {
  const r = await call({ action: "stripe.refund", params: { payment_intent: "pi_1", amount_cents: 9000 }, review: approve });
  assert.equal(r.body.status, "needs_approval");
});

test("approval for one request does not cover a different one", async () => {
  const exp = Math.floor(Date.now() / 1000) + 300;
  const sig = signApproval(requestDigest("stripe.refund", { payment_intent: "pi_1", amount_cents: 9000 }), exp);
  const r = await call({ action: "stripe.refund", params: { payment_intent: "pi_1", amount_cents: 20000 }, review: approve, approval: { signature: sig, expires_at: exp } });
  assert.equal(r.body.status, "needs_approval");
});

test("expired approval is refused", async () => {
  const exp = Math.floor(Date.now() / 1000) - 1;
  const params = { repo, pr_number: 2, base_branch: "main" };
  const sig = signApproval(requestDigest("github.merge_pr", params), exp);
  const r = await call({ action: "github.merge_pr", params, review: approve, approval: { signature: sig, expires_at: exp } });
  assert.equal(r.body.status, "needs_approval");
});

test("audit record carries no secrets", async () => {
  const r = await call({ action: "github.merge_pr", params: { repo, pr_number: 2, base_branch: "main" }, review: approve });
  const s = JSON.stringify(r.body);
  assert.ok(!s.includes("broker-test") && !s.includes("approval-test"));
  assert.ok(crypto.randomUUID && r.body.audit.id);
});

test("approval endpoint signs a digest the broker accepts", async () => {
  const { default: approve } = await import("../api/approve.js");
  const params = { repo, pr_number: 2, base_branch: "main" };
  const digest = requestDigest("github.merge_pr", params);
  const issued = await new Promise((resolve) => {
    approve({ method: "POST", headers: { authorization: "Bearer approval-test" }, body: { request_digest: digest } },
      { code: 0, status(c) { this.code = c; return this; }, json(b) { resolve({ code: this.code, body: b }); } });
  });
  assert.equal(issued.code, 200);
  const { checkApproval } = await import("../lib/auth.js");
  assert.ok(checkApproval(issued.body.approval, digest));
  assert.ok(!checkApproval(issued.body.approval, requestDigest("github.merge_pr", { ...params, pr_number: 3 })));
});

test("approval endpoint rejects the broker secret", async () => {
  const { default: approve } = await import("../api/approve.js");
  const r = await new Promise((resolve) => {
    approve({ method: "POST", headers: { authorization: "Bearer broker-test" }, body: { request_digest: "a".repeat(64) } },
      { code: 0, status(c) { this.code = c; return this; }, json(b) { resolve({ code: this.code, body: b }); } });
  });
  assert.equal(r.code, 401);
});

test("private key survives flattened, escaped and base64 pastes", async () => {
  const { normalisePem } = await import("../lib/github.js");
  const { privateKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
  const pem = privateKey.export({ type: "pkcs1", format: "pem" });
  const bodyOnly = pem.replace(/-----[A-Z ]+-----/g, "").replace(/\s+/g, "");
  const pk8 = privateKey.export({ type: "pkcs8", format: "pem" }).replace(/-----[A-Z ]+-----/g, "");
  const variants = [bodyOnly, pk8, pem, pem.replace(/\n/g, " "), pem.replace(/\n/g, "\\n"), Buffer.from(pem).toString("base64"), `"${pem}"`];
  for (const v of variants) {
    const sig = crypto.createSign("RSA-SHA256").update("x").sign(normalisePem(v));
    assert.ok(sig.length > 0);
  }
});
