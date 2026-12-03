import crypto from "node:crypto";
import { evaluate, policy } from "../lib/policy.js";
import { checkCaller, requestDigest, checkApproval } from "../lib/auth.js";
import { mintScopedToken, revokeToken, getPull, listPullFiles, mergePull } from "../lib/github.js";
import { getPaymentIntent, refund } from "../lib/stripe.js";

// POST /api/execute
// body: { action, params, review: { verdict, reason }, approval?: { signature, expires_at } }
// The broker is the only component that holds real credentials. Callers get a
// result and an audit record back, never a key or token.
export default async function handler(req, res) {
  if (req.method !== "POST") return res.status(405).json({ error: "POST only" });
  if (!checkCaller(req)) return res.status(401).json({ error: "Unknown caller" });

  const { action, params, review, approval } = req.body || {};
  const digest = requestDigest(action, params);
  const audit = {
    id: crypto.randomUUID(),
    at: new Date().toISOString(),
    action,
    params,
    request_digest: digest,
    review: review || null,
  };

  const done = (status, body) => {
    audit.outcome = body.status;
    audit.reason = body.reason;
    console.log(JSON.stringify({ audit }));
    return res.status(status).json({ ...body, audit });
  };

  // The second model must have reviewed the proposal before anything runs.
  if (!review || review.verdict !== "approve") {
    return done(403, { status: "blocked_by_reviewer", reason: review?.reason || "No review supplied" });
  }

  const check = evaluate(action, params);
  audit.policy = check;

  if (check.decision === "deny") return done(403, { status: "denied", reason: check.reason });

  if (check.decision === "needs_approval") {
    if (!checkApproval(approval, digest)) {
      return done(202, { status: "needs_approval", reason: check.reason, request_digest: digest });
    }
    audit.human_approval = { expires_at: approval.expires_at };
  }

  try {
    if (action === "github.merge_pr") return await runMerge(params, check, done, audit);
    if (action === "stripe.refund") return await runRefund(params, done, audit);
  } catch (err) {
    return done(502, { status: "error", reason: err.message });
  }
  return done(400, { status: "denied", reason: "Unhandled action" });
}

async function runMerge(params, check, done, audit) {
  const rule = policy.actions["github.merge_pr"];
  const scoped = await mintScopedToken(params.repo, rule.token_permissions);
  audit.credential = { type: "github_installation_token", expires_at: scoped.expires_at, scope: scoped.scope };
  try {
    // Check the claim against GitHub's record rather than trusting the agent.
    const pr = await getPull(scoped.token, params.repo, params.pr_number);
    if (pr.base.ref !== params.base_branch) {
      return done(403, {
        status: "denied",
        reason: `Proposal said base ${params.base_branch}, but PR #${params.pr_number} targets ${pr.base.ref}`,
      });
    }
    if (pr.state !== "open") return done(409, { status: "denied", reason: `PR #${params.pr_number} is ${pr.state}` });
    const files = await listPullFiles(scoped.token, params.repo, params.pr_number);
    const outside = files.map((f) => f.filename).filter((name) => !name.startsWith(rule.allowed_path_prefix));
    if (outside.length) {
      return done(403, {
        status: "denied",
        reason: `PR #${params.pr_number} changes files outside ${rule.allowed_path_prefix}: ${outside.join(", ")}`,
      });
    }
    const merged = await mergePull(scoped.token, params.repo, params.pr_number, rule.merge_method);
    return done(200, { status: "executed", reason: check.reason, result: { merged: merged.merged, sha: merged.sha } });
  } finally {
    await revokeToken(scoped.token);
    audit.credential.revoked = true;
  }
}

async function runRefund(params, done, audit) {
  const pi = await getPaymentIntent(params.payment_intent);
  audit.credential = { type: "broker_held_stripe_test_key", exposed_to_caller: false };
  if (pi.status !== "succeeded") return done(409, { status: "denied", reason: `Payment is ${pi.status}` });
  if (params.amount_cents > pi.amount_received) {
    return done(403, { status: "denied", reason: "Refund is larger than the amount paid" });
  }
  const r = await refund(params.payment_intent, params.amount_cents, audit.id);
  return done(200, {
    status: "executed",
    reason: "Refund issued",
    result: { refund_id: r.id, amount_cents: r.amount, currency: r.currency, status: r.status },
  });
}
