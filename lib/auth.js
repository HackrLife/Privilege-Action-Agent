import crypto from "node:crypto";

function safeEqual(a, b) {
  const ab = Buffer.from(String(a));
  const bb = Buffer.from(String(b));
  return ab.length === bb.length && crypto.timingSafeEqual(ab, bb);
}

// The orchestrator authenticates every call with a shared secret.
export function checkCaller(req) {
  const header = req.headers["authorization"] || "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : "";
  return Boolean(process.env.BROKER_SECRET) && safeEqual(token, process.env.BROKER_SECRET);
}

// A canonical hash of the exact request, so an approval covers one action only.
export function requestDigest(action, params) {
  const keys = Object.keys(params || {}).sort();
  const canonical = JSON.stringify({ action, params: Object.fromEntries(keys.map((k) => [k, params[k]])) });
  return crypto.createHash("sha256").update(canonical).digest("hex");
}

// Approvals are an HMAC over the request digest plus an expiry, signed by the
// approval step after a human says yes. The agents never hold APPROVAL_SECRET.
export function signApproval(digest, expiresAt) {
  return crypto
    .createHmac("sha256", process.env.APPROVAL_SECRET)
    .update(`${digest}.${expiresAt}`)
    .digest("hex");
}

export function checkApproval(approval, digest) {
  if (!approval || !approval.signature || !approval.expires_at) return false;
  if (!process.env.APPROVAL_SECRET) return false;
  if (Date.now() / 1000 > Number(approval.expires_at)) return false;
  return safeEqual(approval.signature, signApproval(digest, approval.expires_at));
}
