import crypto from "node:crypto";
import { appIdentity, normalisePem } from "../lib/github.js";

// GET /api/health: which settings are present (yes/no only) and whether GitHub
// accepts the App's credentials. Never returns a secret value.
export default async function handler(req, res) {
  const names = [
    "BROKER_SECRET",
    "APPROVAL_SECRET",
    "ALLOWED_REPO",
    "STRIPE_SECRET_KEY",
    "GITHUB_APP_ID",
    "GITHUB_INSTALLATION_ID",
    "GITHUB_APP_PRIVATE_KEY",
  ];
  const present = Object.fromEntries(names.map((n) => [n, Boolean((process.env[n] || "").trim())]));
  const stripeKey = process.env.STRIPE_SECRET_KEY || "";
  const checks = {
    stripe_test_mode: stripeKey.startsWith("sk_test_") || stripeKey.startsWith("rk_test_"),
    github_app_id_is_number: /^\d+$/.test((process.env.GITHUB_APP_ID || "").trim()),
  };
  // Public identifiers only: the App ID and the public key's fingerprint, which
  // GitHub itself shows on the app's Key pairs page.
  try {
    const pub = crypto.createPublicKey(normalisePem(process.env.GITHUB_APP_PRIVATE_KEY || ""));
    const fp = (type) => "SHA256:" + crypto.createHash("sha256").update(pub.export({ type, format: "der" })).digest("base64");
    checks.github_app_id = (process.env.GITHUB_APP_ID || "").trim();
    checks.key_fingerprint_spki = fp("spki");
    checks.key_fingerprint_pkcs1 = fp("pkcs1");
  } catch (err) {
    checks.key_error = err.message;
  }
  let github;
  try {
    github = { ok: true, ...(await appIdentity(process.env.ALLOWED_REPO)) };
  } catch (err) {
    github = { ok: false, error: err.message };
  }
  res.status(200).json({ present, checks, github });
}
