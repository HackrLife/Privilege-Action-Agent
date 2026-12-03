import { appIdentity } from "../lib/github.js";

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
  let github;
  try {
    github = { ok: true, ...(await appIdentity(process.env.ALLOWED_REPO)) };
  } catch (err) {
    github = { ok: false, error: err.message };
  }
  res.status(200).json({ present, checks, github });
}
