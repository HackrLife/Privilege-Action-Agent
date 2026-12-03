import { policy } from "../lib/policy.js";

// GET /api/policy: the rules the broker enforces, shown during the demo.
export default function handler(req, res) {
  res.status(200).json({ policy, repo_in_scope: process.env.ALLOWED_REPO || null });
}
