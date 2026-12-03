import crypto from "node:crypto";
import { signApproval } from "../lib/auth.js";

// POST /api/approve  body: { request_digest }
// Called only by the human-approval step, which holds APPROVAL_SECRET.
// Returns a signature that covers one exact request for five minutes.
export default function handler(req, res) {
  if (req.method !== "POST") return res.status(405).json({ error: "POST only" });
  const header = req.headers["authorization"] || "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : "";
  const secret = process.env.APPROVAL_SECRET || "";
  const ok =
    secret.length > 0 &&
    token.length === secret.length &&
    crypto.timingSafeEqual(Buffer.from(token), Buffer.from(secret));
  if (!ok) return res.status(401).json({ error: "Unknown approver" });

  const digest = req.body?.request_digest;
  if (!/^[a-f0-9]{64}$/.test(digest || "")) return res.status(400).json({ error: "request_digest required" });

  const expires_at = Math.floor(Date.now() / 1000) + 300;
  const approval = { signature: signApproval(digest, expires_at), expires_at };
  console.log(JSON.stringify({ approval_issued: { request_digest: digest, expires_at } }));
  return res.status(200).json({ approval });
}
