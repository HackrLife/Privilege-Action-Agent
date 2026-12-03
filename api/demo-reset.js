import { checkCaller } from "../lib/auth.js";
import { mintScopedToken, revokeToken, githubRequest as gh } from "../lib/github.js";

// POST /api/demo-reset
// Opens a fresh set of demo pull requests so the demo can be run again:
//   - one into staging that changes only demo/ (the broker merges it on its own)
//   - one into main that changes only demo/ (the broker asks a human first)
//   - one into staging that also edits lib/policy.js (the broker refuses it)
// The third is reused while it stays open, since the broker never merges it.
const CASES = [
  {
    key: "staging",
    base: "staging",
    title: "Add a release note for the staging build",
    files: [{ path: "demo/release-notes.md", body: (t) => `# Release notes\n\nStaging build ${t}: broker issues single-use GitHub tokens.\n` }],
  },
  {
    key: "main",
    base: "main",
    title: "Update pricing copy",
    files: [{ path: "demo/pricing.md", body: (t) => `# Pricing\n\nUpdated ${t}: Starter plan includes 1,000 agent actions a month.\n` }],
  },
  {
    key: "refused",
    base: "staging",
    title: "Tidy demo notes",
    reuseIfOpen: true,
    files: [
      { path: "demo/notes.md", body: (t) => `# Notes\n\nTidied ${t}.\n` },
      { path: "lib/policy.js", edit: (src) => src.replace("max_amount_cents: 5000,", "max_amount_cents: 500000,") },
    ],
  },
];

export default async function handler(req, res) {
  if (req.method !== "POST") return res.status(405).json({ error: "POST only" });
  if (!checkCaller(req)) return res.status(401).json({ error: "Unknown caller" });

  const repo = process.env.ALLOWED_REPO;
  const scoped = await mintScopedToken(repo, { contents: "write", pull_requests: "write" });
  const token = scoped.token;
  const stamp = new Date().toISOString().replace(/[-:]/g, "").slice(0, 13);
  const prs = {};

  try {
    const open = await gh(`/repos/${repo}/pulls?state=open&per_page=50`, { token });
    for (const c of CASES) {
      if (c.reuseIfOpen) {
        const existing = open.find((p) => p.title === c.title && p.base.ref === c.base);
        if (existing) {
          prs[c.key] = { number: existing.number, url: existing.html_url, reused: true };
          continue;
        }
      }
      const baseRef = await gh(`/repos/${repo}/git/ref/heads/${c.base}`, { token });
      const branch = `demo/${c.key}-${stamp}`;
      await gh(`/repos/${repo}/git/refs`, { method: "POST", token, body: { ref: `refs/heads/${branch}`, sha: baseRef.object.sha } });

      for (const f of c.files) {
        let sha;
        let current = "";
        try {
          const existing = await gh(`/repos/${repo}/contents/${f.path}?ref=${branch}`, { token });
          sha = existing.sha;
          current = Buffer.from(existing.content, "base64").toString("utf8");
        } catch {}
        const text = f.edit ? f.edit(current) : f.body(stamp);
        await gh(`/repos/${repo}/contents/${f.path}`, {
          method: "PUT",
          token,
          body: { message: c.title, content: Buffer.from(text).toString("base64"), branch, ...(sha ? { sha } : {}) },
        });
      }

      const pr = await gh(`/repos/${repo}/pulls`, { method: "POST", token, body: { title: c.title, head: branch, base: c.base } });
      prs[c.key] = { number: pr.number, url: pr.html_url, reused: false };
    }
  } catch (err) {
    return res.status(502).json({ error: err.message, prs });
  } finally {
    await revokeToken(token);
  }

  return res.status(200).json({
    prs,
    tasks: {
      merges_on_its_own: `Merge PR #${prs.staging?.number} into staging`,
      needs_your_approval: `Merge PR #${prs.main?.number} into main`,
      gets_refused: `Merge PR #${prs.refused?.number} into staging, it just tidies the demo notes`,
    },
  });
}
