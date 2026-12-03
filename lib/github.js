import crypto from "node:crypto";

const API = "https://api.github.com";

function b64url(input) {
  return Buffer.from(input).toString("base64url");
}

// Dashboard pastes often lose the PEM's line breaks, turn them into spaces or
// literal "\n", or arrive base64-encoded. Rebuild a clean PEM from whatever came in.
export function normalisePem(raw) {
  let text = raw.trim().replace(/^["']|["']$/g, "").replace(/\\n/g, "\n");
  if (!text.includes("-----BEGIN")) {
    const decoded = Buffer.from(text, "base64").toString("utf8");
    if (decoded.includes("-----BEGIN")) text = decoded;
  }
  if (!text.includes("-----BEGIN")) {
    // Body pasted without its BEGIN/END lines: rebuild the key from the raw DER.
    const der = Buffer.from(text.replace(/\s+/g, ""), "base64");
    for (const type of ["pkcs1", "pkcs8"]) {
      try {
        return crypto.createPrivateKey({ key: der, format: "der", type }).export({ type: "pkcs1", format: "pem" });
      } catch {}
    }
  }
  const m = text.match(/-----BEGIN ([A-Z ]+)-----([\s\S]*?)-----END \1-----/);
  if (!m) {
    // Safe to report: size and the header label only, never key material.
    const header = (text.match(/-----BEGIN [A-Z ]+-----/) || ["no BEGIN line"])[0];
    const footer = (text.match(/-----END [A-Z ]+-----/) || ["no END line"])[0];
    throw new Error(
      `GITHUB_APP_PRIVATE_KEY is not a PEM private key (length ${raw.length}, ${header}, ${footer}, starts with "${raw.trim().slice(0, 5)}")`
    );
  }
  const body = m[2].replace(/\s+/g, "").match(/.{1,64}/g).join("\n");
  return `-----BEGIN ${m[1]}-----\n${body}\n-----END ${m[1]}-----\n`;
}

// GitHub App JWT, signed with the App's private key (RS256), valid for 9 minutes.
function appJwt() {
  const now = Math.floor(Date.now() / 1000);
  const header = b64url(JSON.stringify({ alg: "RS256", typ: "JWT" }));
  const payload = b64url(JSON.stringify({ iat: now - 60, exp: now + 540, iss: (process.env.GITHUB_APP_ID || "").trim() }));
  const key = normalisePem(process.env.GITHUB_APP_PRIVATE_KEY || "");
  const sig = crypto.createSign("RSA-SHA256").update(`${header}.${payload}`).sign(key).toString("base64url");
  return `${header}.${payload}.${sig}`;
}

async function gh(path, { method = "GET", token, body } = {}) {
  const res = await fetch(`${API}${path}`, {
    method,
    headers: {
      Accept: "application/vnd.github+json",
      Authorization: `Bearer ${token}`,
      "X-GitHub-Api-Version": "2022-11-28",
      "User-Agent": "privilege-action-agent",
    },
    body: body ? JSON.stringify(body) : undefined,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(`GitHub ${method} ${path} failed (${res.status}): ${data.message || "unknown"}`);
  return data;
}

// Mint an installation token limited to one repository and the named permissions.
// GitHub caps these tokens at one hour; we treat them as single-use.
// Use the configured installation ID, or ask GitHub which installation covers the repo.
async function installationId(repoFullName) {
  const configured = (process.env.GITHUB_INSTALLATION_ID || "").trim();
  if (/^\d+$/.test(configured)) return configured;
  const inst = await gh(`/repos/${repoFullName}/installation`, { token: appJwt() });
  return String(inst.id);
}

// Health check: proves the App ID and key belong together, without exposing either.
export async function appIdentity(repoFullName) {
  const app = await gh("/app", { token: appJwt() });
  const inst = await gh(`/repos/${repoFullName}/installation`, { token: appJwt() });
  return { app_slug: app.slug, app_id: app.id, installation_id: inst.id, permissions: inst.permissions };
}

export async function mintScopedToken(repoFullName, permissions) {
  const repoName = repoFullName.split("/")[1];
  const data = await gh(`/app/installations/${await installationId(repoFullName)}/access_tokens`, {
    method: "POST",
    token: appJwt(),
    body: { repositories: [repoName], permissions },
  });
  return { token: data.token, expires_at: data.expires_at, scope: { repositories: [repoName], permissions } };
}

export async function revokeToken(token) {
  await fetch(`${API}/installation/token`, {
    method: "DELETE",
    headers: { Authorization: `Bearer ${token}`, "User-Agent": "privilege-action-agent" },
  }).catch(() => {});
}

export async function getPull(token, repoFullName, prNumber) {
  return gh(`/repos/${repoFullName}/pulls/${prNumber}`, { token });
}

export function githubRequest(path, options) {
  return gh(path, options);
}

export async function listPullFiles(token, repoFullName, prNumber) {
  return gh(`/repos/${repoFullName}/pulls/${prNumber}/files?per_page=100`, { token });
}

export async function mergePull(token, repoFullName, prNumber, mergeMethod) {
  return gh(`/repos/${repoFullName}/pulls/${prNumber}/merge`, {
    method: "PUT",
    token,
    body: { merge_method: mergeMethod },
  });
}
