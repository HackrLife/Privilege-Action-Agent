# Privilege action agent

A credential broker for privileged agent actions. Agents propose an action, a second agent reviews it, and this broker decides whether it runs. The broker is the only component that holds real credentials. Callers receive a result and an audit record, never a key or a token.

## What it enforces

| Action | Runs without a human | Needs a human | Refused |
|---|---|---|---|
| `github.merge_pr` | PR into `staging` that changes only files in `demo/` | PR into `main` | Any other repo or branch, any PR that touches files outside `demo/`, or a proposal whose base branch does not match GitHub's own record |
| `stripe.refund` | Test-mode refund up to 5,000 cents | Anything above the cap | Live keys, refunds larger than the payment, payments that did not succeed |

Every GitHub action runs on an installation token minted for that single call, limited to one repository and two permissions, and revoked as soon as the call finishes. Stripe has no per-call keys, so the broker keeps the test key server-side and performs the refund itself.

The broker lives in this repository, so the agent may only merge pull requests that change the `demo/` folder. It cannot edit the code or policy that governs it, and changes confined to `demo/` do not trigger a redeploy.

A human approval is an HMAC over a hash of the exact request plus an expiry. An approval for one refund cannot be reused for a larger one, and it lapses after a few minutes.

## Endpoints

- `POST /api/execute`: `{ action, params, review: { verdict, reason }, approval? }`, authenticated with `Authorization: Bearer $BROKER_SECRET`
- `POST /api/approve`: `{ request_digest }`, authenticated with `Authorization: Bearer $APPROVAL_SECRET`. Used only by the human-approval step; returns a signature valid for one request for five minutes
- `POST /api/demo-reset`: opens a fresh pull request into `staging` and one into `main`, both confined to `demo/`, and reuses the open "Tidy demo notes" pull request that the broker always refuses. Authenticated with `$BROKER_SECRET`
- `GET /api/health`: which settings are present and whether GitHub accepts the App's credentials, without returning any secret
- `GET /api/policy`: the rules in force

Responses carry a `status` of `executed`, `needs_approval`, `denied`, `blocked_by_reviewer` or `error`, with an `audit` record that is also written to the function logs.

## Environment variables

| Name | Value |
|---|---|
| `BROKER_SECRET` | Random string shared with the orchestrator |
| `APPROVAL_SECRET` | Random string held only by the approval step |
| `ALLOWED_REPO` | `HackrLife/Privilege-Action-Agent` |
| `GITHUB_APP_ID` | GitHub App ID |
| `GITHUB_INSTALLATION_ID` | Installation ID on this repository |
| `GITHUB_APP_PRIVATE_KEY` | The App's private key (PEM) |
| `STRIPE_SECRET_KEY` | A Stripe test-mode key (`sk_test_` or `rk_test_`) |

## Tests

```
npm test
```

The tests cover the refusal paths without touching GitHub or Stripe.

---

## About this work

Built by Dev Das as a personal project, on my own time and equipment. It is not connected to or endorsed by any employer. Demos run on synthetic or sample data. No real customer or company data is used.
