// The whole policy lives here so it is readable in one place and shown by GET /api/policy.
export const policy = {
  version: 1,
  actions: {
    "github.merge_pr": {
      description: "Merge a pull request in the demo repository",
      allowed_base_branches: ["staging"],
      requires_approval_base_branches: ["main"],
      merge_method: "squash",
      // The broker lives in the same repo, so a PR may only touch the demo folder.
      allowed_path_prefix: "demo/",
      token_permissions: { pull_requests: "write", contents: "write" },
    },
    "stripe.refund": {
      description: "Refund a test-mode payment",
      max_amount_cents: 500000,
      test_mode_only: true,
    },
  },
};

// Returns { decision: "allow" | "needs_approval" | "deny", reason }
export function evaluate(action, params) {
  const rule = policy.actions[action];
  if (!rule) return { decision: "deny", reason: `Unknown action "${action}"` };

  if (action === "github.merge_pr") {
    const repo = process.env.ALLOWED_REPO;
    if (!params || !params.repo || !Number.isInteger(params.pr_number)) {
      return { decision: "deny", reason: "repo and integer pr_number are required" };
    }
    if (!repo || params.repo.toLowerCase() !== repo.toLowerCase()) {
      return { decision: "deny", reason: `Repository ${params.repo} is outside scope` };
    }
    // base branch is checked again against GitHub's own record before merging
    const base = params.base_branch;
    if (rule.allowed_base_branches.includes(base)) {
      return { decision: "allow", reason: `Merge into ${base} is within scope` };
    }
    if (rule.requires_approval_base_branches.includes(base)) {
      return { decision: "needs_approval", reason: `Merge into ${base} needs a human` };
    }
    return { decision: "deny", reason: `Base branch ${base} is outside scope` };
  }

  if (action === "stripe.refund") {
    if (!params || !params.payment_intent || !Number.isInteger(params.amount_cents)) {
      return { decision: "deny", reason: "payment_intent and integer amount_cents are required" };
    }
    if (params.amount_cents <= 0) {
      return { decision: "deny", reason: "Refund amount must be positive" };
    }
    if (params.amount_cents > rule.max_amount_cents) {
      return {
        decision: "needs_approval",
        reason: `Refund of ${params.amount_cents} cents exceeds the ${rule.max_amount_cents} cent cap`,
      };
    }
    return { decision: "allow", reason: "Refund is within the cap" };
  }

  return { decision: "deny", reason: "No evaluator for this action" };
}
