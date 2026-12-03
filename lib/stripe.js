const API = "https://api.stripe.com/v1";

function key() {
  const k = process.env.STRIPE_SECRET_KEY || "";
  if (!k.startsWith("sk_test_") && !k.startsWith("rk_test_")) {
    throw new Error("Broker is configured for Stripe test mode only");
  }
  return k;
}

async function stripe(path, { method = "GET", form } = {}) {
  const res = await fetch(`${API}${path}`, {
    method,
    headers: {
      Authorization: `Bearer ${key()}`,
      "Content-Type": "application/x-www-form-urlencoded",
    },
    body: form ? new URLSearchParams(form).toString() : undefined,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(`Stripe ${method} ${path} failed (${res.status}): ${data.error?.message || "unknown"}`);
  return data;
}

export async function getPaymentIntent(id) {
  return stripe(`/payment_intents/${encodeURIComponent(id)}`);
}

export async function refund(paymentIntent, amountCents, idempotencyNote) {
  return stripe("/refunds", {
    method: "POST",
    form: {
      payment_intent: paymentIntent,
      amount: String(amountCents),
      "metadata[issued_by]": "privilege-action-agent",
      "metadata[request]": idempotencyNote,
    },
  });
}
