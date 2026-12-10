import { randomUUID } from 'node:crypto';

// Synthetic checkout client. No payment provider or real money is involved.
export async function submitCheckout(order, transport, options = {}) {
  const attempts = options.attempts ?? 2;
  const makeKey = options.makeKey ?? randomUUID;
  for (let attempt = 0; attempt < attempts; attempt++) {
    const idempotencyKey = makeKey();
    try {
      return await transport({
        orderId: order.id,
        amountCents: order.amountCents,
        idempotencyKey,
      });
    } catch (error) {
      if (attempt === attempts - 1) throw error;
    }
  }
}
