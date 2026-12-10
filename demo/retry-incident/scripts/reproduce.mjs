import console from 'node:console';
import assert from 'node:assert/strict';
import { submitCheckout } from '../src/payment-client.mjs';
import { createPaymentService } from '../src/payment-service.mjs';

async function observe(client) {
  const service = createPaymentService();
  let requests = 0;
  let keys = 0;
  const transport = async (request) => {
    requests++;
    const result = await service.charge(request);
    if (requests === 1) throw new Error('Synthetic response lost AFTER provider committed');
    return result;
  };
  await client({ id: 'synthetic-order-1042', amountCents: 4900 }, transport, {
    attempts: 2,
    makeKey: () => `logical-key-${++keys}`,
  });
  return { requests, charges: service.charges.length, generatedKeys: keys };
}
const before = await observe(submitCheckout);
assert.equal(before.charges, 2, 'The seeded bug must reproduce duplicate charges');
// Independent executable comparison: preserve one key across transport retries.
const stableKeyClient = async (order, transport, options) => {
  const idempotencyKey = options.makeKey();
  for (let attempt = 0; attempt < options.attempts; attempt++) {
    try {
      return await transport({ orderId: order.id, amountCents: order.amountCents, idempotencyKey });
    } catch (error) {
      if (attempt === options.attempts - 1) throw error;
    }
  }
};
const after = await observe(stableKeyClient);
assert.equal(after.charges, 1, 'Stable keys must prevent the second synthetic charge');
console.log(
  JSON.stringify(
    { scope: 'Synthetic deterministic reproduction; no payment network', before, after },
    null,
    2,
  ),
);
