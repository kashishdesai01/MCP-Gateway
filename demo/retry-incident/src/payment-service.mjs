// In-memory provider stand-in for a reproducible synthetic incident.
// A real service needs durable storage and atomic concurrency handling.
export function createPaymentService() {
  const completed = new Map();
  const charges = [];
  return {
    charges,
    async charge(request) {
      const previous = completed.get(request.idempotencyKey);
      if (previous) return previous;
      const result = {
        chargeId: `synthetic-charge-${charges.length + 1}`,
        orderId: request.orderId,
        amountCents: request.amountCents,
      };
      charges.push(result);
      completed.set(request.idempotencyKey, result);
      return result;
    },
  };
}
