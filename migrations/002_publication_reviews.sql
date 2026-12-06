-- A review authorizes only one immutable issue payload, never a taint reset.
CREATE TABLE IF NOT EXISTS publication_reviews (
  id UUID PRIMARY KEY,
  owner_id UUID NOT NULL REFERENCES users(id),
  delegation_id UUID NOT NULL REFERENCES delegations(id),
  connector_id UUID NOT NULL REFERENCES connectors(id),
  operation_id UUID NOT NULL UNIQUE,
  payload_envelope TEXT NOT NULL,
  payload_digest TEXT NOT NULL,
  policy_version INT NOT NULL,
  pin_hash TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at TIMESTAMPTZ NOT NULL DEFAULT (now() + INTERVAL '15 minutes'),
  consumed_at TIMESTAMPTZ
);
