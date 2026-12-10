CREATE TABLE IF NOT EXISTS investigations (
  id UUID PRIMARY KEY,
  owner_id UUID NOT NULL REFERENCES users(id),
  delegation_id UUID NOT NULL REFERENCES delegations(id),
  state TEXT NOT NULL CHECK (state IN ('running','ready','failed')),
  envelope TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS model_budget (
  id TEXT PRIMARY KEY,
  cap_micros INT8 NOT NULL,
  charged_micros INT8 NOT NULL DEFAULT 0,
  CHECK (charged_micros >= 0 AND charged_micros <= cap_micros)
);
CREATE TABLE IF NOT EXISTS model_requests (
  id UUID PRIMARY KEY,
  investigation_id UUID NOT NULL REFERENCES investigations(id),
  reserved_micros INT8 NOT NULL,
  actual_micros INT8,
  state TEXT NOT NULL CHECK (state IN ('reserved','completed','unknown')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
