-- A protocol being provisioned does not mean the user is connected.
-- Null means there is no trustworthy observation. Zero is a confirmed idle login.
ALTER TABLE vpn_grants
  ADD COLUMN active_connections integer CHECK (active_connections >= 0),
  ADD COLUMN connections_observed_at timestamptz;
