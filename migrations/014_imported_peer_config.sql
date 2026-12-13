-- Client-only options have no effect on RouterOS peer reconciliation.
ALTER TABLE peers
  ADD COLUMN client_address_prefix smallint CHECK(client_address_prefix BETWEEN 0 AND 32),
  ADD COLUMN client_keepalive integer CHECK(client_keepalive BETWEEN 0 AND 65535),
  ADD COLUMN client_listen_port integer CHECK(client_listen_port BETWEEN 1 AND 65535);
