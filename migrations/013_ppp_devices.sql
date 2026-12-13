-- A PPP login has one RouterOS interface and one counter stream. More devices
-- use independent logins, sharing the same request_id, quota, queue and expiry.
ALTER TABLE vpn_grants
  ADD COLUMN device_slot integer NOT NULL DEFAULT 1
    CHECK (device_slot > 0 AND (device_slot = 1 OR protocol IN ('l2tp','sstp','ovpn'))),
  DROP CONSTRAINT vpn_grants_request_id_protocol_key,
  DROP CONSTRAINT vpn_grants_router_id_name_protocol_key,
  ADD UNIQUE (request_id, protocol, device_slot),
  ADD UNIQUE (router_id, name, protocol, device_slot);

-- A delayed retry of an already revoked device must not issue credentials again.
CREATE TABLE vpn_ppp_device_requests (
  router_id uuid NOT NULL,
  account_id uuid NOT NULL,
  request_id uuid NOT NULL,
  source_id uuid NOT NULL,
  grant_id uuid NOT NULL UNIQUE,
  PRIMARY KEY (router_id, account_id, request_id),
  FOREIGN KEY (router_id, account_id) REFERENCES vpn_account_policies
    ON DELETE CASCADE ON UPDATE CASCADE
);
