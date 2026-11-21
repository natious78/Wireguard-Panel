CREATE TABLE vpn_agents (
  router_id uuid PRIMARY KEY REFERENCES routers(id) ON DELETE CASCADE,
  public_host text NOT NULL,
  token_hash text NOT NULL UNIQUE,
  last_seen_at timestamptz
);

CREATE TABLE vpn_grants (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  request_id uuid NOT NULL,
  router_id uuid NOT NULL REFERENCES routers(id) ON DELETE RESTRICT,
  name text NOT NULL,
  protocol text NOT NULL CHECK (protocol IN ('l2tp','sstp','ovpn','vless','vmess')),
  profile text NOT NULL,
  login text NOT NULL,
  secret_encrypted text NOT NULL,
  state text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending','active','revoking')),
  UNIQUE (router_id, name, protocol),
  UNIQUE (request_id, protocol)
);
