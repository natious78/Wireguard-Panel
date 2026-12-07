CREATE TABLE router_fair_sharing (
  router_id uuid PRIMARY KEY REFERENCES routers(id) ON DELETE CASCADE,
  enabled boolean NOT NULL DEFAULT false,
  upload_bps bigint,
  download_bps bigint,
  account_count integer NOT NULL DEFAULT 0,
  last_applied_at timestamptz,
  last_error text,
  warnings text[] NOT NULL DEFAULT '{}',
  cleanup_pending boolean NOT NULL DEFAULT false,
  CHECK ((upload_bps IS NULL) = (download_bps IS NULL)),
  CHECK (upload_bps > 0 AND download_bps > 0)
);

CREATE TABLE router_fair_queue_journals (
  router_id uuid PRIMARY KEY REFERENCES routers(id) ON DELETE CASCADE,
  baseline jsonb NOT NULL,
  intended jsonb NOT NULL
);

CREATE TABLE router_fair_ppp_bindings (
  router_id uuid NOT NULL REFERENCES routers(id) ON DELETE CASCADE,
  grant_id uuid NOT NULL,
  protocol text NOT NULL CHECK (protocol IN ('l2tp','sstp','ovpn')),
  PRIMARY KEY (router_id, grant_id)
);

CREATE TABLE vpn_fair_egress (
  router_id uuid NOT NULL REFERENCES routers(id) ON DELETE CASCADE,
  account_id uuid NOT NULL,
  ready boolean NOT NULL DEFAULT false,
  address inet NOT NULL CHECK (family(address) = 4 AND masklen(address) = 32),
  PRIMARY KEY (router_id, account_id),
  UNIQUE (router_id, address)
);
