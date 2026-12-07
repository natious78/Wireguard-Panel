CREATE TABLE vpn_account_policies (
  router_id uuid NOT NULL REFERENCES routers(id) ON DELETE CASCADE,
  account_id uuid NOT NULL,
  quota_limit_bytes bigint CHECK (quota_limit_bytes > 0),
  quota_period text CHECK (quota_period IN ('one_time','daily','weekly','monthly')),
  quota_period_started_at timestamptz, quota_period_ends_at timestamptz, quota_bypass_until timestamptz,
  lifetime_rx_bytes bigint NOT NULL DEFAULT 0, lifetime_tx_bytes bigint NOT NULL DEFAULT 0,
  period_rx_bytes bigint NOT NULL DEFAULT 0, period_tx_bytes bigint NOT NULL DEFAULT 0,
  expires_at timestamptz,
  bandwidth_mode text NOT NULL DEFAULT 'default' CHECK (bandwidth_mode IN ('custom','default','unlimited')),
  download_limit_bps bigint CHECK (download_limit_bps > 0), upload_limit_bps bigint CHECK (upload_limit_bps > 0),
  bandwidth_verified_at timestamptz, bandwidth_error text, bandwidth_bound_grants uuid[] NOT NULL DEFAULT '{}',
  wg_policy_error text, accounting_started_at timestamptz NOT NULL DEFAULT now(),
  last_usage_poll_at timestamptz, last_activity_at timestamptz,
  partial_protocols text[] NOT NULL DEFAULT '{}', last_coverage_gap_at timestamptz,
  PRIMARY KEY(router_id, account_id)
);
ALTER TABLE vpn_agents ADD COLUMN stats_version integer NOT NULL DEFAULT 0;
ALTER TABLE vpn_grants ADD COLUMN created_at timestamptz NOT NULL DEFAULT now(),
  ADD COLUMN stats_updated_at timestamptz, ADD COLUMN stats_gap_at timestamptz, ADD COLUMN last_ppp_logout text, ADD COLUMN policy_error text,
  ADD COLUMN policy_disabled boolean NOT NULL DEFAULT false, ADD COLUMN policy_blocked boolean NOT NULL DEFAULT false;
CREATE TABLE vpn_account_counter_streams (
  grant_id uuid NOT NULL REFERENCES vpn_grants(id) ON DELETE CASCADE, stream_id text NOT NULL,
  rx_bytes bigint NOT NULL CHECK (rx_bytes >= 0), tx_bytes bigint NOT NULL CHECK (tx_bytes >= 0),
  observed_at timestamptz NOT NULL, PRIMARY KEY(grant_id,stream_id)
);
CREATE TABLE vpn_account_period_history (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  router_id uuid NOT NULL, account_id uuid NOT NULL, quota_period text, quota_limit_bytes bigint,
  started_at timestamptz, ended_at timestamptz NOT NULL, rx_bytes bigint NOT NULL, tx_bytes bigint NOT NULL, reason text NOT NULL,
  FOREIGN KEY(router_id,account_id) REFERENCES vpn_account_policies ON DELETE CASCADE ON UPDATE CASCADE
);
CREATE INDEX vpn_grants_account_idx ON vpn_grants(router_id,request_id);
ALTER TABLE peers DROP CONSTRAINT peers_disabled_reason_check,
  ADD CONSTRAINT peers_disabled_reason_check CHECK (disabled_reason IN ('manual','expired','quota','bandwidth'));

-- A grant and its WireGuard peer can arrive in either order. The first
-- reservation wins, including for retries and for existing imported peers.
CREATE FUNCTION seed_wireguard_account(p peers) RETURNS void LANGUAGE sql AS $$
  INSERT INTO vpn_account_policies(router_id,account_id,quota_limit_bytes,quota_period,
    quota_period_started_at,quota_period_ends_at,quota_bypass_until,lifetime_rx_bytes,lifetime_tx_bytes,
    period_rx_bytes,period_tx_bytes,expires_at,bandwidth_mode,download_limit_bps,upload_limit_bps,
    last_usage_poll_at,last_activity_at)
  VALUES (p.router_id,p.id,p.quota_limit_bytes,p.quota_period,p.quota_period_started_at,p.quota_period_ends_at,
    p.quota_bypass_until,p.lifetime_rx_bytes,p.lifetime_tx_bytes,p.period_rx_bytes,p.period_tx_bytes,p.expires_at,
    CASE WHEN p.bandwidth_mode='profile' THEN 'default' ELSE p.bandwidth_mode END,
    p.download_limit_bps,p.upload_limit_bps,p.last_statistics_poll_at,p.last_handshake_at)
  ON CONFLICT DO NOTHING
$$;
SELECT seed_wireguard_account(p) FROM peers p;
INSERT INTO vpn_account_policies(router_id,account_id)
  SELECT DISTINCT router_id,request_id FROM vpn_grants ON CONFLICT DO NOTHING;

CREATE FUNCTION seed_grant_account() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  PERFORM pg_advisory_xact_lock(hashtextextended('vpn-account:' || NEW.request_id::text,0));
  IF EXISTS(SELECT 1 FROM peers WHERE id=NEW.request_id AND router_id<>NEW.router_id)
    OR EXISTS(SELECT 1 FROM vpn_grants WHERE request_id=NEW.request_id AND router_id<>NEW.router_id) THEN
    RAISE EXCEPTION 'A multi-protocol account must stay on the same router.';
  END IF;
  INSERT INTO vpn_account_policies(router_id,account_id) VALUES(NEW.router_id,NEW.request_id) ON CONFLICT DO NOTHING;
  RETURN NEW;
END $$;
CREATE TRIGGER vpn_grant_account_insert AFTER INSERT ON vpn_grants FOR EACH ROW EXECUTE FUNCTION seed_grant_account();
CREATE FUNCTION note_grant_sample() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  UPDATE vpn_account_policies SET last_usage_poll_at=greatest(last_usage_poll_at,NEW.stats_updated_at),
    last_coverage_gap_at=greatest(last_coverage_gap_at,NEW.stats_gap_at),
    partial_protocols=CASE WHEN NEW.stats_gap_at IS NOT NULL AND NOT NEW.protocol=ANY(partial_protocols)
      THEN array_append(partial_protocols,NEW.protocol) ELSE partial_protocols END
    WHERE router_id=NEW.router_id AND account_id=NEW.request_id;
  RETURN NEW;
END $$;
CREATE TRIGGER vpn_grant_sample AFTER UPDATE OF stats_updated_at,stats_gap_at ON vpn_grants FOR EACH ROW
  WHEN (NEW.stats_updated_at IS DISTINCT FROM OLD.stats_updated_at OR NEW.stats_gap_at IS DISTINCT FROM OLD.stats_gap_at)
  EXECUTE FUNCTION note_grant_sample();

CREATE FUNCTION synchronize_peer_account() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE a vpn_account_policies;
BEGIN
  IF TG_OP='INSERT' THEN
    PERFORM pg_advisory_xact_lock(hashtextextended('vpn-account:' || NEW.id::text,0));
    IF EXISTS (SELECT 1 FROM vpn_grants WHERE request_id=NEW.id AND router_id<>NEW.router_id) THEN
      RAISE EXCEPTION 'A multi-protocol account must stay on the same router.';
    END IF;
    SELECT * INTO a FROM vpn_account_policies WHERE router_id=NEW.router_id AND account_id=NEW.id;
    IF NOT FOUND THEN RETURN NEW; END IF;
    NEW.quota_limit_bytes=a.quota_limit_bytes; NEW.quota_period=a.quota_period;
    NEW.quota_period_started_at=a.quota_period_started_at; NEW.quota_period_ends_at=a.quota_period_ends_at;
    NEW.quota_bypass_until=a.quota_bypass_until; NEW.expires_at=a.expires_at;
    IF a.bandwidth_mode<>'default' OR NEW.bandwidth_mode<>'profile' THEN
      NEW.bandwidth_mode=a.bandwidth_mode;
      NEW.download_limit_bps=a.download_limit_bps; NEW.upload_limit_bps=a.upload_limit_bps;
    END IF;
    RETURN NEW;
  END IF;
  IF OLD.router_id<>NEW.router_id THEN
    PERFORM pg_advisory_xact_lock(hashtextextended('vpn-account:' || NEW.id::text,0));
    IF EXISTS (SELECT 1 FROM vpn_grants WHERE router_id=OLD.router_id AND request_id=OLD.id) THEN
      RAISE EXCEPTION 'A multi-protocol account must stay on the same router.';
    END IF;
    UPDATE vpn_account_policies SET router_id=NEW.router_id, bandwidth_verified_at=NULL,bandwidth_bound_grants='{}'
      WHERE router_id=OLD.router_id AND account_id=OLD.id;
  END IF;
  IF current_setting('wg.policy_mirror',true)='on' THEN RETURN NEW; END IF;
  -- Existing policy/defaults, drift reconciliation, and direct administrative
  -- writes to WireGuard must keep the account authoritative for every protocol.
  IF (OLD.bandwidth_mode,OLD.download_limit_bps,OLD.upload_limit_bps,OLD.bandwidth_profile_id,OLD.profile_id)
      IS DISTINCT FROM (NEW.bandwidth_mode,NEW.download_limit_bps,NEW.upload_limit_bps,NEW.bandwidth_profile_id,NEW.profile_id) THEN
    UPDATE vpn_account_policies SET bandwidth_mode=CASE WHEN NEW.bandwidth_mode='profile' THEN 'default' ELSE NEW.bandwidth_mode END,
      download_limit_bps=NEW.download_limit_bps, upload_limit_bps=NEW.upload_limit_bps,
      bandwidth_verified_at=NULL,bandwidth_error=NULL,bandwidth_bound_grants='{}' WHERE router_id=NEW.router_id AND account_id=NEW.id;
    UPDATE vpn_fair_egress SET ready=false WHERE router_id=NEW.router_id AND account_id=NEW.id;
  END IF;
  IF (OLD.expires_at,OLD.quota_period,OLD.quota_limit_bytes,OLD.quota_period_started_at,OLD.quota_period_ends_at,OLD.quota_bypass_until)
      IS DISTINCT FROM (NEW.expires_at,NEW.quota_period,NEW.quota_limit_bytes,NEW.quota_period_started_at,NEW.quota_period_ends_at,NEW.quota_bypass_until) THEN
    UPDATE vpn_account_policies SET quota_limit_bytes=NEW.quota_limit_bytes,quota_period=NEW.quota_period,
      quota_period_started_at=CASE WHEN OLD.quota_period_started_at IS DISTINCT FROM NEW.quota_period_started_at
        THEN NEW.quota_period_started_at ELSE quota_period_started_at END,
      quota_period_ends_at=CASE WHEN OLD.quota_period_ends_at IS DISTINCT FROM NEW.quota_period_ends_at
        THEN NEW.quota_period_ends_at ELSE quota_period_ends_at END,
      quota_bypass_until=CASE WHEN OLD.quota_bypass_until IS DISTINCT FROM NEW.quota_bypass_until OR OLD.quota_limit_bytes IS DISTINCT FROM NEW.quota_limit_bytes
        THEN NEW.quota_bypass_until ELSE quota_bypass_until END,expires_at=NEW.expires_at,
      period_rx_bytes=CASE WHEN OLD.quota_period IS DISTINCT FROM NEW.quota_period THEN NEW.period_rx_bytes ELSE period_rx_bytes END,
      period_tx_bytes=CASE WHEN OLD.quota_period IS DISTINCT FROM NEW.quota_period THEN NEW.period_tx_bytes ELSE period_tx_bytes END
      WHERE router_id=NEW.router_id AND account_id=NEW.id;
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER wireguard_account_insert BEFORE INSERT ON peers FOR EACH ROW EXECUTE FUNCTION synchronize_peer_account();
CREATE FUNCTION seed_new_wireguard_account() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  PERFORM seed_wireguard_account(NEW);
  RETURN NEW;
END $$;
CREATE TRIGGER wireguard_account_inserted AFTER INSERT ON peers FOR EACH ROW EXECUTE FUNCTION seed_new_wireguard_account();
CREATE TRIGGER wireguard_account_update BEFORE UPDATE OF router_id,expires_at,quota_period,quota_limit_bytes,
  quota_period_started_at,quota_period_ends_at,quota_bypass_until,bandwidth_mode,download_limit_bps,upload_limit_bps,bandwidth_profile_id,profile_id
  ON peers FOR EACH ROW EXECUTE FUNCTION synchronize_peer_account();

CREATE VIEW vpn_account_policy_status AS
SELECT a.*, reason.blocked_reason,
  COALESCE(s.unmeasured,'{}') AS unmeasured_protocols, COALESCE(s.stale,'{}') AS stale_protocols,
  COALESCE(s.pending,false) OR a.wg_policy_error IS NOT NULL OR a.bandwidth_error IS NOT NULL
    OR (a.bandwidth_mode='custom' AND a.bandwidth_verified_at IS NULL) AS enforcement_pending,
  array_remove(ARRAY[a.wg_policy_error,a.bandwidth_error] || COALESCE(s.errors,'{}'),NULL) AS enforcement_errors
FROM vpn_account_policies a
CROSS JOIN LATERAL (SELECT CASE WHEN a.expires_at<=now() THEN 'expired'
  WHEN a.quota_limit_bytes IS NOT NULL AND a.period_rx_bytes::numeric+a.period_tx_bytes >= a.quota_limit_bytes
    AND (a.quota_period_ends_at IS NULL OR a.quota_period_ends_at>now())
    AND (a.quota_bypass_until IS NULL OR a.quota_bypass_until<=now()) THEN 'quota' END AS blocked_reason) reason
LEFT JOIN LATERAL (
  SELECT array_agg(protocol ORDER BY protocol) FILTER (WHERE polled IS NULL) AS unmeasured,
    array_agg(protocol ORDER BY protocol) FILTER (WHERE polled < now() - make_interval(secs=>GREATEST(90,
      3 * COALESCE((SELECT (value->>'trafficPollSeconds')::int FROM settings WHERE key='performance_policy'),30)))) AS stale,
    array_agg(error) FILTER (WHERE error IS NOT NULL) AS errors, bool_or(pending) AS pending
  FROM (
    SELECT 'wireguard' AS protocol, p.last_counter_observed_at AS polled, NULL::text AS error,
      CASE WHEN reason.blocked_reason IS NOT NULL THEN p.remote_disabled IS DISTINCT FROM true
        ELSE p.disabled_reason IN ('quota','expired','bandwidth') END AS pending
    FROM peers p WHERE p.router_id=a.router_id AND p.id=a.account_id
    UNION ALL SELECT g.protocol,g.stats_updated_at,g.policy_error,
      CASE WHEN g.state='revoking' THEN false WHEN reason.blocked_reason IS NOT NULL THEN NOT g.policy_blocked
        ELSE g.policy_blocked END FROM vpn_grants g WHERE g.router_id=a.router_id AND g.request_id=a.account_id
  ) services
) s ON true;
