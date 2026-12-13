-- Keep the existing primary key of an account. Extra WireGuard keys are normal
-- peers for IPAM, synchronization and key rotation, but never separate accounts.
CREATE INDEX peers_parent_peer_idx ON peers(parent_peer_id) WHERE parent_peer_id IS NOT NULL;
CREATE INDEX peers_account_idx ON peers(router_id, coalesce(parent_peer_id,id));

CREATE OR REPLACE VIEW vpn_accounts AS
WITH grants AS (
  SELECT request_id, router_id, min(name) AS name,
         array_agg(DISTINCT protocol ORDER BY protocol) AS protocols
  FROM vpn_grants GROUP BY request_id, router_id
)
SELECT coalesce(p.id,g.request_id) AS id, coalesce(p.router_id,g.router_id) AS router_id,
       coalesce(p.name,g.name) AS name, p.id AS peer_id,
       coalesce(g.protocols, ARRAY[]::text[]) AS protocols
FROM (SELECT * FROM peers WHERE parent_peer_id IS NULL) p
FULL JOIN grants g ON p.id=g.request_id AND p.router_id=g.router_id;

-- A device must never seed a second policy or overwrite its owner's policy.
CREATE OR REPLACE TRIGGER wireguard_account_insert BEFORE INSERT ON peers FOR EACH ROW
  WHEN (NEW.parent_peer_id IS NULL) EXECUTE FUNCTION synchronize_peer_account();
CREATE OR REPLACE TRIGGER wireguard_account_inserted AFTER INSERT ON peers FOR EACH ROW
  WHEN (NEW.parent_peer_id IS NULL) EXECUTE FUNCTION seed_new_wireguard_account();
CREATE OR REPLACE TRIGGER wireguard_account_update BEFORE UPDATE OF router_id,expires_at,quota_period,quota_limit_bytes,
  quota_period_started_at,quota_period_ends_at,quota_bypass_until,bandwidth_mode,download_limit_bps,upload_limit_bps,bandwidth_profile_id,profile_id
  ON peers FOR EACH ROW WHEN (NEW.parent_peer_id IS NULL) EXECUTE FUNCTION synchronize_peer_account();

CREATE FUNCTION reserve_wireguard_device() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE a vpn_account_policies;
BEGIN
  PERFORM pg_advisory_xact_lock(hashtextextended('vpn-account:' || NEW.id::text,0));
  IF NEW.id=NEW.parent_peer_id OR NEW.origin<>'managed'
    OR EXISTS (SELECT 1 FROM vpn_account_policies WHERE account_id=NEW.id) THEN
    RAISE EXCEPTION 'Choose a new WireGuard device ID.';
  END IF;
  -- Match the lock order used by policy edits. Hold the reservation until the
  -- IP and device commit together, including during simultaneous provisioning.
  PERFORM 1 FROM peers WHERE id=NEW.parent_peer_id AND router_id=NEW.router_id
    AND parent_peer_id IS NULL AND lifecycle_status='active' FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'Select an active primary WireGuard peer on this router.'; END IF;
  IF EXISTS (SELECT 1 FROM management_operations WHERE peer_id=NEW.parent_peer_id
      AND operation_type='peer_update' AND status IN ('creating','active','needs_reconciliation')
      AND context->>'targetRouterId'<>NEW.router_id::text) THEN
    RAISE EXCEPTION 'Wait for the primary WireGuard peer to finish moving.';
  END IF;
  SELECT * INTO STRICT a FROM vpn_account_policies
    WHERE router_id=NEW.router_id AND account_id=NEW.parent_peer_id FOR UPDATE;
  IF a.connection_limit IS NOT NULL AND
      (SELECT count(*)+1 FROM peers WHERE parent_peer_id=NEW.parent_peer_id) >= a.connection_limit THEN
    RAISE EXCEPTION 'WireGuard device limit reached. Revoke a device or raise the account connection limit.';
  END IF;
  NEW.quota_limit_bytes=a.quota_limit_bytes; NEW.quota_period=a.quota_period;
  NEW.quota_period_started_at=a.quota_period_started_at; NEW.quota_period_ends_at=a.quota_period_ends_at;
  NEW.quota_bypass_until=a.quota_bypass_until; NEW.expires_at=a.expires_at;
  NEW.bandwidth_mode=a.bandwidth_mode; NEW.download_limit_bps=a.download_limit_bps; NEW.upload_limit_bps=a.upload_limit_bps;
  RETURN NEW;
END $$;
CREATE TRIGGER reserve_wireguard_device BEFORE INSERT ON peers FOR EACH ROW
  WHEN (NEW.parent_peer_id IS NOT NULL) EXECUTE FUNCTION reserve_wireguard_device();

CREATE FUNCTION check_wireguard_ownership() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.parent_peer_id IS DISTINCT FROM OLD.parent_peer_id OR
    (OLD.router_id<>NEW.router_id AND (NEW.parent_peer_id IS NOT NULL
      OR EXISTS(SELECT 1 FROM peers WHERE parent_peer_id=NEW.id))) THEN
    RAISE EXCEPTION 'WireGuard devices must stay on the same account and router.';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER check_wireguard_ownership BEFORE UPDATE OF parent_peer_id,router_id ON peers
  FOR EACH ROW EXECUTE FUNCTION check_wireguard_ownership();

CREATE FUNCTION check_wireguard_limit() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF (SELECT count(*) FROM peers WHERE parent_peer_id=NEW.account_id) >= NEW.connection_limit THEN
    RAISE EXCEPTION 'Revoke extra WireGuard devices before lowering the connection limit.';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER check_wireguard_limit BEFORE UPDATE OF connection_limit ON vpn_account_policies
  FOR EACH ROW WHEN (NEW.connection_limit IS NOT NULL AND NEW.connection_limit IS DISTINCT FROM OLD.connection_limit)
  EXECUTE FUNCTION check_wireguard_limit();

-- A client-supplied request ID must not promote a device to an account.
CREATE FUNCTION check_wireguard_grant_owner() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  PERFORM pg_advisory_xact_lock(hashtextextended('vpn-account:' || NEW.request_id::text,0));
  IF EXISTS (SELECT 1 FROM peers WHERE id=NEW.request_id AND parent_peer_id IS NOT NULL) THEN
    RAISE EXCEPTION 'Attach other protocols to the primary account.';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER check_wireguard_grant_owner BEFORE INSERT OR UPDATE OF request_id ON vpn_grants
  FOR EACH ROW EXECUTE FUNCTION check_wireguard_grant_owner();
