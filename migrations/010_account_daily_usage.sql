CREATE TABLE vpn_account_daily_usage (
  router_id uuid NOT NULL,
  account_id uuid NOT NULL,
  usage_date date NOT NULL,
  rx_bytes bigint NOT NULL DEFAULT 0 CHECK (rx_bytes >= 0),
  tx_bytes bigint NOT NULL DEFAULT 0 CHECK (tx_bytes >= 0),
  sample_count bigint NOT NULL DEFAULT 0 CHECK (sample_count >= 0),
  is_partial boolean NOT NULL DEFAULT false,
  is_legacy boolean NOT NULL DEFAULT false,
  last_sample_at timestamptz,
  PRIMARY KEY (router_id, account_id, usage_date),
  FOREIGN KEY (router_id, account_id) REFERENCES vpn_account_policies
    ON DELETE CASCADE ON UPDATE CASCADE
);
CREATE INDEX vpn_account_daily_retention_idx ON vpn_account_daily_usage(usage_date);

-- Only WireGuard has dated traffic before this migration. Sparse snapshots
-- contain a poll delta AND the running lifetime counter. Subtract adjacent
-- lifetimes to include intervening polls, never the imported opening balance.
-- Include the most recent poll after the final retained snapshot.
SET LOCAL TIME ZONE 'UTC';
WITH samples AS (
  SELECT peer_id, captured_at, id,
    -- Snapshots predating lifetime accounting have only router counters.
    CASE WHEN lifetime_rx_bytes > 0 OR rx_bytes = 0 THEN lifetime_rx_bytes END AS lifetime_rx_bytes,
    CASE WHEN lifetime_tx_bytes > 0 OR tx_bytes = 0 THEN lifetime_tx_bytes END AS lifetime_tx_bytes,
    delta_rx_bytes, delta_tx_bytes
  FROM traffic_snapshots
  UNION ALL
  SELECT id, last_counter_observed_at, NULL, lifetime_rx_bytes, lifetime_tx_bytes, 0, 0
  FROM peers p
  WHERE last_counter_observed_at > last_traffic_snapshot_at
    AND EXISTS (SELECT 1 FROM traffic_snapshots s WHERE s.peer_id = p.id AND s.captured_at = p.last_traffic_snapshot_at)
), measured AS (
  SELECT peer_id, captured_at,
    greatest(delta_rx_bytes, lifetime_rx_bytes - lag(lifetime_rx_bytes) OVER w, 0) AS rx,
    greatest(delta_tx_bytes, lifetime_tx_bytes - lag(lifetime_tx_bytes) OVER w, 0) AS tx
  FROM samples
  WINDOW w AS (PARTITION BY peer_id ORDER BY captured_at, id)
), hours AS (
  SELECT peer_id, date_trunc('hour', captured_at) AS bucket, sum(rx) AS rx, sum(tx) AS tx,
    count(*) AS samples, max(captured_at) AS last_sample
  FROM measured GROUP BY peer_id, date_trunc('hour', captured_at)
  UNION ALL
  SELECT peer_id, bucket_start, rx_bytes, tx_bytes, sample_count, NULL
  FROM traffic_usage_aggregates
  WHERE bucket_type = 'hour' AND bucket_start = date_trunc('hour', bucket_start)
), best_hours AS (
  -- The raw retention boundary may split an hour. Use the best available
  -- reading per direction, never sum overlapping hour/day representations.
  SELECT peer_id, bucket, max(rx) AS rx, max(tx) AS tx, max(samples) AS samples, max(last_sample) AS last_sample
  FROM hours GROUP BY peer_id, bucket
), days AS (
  SELECT peer_id, bucket::date AS usage_date, sum(rx) AS rx, sum(tx) AS tx, sum(samples) AS samples,
    max(last_sample) AS last_sample
  FROM best_hours GROUP BY peer_id, bucket::date
  UNION ALL
  SELECT peer_id, bucket_start::date, rx_bytes, tx_bytes, sample_count, NULL
  FROM traffic_usage_aggregates
  WHERE bucket_type = 'day' AND bucket_start = date_trunc('day', bucket_start)
)
INSERT INTO vpn_account_daily_usage
  (router_id, account_id, usage_date, rx_bytes, tx_bytes, sample_count, is_partial, is_legacy, last_sample_at)
SELECT p.router_id, p.id, d.usage_date, max(d.rx), max(d.tx), max(d.samples), true, true, max(d.last_sample)
FROM days d JOIN peers p ON p.id = d.peer_id
GROUP BY p.router_id, p.id, d.usage_date;

-- Existing non-WireGuard subscribers also have an incomplete upgrade day.
-- Leave it unsampled until a real observation arrives.
INSERT INTO vpn_account_daily_usage(router_id, account_id, usage_date, is_partial)
SELECT DISTINCT router_id, request_id, CURRENT_DATE, true FROM vpn_grants
ON CONFLICT DO NOTHING;

-- Keep a gap on its actual day even after the grant is revoked. A day with
-- only a gap has no samples, which is different from a measured zero.
CREATE FUNCTION note_daily_coverage_gap() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  INSERT INTO vpn_account_daily_usage(router_id, account_id, usage_date, is_partial)
  VALUES (NEW.router_id, NEW.request_id, (NEW.stats_gap_at AT TIME ZONE 'UTC')::date, true)
  ON CONFLICT (router_id, account_id, usage_date) DO UPDATE SET is_partial = true;
  RETURN NEW;
END $$;
CREATE TRIGGER vpn_grant_daily_coverage AFTER UPDATE OF stats_gap_at ON vpn_grants
  FOR EACH ROW WHEN (NEW.stats_gap_at IS NOT NULL AND NEW.stats_gap_at IS DISTINCT FROM OLD.stats_gap_at)
  EXECUTE FUNCTION note_daily_coverage_gap();
