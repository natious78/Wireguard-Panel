-- A full account temporarily prevents idle PPP logins. Its credentials
-- remain provisioned. Quota, expiry and manual disables remain independent.
ALTER TABLE vpn_grants ADD COLUMN connection_held boolean NOT NULL DEFAULT false;
