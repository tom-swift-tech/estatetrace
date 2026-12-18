-- Review fixes (2026-12-18): L4 (one activated revision per pack) and L8 (latest_resources by subscription).
-- L4: keep only the newest activated revision per pack before adding the constraint.
-- "Newest" is the highest rowid. policy_packs is an ordinary rowid table (007 rebuilt it with a
-- composite PRIMARY KEY, not WITHOUT ROWID) and rows are only inserted, so rowid order is insertion
-- order. created_at is not used: it is a text timestamp and two saves in one second tie.
UPDATE policy_packs SET activated = 0
 WHERE activated = 1 AND rowid NOT IN (
   SELECT MAX(rowid) FROM policy_packs WHERE activated = 1 GROUP BY id);
CREATE UNIQUE INDEX IF NOT EXISTS ux_policy_packs_one_active ON policy_packs(id) WHERE activated = 1;
-- L8: latest_resources is a table (001_init.sql), keyed by resource_id; per-subscription reads need this index.
CREATE INDEX IF NOT EXISTS ix_latest_resources_subscription ON latest_resources(subscription_id);
