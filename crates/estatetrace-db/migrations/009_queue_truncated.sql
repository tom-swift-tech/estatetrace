-- ServiceNow queue refreshes record whether a page cap truncated the lists (review R2).
ALTER TABLE sn_queue_meta ADD COLUMN truncated INTEGER NOT NULL DEFAULT 0;
