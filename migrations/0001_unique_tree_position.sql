-- Each log position may hold exactly one entry.
--
-- Concurrent appends used to be able to give two entries the same
-- tree_position. With this index, the second writer's batch fails and is
-- retried at the next position (see src/services/audit-service.ts).
--
-- Building the index FAILS if duplicates already exist, so this migration
-- cannot silently paper over a corrupted log. To check beforehand:
--
--   SELECT tree_position, COUNT(*) FROM verification_log
--   GROUP BY tree_position HAVING COUNT(*) > 1;
--
-- (The production log was audited on 2026-11-28 and has none.)

CREATE UNIQUE INDEX IF NOT EXISTS idx_log_tree_position_unique
  ON verification_log(tree_position);
