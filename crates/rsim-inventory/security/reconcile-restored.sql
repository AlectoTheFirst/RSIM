-- Run through psql in a new connection under the reservation's original
-- service login. Supply the verified import tuple and the approval deadline.
-- Only outstanding reservations from earlier epochs can be closed here.
\set ON_ERROR_STOP on
BEGIN ISOLATION LEVEL READ COMMITTED;
SET LOCAL search_path = pg_catalog;
SET LOCAL lock_timeout = '2s';
SET LOCAL statement_timeout = '20s';

-- \gset requires exactly one row. A stale record aborts the script and
-- disconnecting rolls back the batch. No role switch or table grants.
SELECT encode(i.installation_id, 'hex') AS confirmed_site
FROM public.verify_authority(decode(:'site', 'hex')) i
WHERE session_user = current_user AND session_user = :'service'
  AND i.primary_id = decode(:'primary', 'hex')
  AND i.recovery_epoch = :'epoch'::bigint AND i.recovery_epoch > 1
  AND i.publication_digest = decode(:'publication', 'hex')
  AND i.authorization_digest = decode(:'authorization', 'hex')
  AND i.lifecycle = 'recovery' AND i.enrollment_closed
  AND clock_timestamp() < to_timestamp(:'expires'::bigint)
\gset

WITH batch AS MATERIALIZED (
    SELECT * FROM public.pending_audit(decode(:'confirmed_site', 'hex'), NULL, 256)
), eligible AS MATERIALIZED (
    SELECT * FROM batch WHERE NOT EXISTS (
        SELECT FROM batch WHERE epoch >= :'epoch'::bigint OR remaining NOT BETWEEN 1 AND 64
    )
)
SELECT encode(operation_id, 'hex') AS operation, epoch, remaining, has_intent,
       public.reconcile_incomplete(decode(:'confirmed_site', 'hex'), operation_id,
                                   uuid_send(gen_random_uuid()), remaining) AS unknown_position
FROM eligible ORDER BY operation_id;

-- Refuse an inconsistent epoch even if no work was returned. Recheck the
-- full approved cut before commit. No business action is ever submitted.
SELECT count(*) AS pending_in_next_batch
FROM public.pending_audit(decode(:'confirmed_site', 'hex'), NULL, 256)
HAVING coalesce(bool_and(epoch < :'epoch'::bigint AND remaining BETWEEN 1 AND 64), true)
\gset

SELECT :'pending_in_next_batch'::int AS pending_in_next_batch
FROM public.verify_authority(decode(:'confirmed_site', 'hex')) i
WHERE i.primary_id = decode(:'primary', 'hex')
  AND i.recovery_epoch = :'epoch'::bigint
  AND i.publication_digest = decode(:'publication', 'hex')
  AND i.authorization_digest = decode(:'authorization', 'hex')
  AND i.lifecycle = 'recovery' AND i.enrollment_closed
  AND clock_timestamp() < to_timestamp(:'expires'::bigint)
\gset
COMMIT;
\echo remaining :pending_in_next_batch
