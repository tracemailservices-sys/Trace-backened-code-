-- =============================================================
-- Resync PostgreSQL BIGSERIAL sequences in Supabase
-- Run this once in Supabase Dashboard -> SQL Editor -> New query
-- Fixes: duplicate key value violates unique constraint "blogs_pkey" / "events_pkey"
-- =============================================================

DO $$
DECLARE
  tbl text;
  seq text;
  max_id bigint;
BEGIN
  FOREACH tbl IN ARRAY ARRAY[
    'blogs',
    'events',
    'news',
    'admin_users',
    'contact_submissions',
    'career_applications',
    'cert_users'
  ]
  LOOP
    IF to_regclass(format('public.%I', tbl)) IS NOT NULL THEN
      seq := pg_get_serial_sequence(format('public.%I', tbl), 'id');
      IF seq IS NOT NULL THEN
        EXECUTE format('SELECT COALESCE(MAX(id), 0) FROM public.%I', tbl) INTO max_id;
        PERFORM setval(seq, max_id + 1, false);
        RAISE NOTICE 'Synced sequence % for table % to next id = %', seq, tbl, max_id + 1;
      END IF;
    END IF;
  END LOOP;
END $$;
