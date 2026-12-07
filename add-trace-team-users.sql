-- =============================================================
-- Template: Create or update an admin user in Supabase
-- Zero credentials or personal emails are stored in repository files.
-- Use seed-admins.js with environment variables:
--   SEED_ADMIN_USERNAME="..." SEED_ADMIN_EMAIL="..." SEED_ADMIN_PASSWORD="..." node seed-admins.js
-- =============================================================

CREATE UNIQUE INDEX IF NOT EXISTS idx_admin_users_email_lower
  ON admin_users (LOWER(email))
  WHERE email IS NOT NULL;
