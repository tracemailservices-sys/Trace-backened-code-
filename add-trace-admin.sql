-- =============================================================
-- Template SQL Query to Create or Update an Admin User
-- Generate a hash locally:
--   node -e "const b=require('bcryptjs');console.log(b.hashSync('YOUR_STRONG_PASSWORD',12))"
-- Run this in the Supabase SQL Editor:
-- https://app.supabase.com → your project → SQL Editor
-- =============================================================

INSERT INTO admin_users (username, password)
VALUES (
  'YOUR_ADMIN_USERNAME',
  'REPLACE_WITH_BCRYPT_HASH'
)
ON CONFLICT (username)
DO UPDATE SET password = EXCLUDED.password;
