/**
 * seed-admins.js
 * Creates or updates an administrator account in Supabase using environment variables only.
 * Zero usernames, emails, passwords, or default passwords are stored in code.
 *
 * Usage:
 *   SEED_ADMIN_USERNAME="your_user" SEED_ADMIN_EMAIL="user@domain" SEED_ADMIN_PASSWORD="StrongPassword!" node seed-admins.js
 * Optional:
 *   SEED_ADMIN_ROLE=super_admin|admin|editor (defaults to super_admin)
 *   SEED_MUST_CHANGE_PASSWORD=true|false (defaults to true)
 */

const { createClient } = require('@supabase/supabase-js');
const bcrypt = require('bcryptjs');
const dotenv = require('dotenv');
dotenv.config({ quiet: true });

const username = (process.env.SEED_ADMIN_USERNAME || '').trim();
const password = process.env.SEED_ADMIN_PASSWORD || '';
const email = (process.env.SEED_ADMIN_EMAIL || '').trim().toLowerCase() || null;
const role = ['super_admin', 'admin', 'editor'].includes(String(process.env.SEED_ADMIN_ROLE || '').trim().toLowerCase())
    ? String(process.env.SEED_ADMIN_ROLE).trim().toLowerCase()
    : 'super_admin';
const mustChangePassword = process.env.SEED_MUST_CHANGE_PASSWORD !== 'false';

if (!username || !password) {
    console.error('❌ Set SEED_ADMIN_USERNAME and SEED_ADMIN_PASSWORD (and optional SEED_ADMIN_EMAIL) in environment.');
    process.exit(1);
}

if (!process.env.SUPABASE_URL || !process.env.SUPABASE_SERVICE_ROLE_KEY) {
    console.error('❌ Missing SUPABASE_URL or SUPABASE_SERVICE_ROLE_KEY in environment');
    process.exit(1);
}

const supabase = createClient(
    process.env.SUPABASE_URL,
    process.env.SUPABASE_SERVICE_ROLE_KEY
);

async function seedSingle() {
    const hashed = await bcrypt.hash(password, 12);
    const payload = {
        username,
        password: hashed,
        is_active: true,
        mfa_enabled: Boolean(email),
        mfa_type: email ? 'email' : 'totp',
        role,
        must_change_password: mustChangePassword,
        failed_attempts: 0,
        locked_until: null,
    };
    if (email) payload.email = email;

    const { error } = await supabase
        .from('admin_users')
        .upsert(payload, { onConflict: 'username' });

    if (error) {
        console.error('❌ Failed to seed admin account:', error.message);
        process.exit(1);
    }
    console.log('✅ Seeded admin account in Supabase.');
}

seedSingle();
