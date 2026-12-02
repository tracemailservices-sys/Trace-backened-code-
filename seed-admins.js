/**
 * seed-admins.js
 * Creates or updates an admin account in Supabase using env credentials.
 *
 * Usage:
 *   SEED_ADMIN_USERNAME=your_admin SEED_ADMIN_PASSWORD="StrongPassword!" node seed-admins.js
 */

const { createClient } = require('@supabase/supabase-js');
const bcrypt = require('bcryptjs');
const dotenv = require('dotenv');
dotenv.config({ quiet: true });

const username = (process.env.SEED_ADMIN_USERNAME || '').trim();
const password = process.env.SEED_ADMIN_PASSWORD || '';

if (!username || !password) {
    console.error('❌ Set SEED_ADMIN_USERNAME and SEED_ADMIN_PASSWORD before running seed-admins.js');
    process.exit(1);
}

const supabase = createClient(
    process.env.SUPABASE_URL,
    process.env.SUPABASE_SERVICE_ROLE_KEY
);

async function seed() {
    const hashed = await bcrypt.hash(password, 12);
    const { error } = await supabase
        .from('admin_users')
        .upsert({ username, password: hashed }, { onConflict: 'username' });

    if (error) {
        console.error(`❌ Failed to seed ${username}:`, error.message);
        process.exit(1);
    }
    console.log(`✅ Seeded admin account: ${username}`);
}

seed();
