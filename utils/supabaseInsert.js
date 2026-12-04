/**
 * Helpers for inserting rows into Supabase tables backed by PostgreSQL BIGSERIAL
 * sequences, including automatic recovery when a sequence lags behind MAX(id)
 * after data migrations/imports.
 */

class DuplicateSlugError extends Error {
    constructor(message = 'An item with this URL slug already exists. Please use a different title or edit the slug.') {
        super(message);
        this.name = 'DuplicateSlugError';
        this.statusCode = 409;
    }
}

function isPrimaryKeyConflict(error, table) {
    if (!error || error.code !== '23505') return false;
    const msg = error.message || '';
    const details = error.details || '';
    return msg.includes(`${table}_pkey`) || /Key \(id\)=\(\d+\) already exists/i.test(details);
}

function isDuplicateSlugError(error, table) {
    if (!error || error.code !== '23505') return false;
    const msg = error.message || '';
    const details = error.details || '';
    return msg.includes(`${table}_slug_key`) || /Key \(slug\)=/i.test(details);
}

/**
 * Inserts a row into a Supabase table and returns `{ id }`.
 * If PostgreSQL raises a primary-key conflict (23505 on `<table>_pkey`) because
 * the BIGSERIAL sequence is behind `MAX(id)`, queries the current max `id` and
 * retries with an explicit `id` up to `maxRetries` times.
 */
async function insertWithSequenceRecovery(supabase, table, payload, maxRetries = 3) {
    const first = await supabase
        .from(table)
        .insert(payload)
        .select('id')
        .single();

    if (!first.error) {
        return first.data;
    }

    if (isDuplicateSlugError(first.error, table)) {
        throw new DuplicateSlugError();
    }

    if (!isPrimaryKeyConflict(first.error, table)) {
        throw first.error;
    }

    // Sequence is out of sync with MAX(id); compute next available id and retry.
    const { data: latest, error: maxErr } = await supabase
        .from(table)
        .select('id')
        .order('id', { ascending: false })
        .limit(1)
        .maybeSingle();

    if (maxErr) throw maxErr;

    let nextId = (Number(latest?.id) || 0) + 1;

    for (let attempt = 0; attempt < maxRetries; attempt++) {
        const retry = await supabase
            .from(table)
            .insert({ ...payload, id: nextId })
            .select('id')
            .single();

        if (!retry.error) {
            return retry.data;
        }

        if (isDuplicateSlugError(retry.error, table)) {
            throw new DuplicateSlugError();
        }

        if (!isPrimaryKeyConflict(retry.error, table)) {
            throw retry.error;
        }

        nextId += 1;
    }

    throw first.error;
}

module.exports = {
    DuplicateSlugError,
    isDuplicateSlugError,
    isPrimaryKeyConflict,
    insertWithSequenceRecovery,
};
