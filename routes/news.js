const express = require('express');
const router = express.Router();
const { v4: uuidv4 } = require('uuid');
const supabase = require('../db');
const requireAdmin = require('../middleware/requireAdmin');
const upload = require('../middleware/imageUpload');
const { wafInspectBody } = require('../middleware/waf');
const { insertWithSequenceRecovery } = require('../utils/supabaseInsert');
const { parsePositiveBigIntId, sanitizeSafeUrl, validateUploadedFileMagicBytes } = require('../utils/validation');

const BUCKET = 'blog-images';

/**
 * Upload a file buffer to Supabase Storage and return its public URL.
 * Returns an empty string if no file is provided.
 */
async function uploadToStorage(file, folder = 'news') {
    if (!file || !file.buffer) return '';
    const sig = validateUploadedFileMagicBytes(file, 'image');
    if (!sig.valid) {
        const err = new Error(sig.message);
        err.statusCode = 400;
        throw err;
    }
    const path = `${folder}/${uuidv4()}.${sig.ext}`;

    const { error } = await supabase.storage
        .from(BUCKET)
        .upload(path, file.buffer, {
            contentType: file.mimetype,
            upsert: false,
        });

    if (error) throw new Error(`Storage upload failed: ${error.message}`);

    const { data } = supabase.storage.from(BUCKET).getPublicUrl(path);
    return data.publicUrl;
}

/**
 * Delete a file from Supabase Storage given its full public URL.
 * Silently ignores errors (e.g. file already removed).
 */
async function deleteFromStorage(publicUrl) {
    if (!publicUrl || publicUrl.startsWith('data:')) return; // skip base64 / empty
    try {
        const url = new URL(publicUrl);
        // Path after /storage/v1/object/public/<bucket>/
        const parts = url.pathname.split(`/object/public/${BUCKET}/`);
        if (parts.length > 1) {
            await supabase.storage.from(BUCKET).remove([parts[1]]);
        }
    } catch (_) { /* ignore */ }
}

// ─── GET all news ─────────────────────────────────────────────
router.get('/', async (req, res) => {
    try {
        res.set('Cache-Control', 'no-store, no-cache, must-revalidate, proxy-revalidate');
        res.set('Pragma', 'no-cache');
        res.set('Expires', '0');

        const { data, error } = await supabase
            .from('news')
            .select('*')
            .order('created_at', { ascending: false });

        if (error) throw error;

        res.json(data || []);
    } catch (err) {
        console.error('Error fetching news:', err);
        res.status(500).json({ message: 'Internal server error' });
    }
});

// ─── GET single news ──────────────────────────────────────────
router.get('/:id', async (req, res) => {
    const validId = parsePositiveBigIntId(req.params.id);
    if (!validId) {
        return res.status(400).json({ message: 'Invalid id' });
    }

    try {
        res.set('Cache-Control', 'no-store, no-cache, must-revalidate, proxy-revalidate');
        res.set('Pragma', 'no-cache');
        res.set('Expires', '0');

        const { data, error } = await supabase
            .from('news')
            .select('*')
            .eq('id', validId)
            .single();

        if (error) {
            if (error.code === 'PGRST116') return res.status(404).json({ message: 'News article not found' });
            throw error;
        }

        res.json(data);
    } catch (err) {
        console.error('Error fetching news:', err);
        res.status(500).json({ message: 'Internal server error' });
    }
});

// ─── POST create news ─────────────────────────────────────────
router.post('/', requireAdmin, upload.single('image'), wafInspectBody, async (req, res) => {
    try {
        const { title, tag, link, image_url } = req.body;

        if (!title || !String(title).trim()) {
            return res.status(400).json({ error: 'Title is required.' });
        }

        // Upload cover image
        let image = sanitizeSafeUrl(image_url) || '';
        if (req.file) {
            image = await uploadToStorage(req.file, 'news');
        }

        const data = await insertWithSequenceRecovery(supabase, 'news', {
            title: String(title).trim(),
            tag: tag ? String(tag).trim() : null,
            link: sanitizeSafeUrl(link),
            image: image || null
        });

        res.json({ success: true, id: data.id });
    } catch (err) {
        if (err?.statusCode === 400) {
            return res.status(400).json({ error: err.message });
        }
        console.error('Error creating news:', err);
        res.status(500).json({ message: 'Internal server error' });
    }
});

// ─── PUT update news ──────────────────────────────────────────
router.put('/:id', requireAdmin, upload.single('image'), wafInspectBody, async (req, res) => {
    const validId = parsePositiveBigIntId(req.params.id);
    if (!validId) {
        return res.status(400).json({ message: 'Invalid id' });
    }

    try {
        const { title, tag, link, image_url } = req.body;

        if (!title || !String(title).trim()) {
            return res.status(400).json({ error: 'Title is required.' });
        }

        // Fetch existing record
        const { data: existing, error: fetchErr } = await supabase
            .from('news')
            .select('*')
            .eq('id', validId)
            .single();

        if (fetchErr) {
            if (fetchErr.code === 'PGRST116') return res.status(404).json({ message: 'News article not found' });
            throw fetchErr;
        }

        // Handle image
        let image = sanitizeSafeUrl(image_url) || existing.image;
        if (req.file) {
            await deleteFromStorage(existing.image); // remove old image
            image = await uploadToStorage(req.file, 'news');
        }

        const { error } = await supabase
            .from('news')
            .update({
                title: String(title).trim(),
                tag: tag ? String(tag).trim() : null,
                link: sanitizeSafeUrl(link),
                image: image || null
            })
            .eq('id', validId);

        if (error) throw error;

        res.json({ success: true });
    } catch (err) {
        if (err?.statusCode === 400) {
            return res.status(400).json({ error: err.message });
        }
        console.error('Error updating news:', err);
        res.status(500).json({ message: 'Internal server error' });
    }
});

// ─── DELETE news ──────────────────────────────────────────────
router.delete('/:id', requireAdmin, async (req, res) => {
    const validId = parsePositiveBigIntId(req.params.id);
    if (!validId) {
        return res.status(400).json({ message: 'Invalid id' });
    }

    try {
        // Fetch first so we can clean up storage files
        const { data: newsItem } = await supabase
            .from('news')
            .select('image')
            .eq('id', validId)
            .single();

        if (newsItem && newsItem.image) {
            await deleteFromStorage(newsItem.image);
        }

        const { error } = await supabase
            .from('news')
            .delete()
            .eq('id', validId);

        if (error) throw error;

        res.json({ success: true });
    } catch (err) {
        console.error('Error deleting news:', err);
        res.status(500).json({ message: 'Internal server error' });
    }
});

module.exports = router;
