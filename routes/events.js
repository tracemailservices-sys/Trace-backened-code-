const express = require('express');
const router = express.Router();
const { v4: uuidv4 } = require('uuid');
const supabase = require('../db');
const requireAdmin = require('../middleware/requireAdmin');
const upload = require('../middleware/imageUpload');
const { wafInspectBody } = require('../middleware/waf');
const {
    DuplicateSlugError,
    isDuplicateSlugError,
    insertWithSequenceRecovery,
} = require('../utils/supabaseInsert');
const { sanitizeHtml, sanitizeSafeUrl, parsePositiveBigIntId, validateUploadedFileMagicBytes } = require('../utils/validation');

const BUCKET = 'event-images';

async function uploadToStorage(file, folder = 'covers') {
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

async function deleteFromStorage(publicUrl) {
    if (!publicUrl || publicUrl.startsWith('data:')) return;
    try {
        const url = new URL(publicUrl);
        const parts = url.pathname.split(`/object/public/${BUCKET}/`);
        if (parts.length > 1) {
            await supabase.storage.from(BUCKET).remove([parts[1]]);
        }
    } catch (_) { /* ignore */ }
}

// ─── GET all events ───────────────────────────────────────────
router.get('/', async (req, res) => {
    try {
        const { data, error } = await supabase
            .from('events')
            .select('*')
            .order('created_at', { ascending: false });

        if (error) throw error;

        const events = (data || []).map(e => ({
            ...e,
            gallery_images: Array.isArray(e.gallery_images) ? e.gallery_images : [],
        }));

        res.json(events);
    } catch (err) {
        console.error('Error fetching events:', err);
        res.status(500).json({ message: 'Internal server error' });
    }
});

// ─── GET single event ─────────────────────────────────────────
router.get('/:id', async (req, res) => {
    try {
        const { id } = req.params;
        const numericId = parsePositiveBigIntId(id);
        let query = supabase.from('events').select('*');

        if (numericId) {
            query = query.or(`id.eq.${numericId},slug.eq.${id}`);
        } else {
            query = query.eq('slug', id);
        }

        const { data, error } = await query.single();

        if (error) {
            if (error.code === 'PGRST116') return res.status(404).json({ message: 'Event not found' });
            throw error;
        }

        res.json({
            ...data,
            gallery_images: Array.isArray(data.gallery_images) ? data.gallery_images : [],
        });
    } catch (err) {
        console.error('Error fetching event:', err);
        res.status(500).json({ message: 'Internal server error' });
    }
});

// ─── POST create event ────────────────────────────────────────
router.post('/', requireAdmin, upload.fields([{ name: 'image', maxCount: 1 }, { name: 'gallery', maxCount: 6 }]), wafInspectBody, async (req, res) => {
    try {
        const {
            title, slug, description,
            event_date, date,
            location, location_url,
            image_path, existing_gallery,
            meta_title, meta_description, meta_keywords,
        } = req.body;

        if (!title || !String(title).trim()) return res.status(400).json({ error: 'Title is required.' });

        const safeDescription = sanitizeHtml(description || '');
        const safeImagePath = sanitizeSafeUrl(image_path);
        const safeLocationUrl = sanitizeSafeUrl(location_url);

        let image = safeImagePath || '';
        if (req.files?.['image']?.[0]) {
            image = await uploadToStorage(req.files['image'][0], 'covers');
        }

        let gallery_images = [];
        if (req.files?.['gallery']?.length) {
            gallery_images = await Promise.all(
                req.files['gallery'].map(f => uploadToStorage(f, 'gallery'))
            );
        } else if (existing_gallery) {
            try { gallery_images = JSON.parse(existing_gallery); } catch (_) {}
        }

        const finalSlug = slug?.trim() || null;

        const data = await insertWithSequenceRecovery(supabase, 'events', {
            title: String(title).trim(),
            slug: finalSlug,
            description: safeDescription,
            event_date: event_date || date || null,
            location: location || null,
            location_url: safeLocationUrl,
            image,
            image_path: safeImagePath,
            gallery_images,
            meta_title: meta_title || null,
            meta_description: meta_description || null,
            meta_keywords: meta_keywords || null,
        });

        res.json({ success: true, id: data.id });
    } catch (err) {
        if (err instanceof DuplicateSlugError) {
            return res.status(409).json({ error: err.message });
        }
        if (err?.statusCode === 400) {
            return res.status(400).json({ error: err.message });
        }
        console.error('Error creating event:', err);
        res.status(500).json({ message: 'Internal server error' });
    }
});

// ─── PUT update event ─────────────────────────────────────────
router.put('/:id', requireAdmin, upload.fields([{ name: 'image', maxCount: 1 }, { name: 'gallery', maxCount: 6 }]), wafInspectBody, async (req, res) => {
    const validId = parsePositiveBigIntId(req.params.id);
    if (!validId) {
        return res.status(400).json({ message: 'Invalid id' });
    }

    try {
        const {
            title, slug, description,
            event_date, date,
            location, location_url,
            image_path, existing_gallery,
            meta_title, meta_description, meta_keywords,
        } = req.body;

        const { data: existing, error: fetchErr } = await supabase
            .from('events')
            .select('*')
            .eq('id', validId)
            .single();

        if (fetchErr) {
            if (fetchErr.code === 'PGRST116') return res.status(404).json({ message: 'Event not found' });
            throw fetchErr;
        }

        const safeDescription = description !== undefined ? sanitizeHtml(description) : existing.description;
        const safeImagePath = sanitizeSafeUrl(image_path);
        const safeLocationUrl = sanitizeSafeUrl(location_url);

        let image = safeImagePath || existing.image;
        if (req.files?.['image']?.[0]) {
            await deleteFromStorage(existing.image);
            image = await uploadToStorage(req.files['image'][0], 'covers');
        }

        let gallery_images = Array.isArray(existing.gallery_images) ? existing.gallery_images : [];
        if (existing_gallery) { try { gallery_images = JSON.parse(existing_gallery); } catch (_) {} }
        if (req.files?.['gallery']?.length) {
            const newImages = await Promise.all(
                req.files['gallery'].map(f => uploadToStorage(f, 'gallery'))
            );
            gallery_images = [...gallery_images, ...newImages];
        }

        const finalSlug = slug?.trim() || existing.slug || null;

        const { error } = await supabase
            .from('events')
            .update({
                title: title !== undefined ? String(title).trim() : existing.title,
                slug: finalSlug,
                description: safeDescription,
                event_date: event_date || date || null,
                location: location || null,
                location_url: safeLocationUrl,
                image,
                image_path: safeImagePath,
                gallery_images,
                meta_title: meta_title || null,
                meta_description: meta_description || null,
                meta_keywords: meta_keywords || null,
            })
            .eq('id', validId);

        if (error) {
            if (isDuplicateSlugError(error, 'events')) {
                return res.status(409).json({ error: 'An event with this URL slug already exists. Please use a different title or edit the slug.' });
            }
            throw error;
        }

        res.json({ success: true });
    } catch (err) {
        if (err?.statusCode === 400) {
            return res.status(400).json({ error: err.message });
        }
        console.error('Error updating event:', err);
        res.status(500).json({ message: 'Internal server error' });
    }
});

// ─── DELETE event ─────────────────────────────────────────────
router.delete('/:id', requireAdmin, async (req, res) => {
    const validId = parsePositiveBigIntId(req.params.id);
    if (!validId) {
        return res.status(400).json({ message: 'Invalid id' });
    }

    try {
        const { data: event } = await supabase
            .from('events')
            .select('image, gallery_images')
            .eq('id', validId)
            .single();

        if (event) {
            await deleteFromStorage(event.image);
            const gallery = Array.isArray(event.gallery_images) ? event.gallery_images : [];
            await Promise.all(gallery.map(url => deleteFromStorage(url)));
        }

        const { error } = await supabase
            .from('events')
            .delete()
            .eq('id', validId);

        if (error) throw error;

        res.json({ success: true });
    } catch (err) {
        console.error('Error deleting event:', err);
        res.status(500).json({ message: 'Internal server error' });
    }
});

module.exports = router;
