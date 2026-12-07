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

const BUCKET = 'blog-images';

/**
 * Upload a file buffer to Supabase Storage and return its public URL.
 * Returns an empty string if no file is provided.
 */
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

// ─── GET all blogs ────────────────────────────────────────────
router.get('/', async (req, res) => {
    try {
        res.set('Cache-Control', 'no-store, no-cache, must-revalidate, proxy-revalidate');
        res.set('Pragma', 'no-cache');
        res.set('Expires', '0');

        const { data, error } = await supabase
            .from('blogs')
            .select('*')
            .order('created_at', { ascending: false });

        if (error) throw error;

        // Normalise gallery_images — Supabase returns JSONB already parsed
        const blogs = (data || []).map(b => ({
            ...b,
            gallery_images: Array.isArray(b.gallery_images) ? b.gallery_images : [],
        }));

        res.json(blogs);
    } catch (err) {
        console.error('Error fetching blogs:', err);
        res.status(500).json({ message: 'Internal server error' });
    }
});

// ─── GET single blog ──────────────────────────────────────────
router.get('/:id', async (req, res) => {
    try {
        res.set('Cache-Control', 'no-store, no-cache, must-revalidate, proxy-revalidate');
        res.set('Pragma', 'no-cache');
        res.set('Expires', '0');

        const { id } = req.params;
        const numericId = parsePositiveBigIntId(id);
        let query = supabase.from('blogs').select('*');

        if (numericId) {
            query = query.or(`id.eq.${numericId},slug.eq.${id}`);
        } else {
            query = query.eq('slug', id);
        }

        const { data, error } = await query.single();

        if (error) {
            if (error.code === 'PGRST116') return res.status(404).json({ message: 'Blog not found' });
            throw error;
        }

        res.json({
            ...data,
            gallery_images: Array.isArray(data.gallery_images) ? data.gallery_images : [],
        });
    } catch (err) {
        console.error('Error fetching blog:', err);
        res.status(500).json({ message: 'Internal server error' });
    }
});

// ─── POST create blog ─────────────────────────────────────────
router.post('/', requireAdmin, upload.fields([{ name: 'image1', maxCount: 1 }, { name: 'gallery', maxCount: 6 }]), wafInspectBody, async (req, res) => {
    try {
        const {
            title, slug, content, author,
            image1_url, hero_image_link, existing_gallery,
            meta_title, meta_description, meta_keywords,
        } = req.body;

        if (!title || !content) {
            return res.status(400).json({ error: 'Title and content are required.' });
        }

        const safeContent = sanitizeHtml(content);
        const safeImage1Url = sanitizeSafeUrl(image1_url);
        const safeHeroLink = sanitizeSafeUrl(hero_image_link);

        // Upload cover image
        let image1 = safeImage1Url || '';
        if (req.files?.['image1']?.[0]) {
            image1 = await uploadToStorage(req.files['image1'][0], 'covers');
        }

        // Upload gallery images
        let gallery_images = [];
        if (req.files?.['gallery']?.length) {
            gallery_images = await Promise.all(
                req.files['gallery'].map(f => uploadToStorage(f, 'gallery'))
            );
        } else if (existing_gallery) {
            try { gallery_images = JSON.parse(existing_gallery); } catch (_) {}
        }

        const finalSlug = slug?.trim() || null;

        const data = await insertWithSequenceRecovery(supabase, 'blogs', {
            title: String(title).trim(),
            slug: finalSlug,
            content: safeContent,
            image1,
            image1_url: safeImage1Url,
            hero_image_link: safeHeroLink,
            gallery_images,
            author: author || null,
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
        console.error('Error creating blog:', err);
        res.status(500).json({ message: 'Internal server error' });
    }
});

// ─── PUT update blog ──────────────────────────────────────────
router.put('/:id', requireAdmin, upload.fields([{ name: 'image1', maxCount: 1 }, { name: 'gallery', maxCount: 6 }]), wafInspectBody, async (req, res) => {
    const validId = parsePositiveBigIntId(req.params.id);
    if (!validId) {
        return res.status(400).json({ message: 'Invalid id' });
    }

    try {
        const {
            title, slug, content, author,
            image1_url, hero_image_link, existing_gallery,
            meta_title, meta_description, meta_keywords,
        } = req.body;

        // Fetch existing record
        const { data: existing, error: fetchErr } = await supabase
            .from('blogs')
            .select('*')
            .eq('id', validId)
            .single();

        if (fetchErr) {
            if (fetchErr.code === 'PGRST116') return res.status(404).json({ message: 'Blog not found' });
            throw fetchErr;
        }

        const safeContent = content !== undefined ? sanitizeHtml(content) : existing.content;
        const safeImage1Url = sanitizeSafeUrl(image1_url);
        const safeHeroLink = sanitizeSafeUrl(hero_image_link);

        // Handle cover image
        let image1 = safeImage1Url || existing.image1;
        if (req.files?.['image1']?.[0]) {
            await deleteFromStorage(existing.image1); // remove old cover from storage
            image1 = await uploadToStorage(req.files['image1'][0], 'covers');
        }

        // Handle gallery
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
            .from('blogs')
            .update({
                title: title !== undefined ? String(title).trim() : existing.title,
                slug: finalSlug,
                content: safeContent,
                image1,
                image1_url: safeImage1Url,
                hero_image_link: safeHeroLink,
                gallery_images,
                author: author || null,
                meta_title: meta_title || null,
                meta_description: meta_description || null,
                meta_keywords: meta_keywords || null,
            })
            .eq('id', validId);

        if (error) {
            if (isDuplicateSlugError(error, 'blogs')) {
                return res.status(409).json({ error: 'A blog with this URL slug already exists. Please use a different title or edit the slug.' });
            }
            throw error;
        }

        res.json({ success: true });
    } catch (err) {
        if (err?.statusCode === 400) {
            return res.status(400).json({ error: err.message });
        }
        console.error('Error updating blog:', err);
        res.status(500).json({ message: 'Internal server error' });
    }
});

// ─── DELETE blog ──────────────────────────────────────────────
router.delete('/:id', requireAdmin, async (req, res) => {
    const validId = parsePositiveBigIntId(req.params.id);
    if (!validId) {
        return res.status(400).json({ message: 'Invalid id' });
    }

    try {
        // Fetch first so we can clean up storage files
        const { data: blog } = await supabase
            .from('blogs')
            .select('image1, gallery_images')
            .eq('id', validId)
            .single();

        if (blog) {
            await deleteFromStorage(blog.image1);
            const gallery = Array.isArray(blog.gallery_images) ? blog.gallery_images : [];
            await Promise.all(gallery.map(url => deleteFromStorage(url)));
        }

        const { error } = await supabase
            .from('blogs')
            .delete()
            .eq('id', validId);

        if (error) throw error;

        res.json({ success: true });
    } catch (err) {
        console.error('Error deleting blog:', err);
        res.status(500).json({ message: 'Internal server error' });
    }
});

module.exports = router;
