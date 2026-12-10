const express = require('express');
const db = require('./db');
const pool = db.pool || db;
const { requireAuth } = require('./middleware');
const { requireAccess } = require('./access');
const { logAudit } = require('./audit');

const router = express.Router();

router.post('/files', requireAuth, async (req, res) => {
  const { name, content } = req.body;
  if (!name) return res.status(400).json({ error: 'name kavali' });
  try {
    const r = await pool.query(
      'INSERT INTO files (owner_id, name, content) VALUES ($1, $2, $3) RETURNING id, owner_id, name, created_at',
      [req.user.id, name, content || '']
    );
    await logAudit(req.user.id, 'upload', r.rows[0].id, name);
    res.status(201).json(r.rows[0]);
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Server error' });
  }
});

router.get('/files', requireAuth, async (req, res) => {
  try {
    const r = await pool.query(
      'SELECT id, name, created_at FROM files WHERE owner_id = $1 ORDER BY id',
      [req.user.id]
    );
    res.json(r.rows);
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Server error' });
  }
});

router.post('/files/:id/share', requireAuth, async (req, res) => {
  const fileId = Number(req.params.id);
  const { email, permission } = req.body;

  if (!Number.isInteger(fileId)) return res.status(400).json({ error: 'File id sariga ledu' });
  if (!email) return res.status(400).json({ error: 'email kavali' });
  if (!['view', 'download'].includes(permission)) {
    return res.status(400).json({ error: 'permission view leda download ravali' });
  }

  try {
    const f = await pool.query('SELECT owner_id FROM files WHERE id = $1', [fileId]);
    if (f.rows.length === 0) return res.status(404).json({ error: 'File ledu' });
    if (f.rows[0].owner_id !== req.user.id) {
      return res.status(403).json({ error: 'Owner matrame share cheyyagaladu' });
    }

    const u = await pool.query('SELECT id FROM users WHERE email = $1', [email]);
    if (u.rows.length === 0) return res.status(404).json({ error: 'User ledu' });
    const targetId = u.rows[0].id;
    if (targetId === req.user.id) {
      return res.status(400).json({ error: 'Nuvve owner, nee tho share avasaram ledu' });
    }

    const r = await pool.query(
      `INSERT INTO shares (file_id, shared_with, permission)
       VALUES ($1, $2, $3)
       ON CONFLICT (file_id, shared_with)
       DO UPDATE SET permission = EXCLUDED.permission
       RETURNING id, file_id, shared_with, permission`,
      [fileId, targetId, permission]
    );
    await logAudit(req.user.id, 'share', fileId, `${email} (${permission})`);
    res.status(201).json(r.rows[0]);
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Server error' });
  }
});
router.get('/files/:id/view', requireAuth, requireAccess('view'), async (req, res) => {
  await logAudit(req.user.id, 'view', req.file.id, req.file.name);
  res.json({
    id: req.file.id,
    name: req.file.name,
    content: req.file.content,
    yourRole: req.role
  });
});

router.get('/files/:id/download', requireAuth, requireAccess('download'), async (req, res) => {
  await logAudit(req.user.id, 'download', req.file.id, req.file.name);
  const safeName = req.file.name.replace(/[^w.-]/g, '_');
  res.setHeader('Content-Disposition', `attachment; filename="${safeName}.txt"`);
  res.type('text/plain').send(req.file.content || '');
});

router.delete('/files/:id/share/:userId', requireAuth, async (req, res) => {
  const fileId = Number(req.params.id);
  const targetId = Number(req.params.userId);
  if (!Number.isInteger(fileId) || !Number.isInteger(targetId)) {
    return res.status(400).json({ error: 'Id sariga ledu' });
  }
  try {
    const f = await pool.query('SELECT owner_id FROM files WHERE id = $1', [fileId]);
    if (f.rows.length === 0) return res.status(404).json({ error: 'File ledu' });
    if (f.rows[0].owner_id !== req.user.id) {
      return res.status(403).json({ error: 'Owner matrame revoke cheyyagaladu' });
    }
    const r = await pool.query(
      'DELETE FROM shares WHERE file_id = $1 AND shared_with = $2 RETURNING id',
      [fileId, targetId]
    );
    if (r.rows.length === 0) return res.status(404).json({ error: 'Share ledu' });
    await logAudit(req.user.id, 'revoke', fileId, `user ${targetId}`);
    res.json({ message: 'Access revoked' });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Server error' });
  }
});
module.exports = router;