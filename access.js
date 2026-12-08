const db = require('./db');
const pool = db.pool || db;

function requireAccess(action) {
  return async (req, res, next) => {
    const fileId = Number(req.params.id);
    if (!Number.isInteger(fileId)) return res.status(400).json({ error: 'File id sariga ledu' });

    try {
      const f = await pool.query(
        'SELECT id, owner_id, name, content FROM files WHERE id = $1',
        [fileId]
      );
      if (f.rows.length === 0) return res.status(404).json({ error: 'File ledu' });
      const file = f.rows[0];

      if (file.owner_id === req.user.id) {
        req.file = file;
        req.role = 'owner';
        return next();
      }

      const s = await pool.query(
        'SELECT permission FROM shares WHERE file_id = $1 AND shared_with = $2',
        [fileId, req.user.id]
      );
      if (s.rows.length === 0) return res.status(403).json({ error: 'Access ledu' });

      const perm = s.rows[0].permission;
      const allowed = perm === 'download' ? ['view', 'download'] : ['view'];
      if (!allowed.includes(action)) {
        return res.status(403).json({ error: 'Ee permission ledu' });
      }

      req.file = file;
      req.role = perm;
      next();
    } catch (e) {
      console.error(e);
      res.status(500).json({ error: 'Server error' });
    }
  };
}

module.exports = { requireAccess };