const pool = require('./db');

async function logAudit(userId, action, fileId, details) {
  try {
    await pool.query(
      'INSERT INTO audit_logs (user_id, action, file_id, details) VALUES ($1,$2,$3,$4)',
      [userId || null, action, fileId || null, details || null]
    );
  } catch (e) {
    console.error('Audit log failed:', e.message);
  }
}

module.exports = { logAudit };