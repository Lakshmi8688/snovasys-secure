const jwt = require('jsonwebtoken');

function requireAuth(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : null;
  if (!token) return res.status(401).json({ error: 'Token ledu' });

  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    const id = decoded.id ?? decoded.userId ?? decoded.sub;
    if (!id) return res.status(401).json({ error: 'Token lo user id ledu' });
    req.user = { id: Number(id) };
    next();
  } catch (e) {
    return res.status(401).json({ error: 'Token invalid' });
  }
}

module.exports = { requireAuth };