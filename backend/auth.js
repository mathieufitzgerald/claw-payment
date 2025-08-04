import jwt from 'jsonwebtoken';
import crypto from 'crypto';
const { JWT_SECRET = 'AXooloh6' } = process.env;

export const issueAccess = uid =>
  jwt.sign({ uid }, JWT_SECRET, { expiresIn: '15m' });

export const issueRefresh = () => crypto.randomUUID();

export function auth(req, res, next) {
  const hdr = req.headers.authorization || '';
  const token = hdr.replace('Bearer ', '');
  try {
    const { uid } = jwt.verify(token, JWT_SECRET);
    req.userId = uid;
    return next();
  } catch { return res.sendStatus(401); }
}
