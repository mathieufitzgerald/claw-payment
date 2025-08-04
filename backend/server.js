import 'dotenv/config';
import fs from 'fs';
import https from 'https';
import http from 'http';
import express from 'express';
import bcrypt from 'bcrypt';
import cors from 'cors';
import helmet from 'helmet';
import Database from 'better-sqlite3';
import { RateLimiterMemory } from 'rate-limiter-flexible';
import { WebSocketServer } from 'ws';
import { auth, issueAccess, issueRefresh } from './auth.js';

const {
  SSL_CERT = '/etc/letsencrypt/live/your.domain/fullchain.pem',
  SSL_KEY  = '/etc/letsencrypt/live/your.domain/privkey.pem',
  PORT_HTTP = 80,
  PORT_HTTPS = 443
} = process.env;

/* -------- DB -------- */
const db = new Database('arcade.db');
const q = {
  addUser: db.prepare('INSERT INTO users (email,password_hash,refresh_token) VALUES (?,?,?)'),
  byEmail: db.prepare('SELECT * FROM users WHERE email = ?'),
  byId   : db.prepare('SELECT * FROM users WHERE id = ?'),
  saveCredits : db.prepare('UPDATE users SET credits = ? WHERE id = ?'),
  saveRefresh : db.prepare('UPDATE users SET refresh_token = ? WHERE id = ?')
};

/* -------- Express app -------- */
const app = express();
app.use(helmet());
app.use(express.json());
app.use(cors({ origin: true, credentials: true }));   // iOS uses fetch
const limiter = new RateLimiterMemory({ points: 6, duration: 60 });
app.use(async (req, res, next) => { try { await limiter.consume(req.ip); next(); }
  catch { res.status(429).json({ error:'Too Many Requests' }); }});

/* ---- Auth endpoints ---- */
app.post('/signup', async (req, res) => {
  const { email, password } = req.body;
  const hash = await bcrypt.hash(password, 12);
  const refresh = issueRefresh();
  try {
    const { lastInsertRowid: id } = q.addUser.run(email, hash, refresh);
    res
      .cookie('refresh', refresh, { httpOnly:true, secure:true, sameSite:'strict', maxAge:6048e5 })
      .json({ access: issueAccess(id) });
  } catch { res.status(400).json({ error:'User exists' }); }
});

app.post('/login', async (req, res) => {
  const { email, password } = req.body;
  const u = q.byEmail.get(email);
  if (!u || !(await bcrypt.compare(password, u.password_hash)))
    return res.sendStatus(401);
  const refresh = issueRefresh();
  q.saveRefresh.run(refresh, u.id);
  res
    .cookie('refresh', refresh, { httpOnly:true, secure:true, sameSite:'strict', maxAge:6048e5 })
    .json({ access: issueAccess(u.id) });
});

app.post('/refresh', (req, res) => {
  const refresh = req.cookies?.refresh;
  if (!refresh) return res.sendStatus(401);
  const u = db.prepare('SELECT id FROM users WHERE refresh_token = ?').get(refresh);
  if (!u) return res.sendStatus(401);
  const newRefresh = issueRefresh();
  q.saveRefresh.run(newRefresh, u.id);
  res
    .cookie('refresh', newRefresh, { httpOnly:true, secure:true, sameSite:'strict', maxAge:6048e5 })
    .json({ access: issueAccess(u.id) });
});

/* ---- Business endpoints ---- */
app.get('/balance', auth, (req, res)=>{
  res.json({ credits: q.byId.get(req.userId).credits });
});
app.post('/balance/top-up', auth, (req,res)=>{
  const amt = +req.body.amount||0;
  const u = q.byId.get(req.userId);
  q.saveCredits.run(u.credits+amt, req.userId);
  res.json({ credits:u.credits+amt });
});
app.post('/credit', auth, (req,res)=>{
  const { machine_id, credits } = req.body;
  const u = q.byId.get(req.userId);
  if (u.credits < credits) return res.status(400).json({ error:'Insufficient' });
  const client = machines.get(machine_id);
  if (!client) return res.status(404).json({ error:'Machine offline' });
  q.saveCredits.run(u.credits-credits, req.userId);
  client.send(JSON.stringify({ credits }));
  res.json({ ok:true });
});

/* -------- WebSocket for Arduinos -------- */
const wss = new WebSocketServer({ noServer:true });
const machines = new Map();

wss.on('connection', ws => {
  ws.once('message', msg => {
    let id; try { id = JSON.parse(msg).machine_id; } catch { return ws.close(); }
    machines.set(id, ws);
    ws.on('close', ()=>machines.delete(id));
  });
});

/* -------- HTTPS / HTTP servers -------- */
const httpsSrv = https.createServer({
  cert: fs.readFileSync(SSL_CERT), key: fs.readFileSync(SSL_KEY)
}, app);

httpsSrv.on('upgrade', (req,sock,head)=>wss.handleUpgrade(req,sock,head,ws=>wss.emit('connection',ws,req)));
httpsSrv.listen(PORT_HTTPS, ()=>console.log('🔒 HTTPS on',PORT_HTTPS));

/* 80 → 443 redirect */
http.createServer((req,res)=>{
  res.writeHead(301,{ Location: 'https://'+req.headers.host+req.url });
  res.end();
}).listen(PORT_HTTP);
