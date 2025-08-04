import 'dotenv/config';
import fs from 'fs';
import http from 'http';
import express from 'express';
import bcrypt from 'bcrypt';
import cors from 'cors';
import helmet from 'helmet';
import cookieParser from 'cookie-parser';
import Database from 'better-sqlite3';
import { RateLimiterMemory } from 'rate-limiter-flexible';
import { WebSocketServer } from 'ws';
import { auth, issueAccess, issueRefresh } from './auth.js';

/* ---------- config ---------- */
const PORT = process.env.PORT || 3000;

const MACHINES = {
  machine_01: { name: 'Darts',    price: 10, relay: false },
  machine_02: { name: 'MatClaw',  price: 5, relay: true }
};

/* ---------- database ---------- */
const db = new Database('arcade.db');
const q = {
  addUser    : db.prepare('INSERT INTO users (email,password_hash,refresh_token) VALUES (?,?,?)'),
  byEmail    : db.prepare('SELECT * FROM users WHERE email = ?'),
  byId       : db.prepare('SELECT * FROM users WHERE id    = ?'),
  saveCredits: db.prepare('UPDATE users SET credits       = ? WHERE id = ?'),
  saveRefresh: db.prepare('UPDATE users SET refresh_token = ? WHERE id = ?')
};

/* ---------- Express ---------- */
const app = express();
app.use(helmet());
app.use(express.json());
app.use(cookieParser());
app.use(cors({ origin:true, credentials:true }));

/* simple anti-spam */
const limiter = new RateLimiterMemory({ points: 6, duration: 60 });
app.use(async (req,res,next)=>{ try{ await limiter.consume(req.ip); next(); }
  catch{ res.status(429).json({ error:'Too Many Requests' }); }});

/* ---- Auth endpoints ---- */
app.post('/signup', async (req,res)=>{
  const { email, password } = req.body;
  const hash = await bcrypt.hash(password, 12);
  const refresh = issueRefresh();
  try {
    const { lastInsertRowid:id } = q.addUser.run(email, hash, refresh);
    res.cookie('refresh', refresh, { httpOnly:true, secure:true, sameSite:'strict', maxAge:6048e5 })
       .json({ access: issueAccess(id) });
  } catch { res.status(400).json({ error:'User exists' }); }
});

app.post('/login', async (req,res)=>{
  const { email, password } = req.body;
  const u = q.byEmail.get(email);
  if (!u || !(await bcrypt.compare(password, u.password_hash)))
    return res.sendStatus(401);
  const refresh = issueRefresh();
  q.saveRefresh.run(refresh, u.id);
  res.cookie('refresh', refresh, { httpOnly:true, secure:true, sameSite:'strict', maxAge:6048e5 })
     .json({ access: issueAccess(u.id) });
});

app.post('/refresh', (req,res)=>{
  const refresh = req.cookies.refresh;
  if (!refresh) return res.sendStatus(401);
  const u = db.prepare('SELECT id FROM users WHERE refresh_token = ?').get(refresh);
  if (!u) return res.sendStatus(401);
  const newRefresh = issueRefresh();
  q.saveRefresh.run(newRefresh, u.id);
  res.cookie('refresh', newRefresh, { httpOnly:true, secure:true, sameSite:'strict', maxAge:6048e5 })
     .json({ access: issueAccess(u.id) });
});

/* ---- Business endpoints ---- */
app.get('/balance', auth, (req,res)=>{
  res.json({ credits: q.byId.get(req.userId).credits });
});

app.post('/balance/top-up', auth, (req,res)=>{
  const amt = Math.max(0, +req.body.amount||0);
  const u = q.byId.get(req.userId);
  q.saveCredits.run(u.credits + amt, req.userId);
  res.json({ credits: u.credits + amt });
});

app.post('/credit', auth, (req,res)=>{
  const { machine_id } = req.body;
  const plays = Math.max(1, +req.body.plays||1);

  const m = MACHINES[machine_id];
  if (!m) return res.status(404).json({error:'Unknown Machine'});

  const cost = m.price * plays;
  const u = q.byId.get(req.userId);
 
  if (!Number.isInteger(credits) || credits <= 0)
     return res.status(400).json({ error:'credits must be positive int' });
 
  if (u.credits < cost)
     return res.status(400).json({ error:'Insufficient credits' });
  q.saveCredits.run(u.credits - cost, req.userId);

  if (m.relay) {
  
    const ws = machines.get(machine_id);
    if (ws) ws.send(JSON.stringify({ credits: plays }));
  }

  res.json({ ok:true, cost, remaining:u.credits - cost });
});

/* ---------- WebSocket for Arduinos ---------- */
const wss = new WebSocketServer({ noServer:true });
const machines = new Map();        // machine_id ? ws

wss.on('connection', ws=>{
  ws.once('message', msg=>{
    let id; try{ id = JSON.parse(msg).machine_id; }catch{ return ws.close(); }
    machines.set(id, ws);
    console.log('Machine', id, 'online');
    ws.on('close', ()=>{ machines.delete(id); console.log('Machine', id, 'gone'); });
  });
});

/* ---------- HTTP & WS server ---------- */
const server = http.createServer(app);
server.on('upgrade', (req,sock,head)=> wss.handleUpgrade(req,sock,head,
    ws=> wss.emit('connection', ws, req)));
server.listen(PORT, ()=> console.log('REST & WS listening on',PORT));
