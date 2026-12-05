require('./sync-admin.js');
'use strict';
const path = require('path');
const http = require('http');
const express = require('express');
const helmet = require('helmet');
const cookieParser = require('cookie-parser');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { Pool } = require('pg');
const { Server } = require('socket.io');

const required = ['DATABASE_URL', 'JWT_SECRET', 'OWNER_USERNAME', 'OWNER_PASSWORD'];
for (const key of required) if (!process.env[key]) throw new Error(`Missing environment variable: ${key}`);
if (process.env.JWT_SECRET.length < 32) throw new Error('JWT_SECRET must contain at least 32 characters');
if (process.env.OWNER_PASSWORD.length < 12) throw new Error('OWNER_PASSWORD must contain at least 12 characters');

const app = express();
const server = http.createServer(app);
const io = new Server(server, { cors: { origin: false } });
const pool = new Pool({ connectionString: process.env.DATABASE_URL, max: 10 });
const PORT = Number(process.env.PORT || 3000);
const COOKIE_NAME = 'apex_session';
const cookieOptions = {
  httpOnly: true, sameSite: 'lax', secure: process.env.COOKIE_SECURE === 'true',
  path: '/', maxAge: 7 * 24 * 60 * 60 * 1000
};
const rolePermissions = {
  owner: ['*'],
  admin: ['dashboard.read','orders.read','orders.update','products.read','products.write','notifications.read'],
  manager: ['dashboard.read','orders.read','orders.update','products.read','products.write','notifications.read'],
  support: ['dashboard.read','orders.read','notifications.read']
};

app.disable('x-powered-by');
app.use(helmet({ contentSecurityPolicy: false, crossOriginEmbedderPolicy: false }));
app.use(express.json({ limit: '2mb' }));
app.use(cookieParser());
app.use(express.static(path.join(__dirname, 'public')));
app.use('/api/auth', rateLimit({ windowMs: 15 * 60 * 1000, limit: 30, standardHeaders: true, legacyHeaders: false }));

function cleanUser(row) {
  return { id: row.id, username: row.username, email: row.email, name: row.display_name, role: row.role, createdAt: row.created_at, isActive: row.is_active };
}
function signToken(user) {
  return jwt.sign({ sub: String(user.id), role: user.role }, process.env.JWT_SECRET, { expiresIn: '7d', issuer: 'apex-store' });
}
function setSession(res, user) { res.cookie(COOKIE_NAME, signToken(user), cookieOptions); }
function clearSession(res) { res.clearCookie(COOKIE_NAME, { httpOnly: true, sameSite: 'lax', secure: process.env.COOKIE_SECURE === 'true', path: '/' }); }
async function auth(req, res, next) {
  try {
    const token = req.cookies[COOKIE_NAME];
    if (!token) return res.status(401).json({ error: 'Vui lÃ²ng Ä‘Äƒng nháº­p.' });
    const payload = jwt.verify(token, process.env.JWT_SECRET, { issuer: 'apex-store' });
    const result = await pool.query('SELECT id, username, email, display_name, role, is_active, created_at FROM users WHERE id=$1', [payload.sub]);
    if (!result.rowCount || !result.rows[0].is_active) { clearSession(res); return res.status(401).json({ error: 'TÃ i khoáº£n khÃ´ng cÃ²n hoáº¡t Ä‘á»™ng.' }); }
    req.user = cleanUser(result.rows[0]);
    next();
  } catch (_err) { clearSession(res); return res.status(401).json({ error: 'PhiÃªn Ä‘Äƒng nháº­p háº¿t háº¡n. Vui lÃ²ng Ä‘Äƒng nháº­p láº¡i.' }); }
}
function requireRole(...roles) { return (req, res, next) => roles.includes(req.user.role) ? next() : res.status(403).json({ error: 'Báº¡n khÃ´ng cÃ³ quyá»n thá»±c hiá»‡n thao tÃ¡c nÃ y.' }); }
function can(user, permission) { const p = rolePermissions[user.role] || []; return p.includes('*') || p.includes(permission); }
function emitAdmin(event, payload) { io.to('admins').emit(event, payload); }
async function notifyAdmins(type, title, message) {
  const q = await pool.query('INSERT INTO notifications(type,title,message,target_role) VALUES($1,$2,$3,$4) RETURNING *', [type,title,message,'owner']);
  emitAdmin('admin:notification', q.rows[0]);
}

async function seedOwner() {
  const username = process.env.OWNER_USERNAME.trim().toLowerCase();
  const found = await pool.query("SELECT id FROM users WHERE role='owner' LIMIT 1");
  if (found.rowCount) return;
  const hash = await bcrypt.hash(process.env.OWNER_PASSWORD, 12);
  await pool.query("INSERT INTO users(username,display_name,password_hash,role) VALUES($1,$2,$3,'owner')", [username, process.env.OWNER_DISPLAY_NAME || 'APEX Store Owner', hash]);
  console.log(`Initial owner account created: ${username}`);
}

app.get('/api/health', async (_req,res) => {
  try { await pool.query('SELECT 1'); res.json({ ok: true, service: 'APEX STORE', database: 'connected' }); }
  catch (_e) { res.status(503).json({ ok:false, database:'unavailable' }); }
});

app.post('/api/auth/register', async (req,res) => {
  const name = String(req.body.name || '').trim();
  const email = String(req.body.email || '').trim().toLowerCase();
  const password = String(req.body.password || '');
  if (name.length < 2 || name.length > 100) return res.status(400).json({ error:'Há» tÃªn pháº£i tá»« 2 Ä‘áº¿n 100 kÃ½ tá»±.' });
  if (!/^\S+@\S+\.\S+$/.test(email) || email.length > 254) return res.status(400).json({ error:'Email khÃ´ng há»£p lá»‡.' });
  if (password.length < 8 || password.length > 128) return res.status(400).json({ error:'Máº­t kháº©u cáº§n tá»« 8 Ä‘áº¿n 128 kÃ½ tá»±.' });
  try {
    const hash = await bcrypt.hash(password, 12);
    const q = await pool.query("INSERT INTO users(email,display_name,password_hash,role) VALUES($1,$2,$3,'customer') RETURNING id,email,display_name,role,created_at,is_active", [email,name,hash]);
    const user = cleanUser(q.rows[0]); setSession(res,user);
    await notifyAdmins('customer.registered','KhÃ¡ch hÃ ng má»›i Ä‘Äƒng kÃ½',`${name} (${email}) vá»«a táº¡o tÃ i khoáº£n.`);
    res.status(201).json({ user });
  } catch (e) { if (e.code === '23505') return res.status(409).json({ error:'Email nÃ y Ä‘Ã£ Ä‘Æ°á»£c Ä‘Äƒng kÃ½.' }); console.error(e); res.status(500).json({ error:'KhÃ´ng thá»ƒ táº¡o tÃ i khoáº£n lÃºc nÃ y.' }); }
});

async function loginBy(req,res,role) {
  const identifier = String(req.body.identifier || '').trim().toLowerCase();
  const password = String(req.body.password || '');
  if (!identifier || !password) return res.status(400).json({ error:'Vui lÃ²ng nháº­p tÃ i khoáº£n vÃ  máº­t kháº©u.' });
  const q = await pool.query(`SELECT * FROM users WHERE ${role === 'customer' ? 'email=$1 AND role=\'customer\'' : 'username=$1 AND role <> \'customer\''} LIMIT 1`, [identifier]);
  if (!q.rowCount || !q.rows[0].is_active || !(await bcrypt.compare(password,q.rows[0].password_hash))) return res.status(401).json({ error:'TÃªn Ä‘Äƒng nháº­p/email hoáº·c máº­t kháº©u khÃ´ng chÃ­nh xÃ¡c.' });
  const user = cleanUser(q.rows[0]); setSession(res,user); return res.json({ user });
}
app.post('/api/auth/login', async (req,res) => { try { await loginBy(req,res,'customer'); } catch(e) { console.error(e); res.status(500).json({error:'Lá»—i Ä‘Äƒng nháº­p.'}); } });
app.post('/api/auth/admin-login', async (req,res) => { try { await loginBy(req,res,'admin'); } catch(e) { console.error(e); res.status(500).json({error:'Lá»—i Ä‘Äƒng nháº­p Admin.'}); } });
app.post('/api/auth/logout', (_req,res) => { clearSession(res); res.json({ ok:true }); });
app.get('/api/auth/me', auth, (req,res) => res.json({ user:req.user }));

app.get('/api/admin/users', auth, requireRole('owner'), async (_req,res) => {
  const q = await pool.query("SELECT id,username,display_name,role,is_active,created_at FROM users WHERE role <> 'customer' ORDER BY created_at DESC");
  res.json({ users:q.rows.map(cleanUser) });
});
app.post('/api/admin/users', auth, requireRole('owner'), async (req,res) => {
  const username = String(req.body.username || '').trim().toLowerCase();
  const name = String(req.body.name || '').trim();
  const password = String(req.body.password || '');
  const role = String(req.body.role || 'admin');
  if (!/^[a-z0-9_.-]{3,32}$/.test(username)) return res.status(400).json({error:'Username gá»“m 3â€“32 kÃ½ tá»±: chá»¯ thÆ°á»ng, sá»‘, ., _, -.'});
  if (name.length < 2 || name.length > 100) return res.status(400).json({error:'TÃªn hiá»ƒn thá»‹ khÃ´ng há»£p lá»‡.'});
  if (!['admin','manager','support'].includes(role)) return res.status(400).json({error:'Vai trÃ² khÃ´ng há»£p lá»‡.'});
  if (password.length < 12 || password.length > 128) return res.status(400).json({error:'Máº­t kháº©u Admin cáº§n Ã­t nháº¥t 12 kÃ½ tá»±.'});
  try {
    const hash = await bcrypt.hash(password,12);
    const q = await pool.query('INSERT INTO users(username,display_name,password_hash,role) VALUES($1,$2,$3,$4) RETURNING id,username,display_name,role,is_active,created_at', [username,name,hash,role]);
    await pool.query('INSERT INTO audit_logs(actor_user_id,action,target_user_id,details) VALUES($1,$2,$3,$4)', [req.user.id,'admin.created',q.rows[0].id,JSON.stringify({username,role})]);
    emitAdmin('admin:notification',{type:'admin.created',title:'Admin má»›i Ä‘Æ°á»£c táº¡o',message:`${username} (${role}) Ä‘Ã£ Ä‘Æ°á»£c táº¡o.`});
    res.status(201).json({user:cleanUser(q.rows[0])});
  } catch(e) { if(e.code==='23505') return res.status(409).json({error:'Username Ä‘Ã£ tá»“n táº¡i.'}); console.error(e); res.status(500).json({error:'KhÃ´ng thá»ƒ táº¡o Admin.'}); }
});
app.patch('/api/admin/users/:id/status', auth, requireRole('owner'), async (req,res) => {
  const id = Number(req.params.id); const active = req.body.isActive;
  if (!Number.isInteger(id) || typeof active !== 'boolean') return res.status(400).json({error:'Dá»¯ liá»‡u khÃ´ng há»£p lá»‡.'});
  if (id === Number(req.user.id)) return res.status(400).json({error:'KhÃ´ng thá»ƒ tá»± khÃ³a tÃ i khoáº£n Ä‘ang Ä‘Äƒng nháº­p.'});
  const q = await pool.query("UPDATE users SET is_active=$1,updated_at=NOW() WHERE id=$2 AND role <> 'owner' RETURNING id,username,display_name,role,is_active,created_at",[active,id]);
  if(!q.rowCount) return res.status(404).json({error:'KhÃ´ng tÃ¬m tháº¥y Admin hoáº·c khÃ´ng thá»ƒ sá»­a Owner.'});
  await pool.query('INSERT INTO audit_logs(actor_user_id,action,target_user_id,details) VALUES($1,$2,$3,$4)',[req.user.id,active?'admin.activated':'admin.deactivated',id,JSON.stringify({isActive:active})]);
  res.json({user:cleanUser(q.rows[0])});
});
app.get('/api/admin/notifications', auth, requireRole('owner','admin','manager','support'), async (req,res) => {
  const q = await pool.query('SELECT * FROM notifications ORDER BY created_at DESC LIMIT 100'); res.json({notifications:q.rows});
});
app.patch('/api/admin/notifications/:id/read', auth, requireRole('owner','admin','manager','support'), async (req,res) => {
  await pool.query('UPDATE notifications SET read_at=NOW() WHERE id=$1',[req.params.id]); res.json({ok:true});
});

// Shared JSON state endpoint for future storefront modules; access is authenticated and server-authorized.
app.get('/api/store/state/:key', auth, async (req,res) => {
  if (!can(req.user,'dashboard.read')) return res.status(403).json({error:'KhÃ´ng cÃ³ quyá»n.'});
  const key = String(req.params.key); if(!['products','orders','settings'].includes(key)) return res.status(400).json({error:'State key khÃ´ng há»£p lá»‡.'});
  const q = await pool.query('SELECT state_value,updated_at FROM app_state WHERE state_key=$1',[key]); res.json({value:q.rows[0]?.state_value ?? null,updatedAt:q.rows[0]?.updated_at ?? null});
});
app.put('/api/store/state/:key', auth, async (req,res) => {
  if (!can(req.user,'products.write') && !can(req.user,'orders.update')) return res.status(403).json({error:'Vai trÃ² hiá»‡n táº¡i khÃ´ng Ä‘Æ°á»£c ghi dá»¯ liá»‡u cá»­a hÃ ng.'});
  const key = String(req.params.key); if(!['products','orders','settings'].includes(key)) return res.status(400).json({error:'State key khÃ´ng há»£p lá»‡.'});
  const value = req.body.value; if(value === undefined) return res.status(400).json({error:'Thiáº¿u value.'});
  const q = await pool.query('INSERT INTO app_state(state_key,state_value,updated_by) VALUES($1,$2,$3) ON CONFLICT(state_key) DO UPDATE SET state_value=EXCLUDED.state_value,updated_by=EXCLUDED.updated_by,updated_at=NOW() RETURNING updated_at',[key,JSON.stringify(value),req.user.id]);
  res.json({ok:true,updatedAt:q.rows[0].updated_at});
});

io.use(async (socket,next) => {
  try {
    const raw = socket.handshake.headers.cookie || '';
    const token = raw.split(';').map(x=>x.trim()).find(x=>x.startsWith(COOKIE_NAME+'='))?.slice(COOKIE_NAME.length+1);
    if(!token) return next(new Error('unauthorized'));
    const payload = jwt.verify(decodeURIComponent(token),process.env.JWT_SECRET,{issuer:'apex-store'});
    const q = await pool.query('SELECT id,role,is_active FROM users WHERE id=$1',[payload.sub]);
    if(!q.rowCount || !q.rows[0].is_active || q.rows[0].role==='customer') return next(new Error('forbidden'));
    socket.user = {id:q.rows[0].id,role:q.rows[0].role}; next();
  } catch(e) { next(new Error('unauthorized')); }
});
io.on('connection', socket => { socket.join('admins'); socket.emit('admin:connected',{ok:true}); });

app.get('/admin-users', (_req,res) => res.sendFile(path.join(__dirname,'public','admin-users.html')));
app.get('*', (req,res,next) => { if(req.path.startsWith('/api/')) return next(); res.sendFile(path.join(__dirname,'public','index.html')); });
app.use('/api', (_req,res) => res.status(404).json({error:'API endpoint khÃ´ng tá»“n táº¡i.'}));
app.use((err,_req,res,_next) => { console.error(err); res.status(500).json({error:'Lá»—i mÃ¡y chá»§.'}); });

(async () => {
  await pool.query('SELECT 1'); await seedOwner();
  server.listen(PORT,'0.0.0.0',()=>console.log(`APEX STORE listening on :${PORT}`));
})().catch(err=>{console.error('Startup failed:',err);process.exit(1);});


