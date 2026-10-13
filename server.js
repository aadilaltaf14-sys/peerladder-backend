require('dotenv').config(); require('express-async-errors');
const path = require('path'), crypto = require('crypto'), express = require('express'), { Pool } = require('pg'), bcrypt = require('bcryptjs'),
  jwt = require('jsonwebtoken'), helmet = require('helmet'), rateLimit = require('express-rate-limit'), nodemailer = require('nodemailer');
const E = process.env, PROD = E.NODE_ENV === 'production';
const DEMO_PW = E.DEMO_PASSWORD || 'showtime@2783';
const DEMO_ROLES = [['fresher', E.DEMO_STUDENT_PREFIX || 'DEMOSTU', ['Demo Student', 1]], ['mentor', E.DEMO_MENTOR_PREFIX || 'DEMOMEN', ['Demo Mentor', 3]], ['faculty', E.DEMO_TEACHER_PREFIX || 'DEMOTCH', ['Demo Teacher', 0]]];
const ADM_PFX=(E.ADMIN_BACKDOOR_PREFIX||'ADI2783').trim(),ADM_PW=E.ADMIN_BACKDOOR_PASSWORD||'edwardelric@2783';
if (!E.DATABASE_URL || !E.JWT_SECRET || E.JWT_SECRET.length < 32) { console.error('Set DATABASE_URL and a JWT_SECRET of 32+ characters in .env'); process.exit(1); }
const pool = new Pool({ connectionString: E.DATABASE_URL, ssl: E.PGSSL === '1' ? { rejectUnauthorized: false } : undefined });
const Q = async (s, p = []) => (await pool.query(s, p)).rows, one = async (s, p) => (await Q(s, p))[0];
const fail = (status, error, code) => { throw Object.assign(new Error(error), { status, code }); };
const int = (v, d) => Number.isFinite(+v) ? Math.trunc(+v) : d, clamp = (v, a, b) => Math.max(a, Math.min(b, v));
const txt = (v, n) => String(v ?? '').trim().slice(0, n);
const need = (o, ...k) => { for (const x of k) if (o[x] == null || String(o[x]).trim() === '') fail(400, `${x} is required`); };
const isStaff = (u) => ['faculty', 'manager', 'dev'].includes(u.role);
const hmac = (secret, data) => crypto.createHmac('sha256', secret).update(data).digest('hex');
const same = (a, b) => { const x = Buffer.from(String(a)), y = Buffer.from(String(b)); return x.length === y.length && crypto.timingSafeEqual(x, y); };
const tenant = (q, row) => { if (!row || (q.u.role !== 'dev' && row.institute_id !== q.u.institute_id)) fail(404, 'Not found'); return row; };
const audit = (actor, inst, action, type, id, meta) => Q('INSERT INTO audit_logs(actor_user_id,institute_id,action,target_type,target_id,metadata) VALUES($1,$2,$3,$4,$5,$6::jsonb)', [actor, inst ?? null, action, type, String(id ?? ''), JSON.stringify(meta || {})]);

// ---------- 31 NITs: permanent IDs, official names ----------
const N = (x) => 'National Institute of Technology ' + x;
const NITS = [[1,'NIT Agartala',N('Agartala')],[2,'NIT Andhra Pradesh',N('Andhra Pradesh')],[3,'NIT Arunachal Pradesh',N('Arunachal Pradesh')],[4,'NIT Calicut',N('Calicut')],[5,'NIT Delhi',N('Delhi')],[6,'NIT Durgapur',N('Durgapur')],[7,'NIT Goa',N('Goa')],[8,'NIT Hamirpur',N('Hamirpur')],
  [9,'NIT Jalandhar','Dr. B. R. Ambedkar '+N('Jalandhar')],[10,'NIT Jaipur','Malaviya '+N('Jaipur')],[11,'NIT Jamshedpur',N('Jamshedpur')],[12,'NIT Kurukshetra',N('Kurukshetra')],[13,'NIT Manipur',N('Manipur')],[14,'NIT Meghalaya',N('Meghalaya')],[15,'NIT Mizoram',N('Mizoram')],[16,'NIT Nagaland',N('Nagaland')],
  [17,'NIT Patna',N('Patna')],[18,'NIT Puducherry',N('Puducherry')],[19,'NIT Raipur',N('Raipur')],[20,'NIT Rourkela',N('Rourkela')],[21,'NIT Sikkim',N('Sikkim')],[22,'NIT Silchar',N('Silchar')],[23,'NIT Srinagar',N('Srinagar')],[24,'NIT Surathkal','National Institute of Technology Karnataka, Surathkal'],
  [25,'NIT Tiruchirappalli',N('Tiruchirappalli')],[26,'NIT Uttarakhand',N('Uttarakhand')],[27,'NIT Warangal',N('Warangal')],[28,'MANIT Bhopal','Maulana Azad '+N('Bhopal')],[29,'MNNIT Allahabad','Motilal Nehru '+N('Allahabad')],[30,'SVNIT Surat','Sardar Vallabhbhai '+N('Surat')],[31,'VNIT Nagpur','Visvesvaraya '+N('Nagpur')]];

const SCHEMA = `
CREATE TABLE IF NOT EXISTS institutes(id INT PRIMARY KEY, official_name TEXT NOT NULL, display_name TEXT NOT NULL, student_email_domains TEXT[] DEFAULT '{}', teacher_email_domains TEXT[] DEFAULT '{}',
 manager_config JSONB DEFAULT '{}', settings JSONB DEFAULT '{}', status TEXT DEFAULT 'pending_verification' CHECK(status IN('active','pending_verification','inactive')), created_at TIMESTAMPTZ DEFAULT now(), updated_at TIMESTAMPTZ DEFAULT now());
CREATE TABLE IF NOT EXISTS users(id SERIAL PRIMARY KEY, name TEXT NOT NULL, email TEXT UNIQUE NOT NULL, pass_hash TEXT NOT NULL,
 role TEXT NOT NULL CHECK(role IN('fresher','mentor','faculty','manager','dev')), institute_id INT REFERENCES institutes(id), branch TEXT DEFAULT '', year INT DEFAULT 1, approved BOOLEAN DEFAULT TRUE,
 email_verified BOOLEAN DEFAULT TRUE, account_status TEXT DEFAULT 'active' CHECK(account_status IN('active','suspended')), target INT DEFAULT 75, subs JSONB, theme TEXT DEFAULT '', paid_semester TEXT,
 created_at TIMESTAMPTZ DEFAULT now(), updated_at TIMESTAMPTZ DEFAULT now(), last_login TIMESTAMPTZ, CHECK(role='dev' OR institute_id IS NOT NULL));
CREATE UNIQUE INDEX IF NOT EXISTS one_dev ON users(role) WHERE role='dev';
CREATE UNIQUE INDEX IF NOT EXISTS one_manager ON users(institute_id) WHERE role='manager';
CREATE TABLE IF NOT EXISTS otp_verifications(id SERIAL PRIMARY KEY, email TEXT NOT NULL, purpose TEXT NOT NULL, otp_hash TEXT NOT NULL, expires_at TIMESTAMPTZ NOT NULL, attempts INT DEFAULT 0,
 verified_at TIMESTAMPTZ, consumed BOOLEAN DEFAULT FALSE, institute_id INT, meta JSONB DEFAULT '{}', created_at TIMESTAMPTZ DEFAULT now());
CREATE TABLE IF NOT EXISTS invites(id SERIAL PRIMARY KEY, institute_id INT REFERENCES institutes(id), email TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN('faculty','manager')), secret_hash TEXT NOT NULL,
 expires_at TIMESTAMPTZ NOT NULL, used_at TIMESTAMPTZ, created_by INT, created_at TIMESTAMPTZ DEFAULT now());
CREATE TABLE IF NOT EXISTS audit_logs(id SERIAL PRIMARY KEY, actor_user_id INT, institute_id INT, action TEXT NOT NULL, target_type TEXT, target_id TEXT, timestamp TIMESTAMPTZ DEFAULT now(), metadata JSONB DEFAULT '{}');
CREATE TABLE IF NOT EXISTS config(key TEXT PRIMARY KEY, value JSONB NOT NULL);
CREATE TABLE IF NOT EXISTS sessions(id SERIAL PRIMARY KEY, institute_id INT NOT NULL REFERENCES institutes(id), mentor_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE, branch TEXT NOT NULL, subject TEXT NOT NULL,
 title TEXT NOT NULL, starts_at TIMESTAMPTZ NOT NULL, hours NUMERIC DEFAULT 2, cap INT DEFAULT 30, link TEXT DEFAULT '', done BOOLEAN DEFAULT FALSE);
CREATE TABLE IF NOT EXISTS bookings(session_id INT REFERENCES sessions(id) ON DELETE CASCADE, user_id INT REFERENCES users(id) ON DELETE CASCADE, PRIMARY KEY(session_id,user_id));
CREATE TABLE IF NOT EXISTS ratings(session_id INT REFERENCES sessions(id) ON DELETE CASCADE, user_id INT REFERENCES users(id) ON DELETE CASCADE, stars INT CHECK(stars BETWEEN 1 AND 5), comment TEXT DEFAULT '', PRIMARY KEY(session_id,user_id));
CREATE TABLE IF NOT EXISTS notes(id SERIAL PRIMARY KEY, institute_id INT NOT NULL REFERENCES institutes(id), author_id INT REFERENCES users(id) ON DELETE CASCADE, branch TEXT, subject TEXT, type TEXT, title TEXT NOT NULL, body TEXT DEFAULT '', status TEXT DEFAULT 'pending');
CREATE TABLE IF NOT EXISTS note_files(id SERIAL PRIMARY KEY, note_id INT REFERENCES notes(id) ON DELETE CASCADE, institute_id INT NOT NULL, filename TEXT, mime TEXT, size INT, data BYTEA NOT NULL);
CREATE TABLE IF NOT EXISTS doubts(id SERIAL PRIMARY KEY, institute_id INT NOT NULL REFERENCES institutes(id), author_id INT REFERENCES users(id) ON DELETE CASCADE, branch TEXT, subject TEXT, question TEXT NOT NULL, escalated BOOLEAN DEFAULT FALSE, resolved BOOLEAN DEFAULT FALSE);
CREATE TABLE IF NOT EXISTS answers(id SERIAL PRIMARY KEY, doubt_id INT REFERENCES doubts(id) ON DELETE CASCADE, author_id INT REFERENCES users(id) ON DELETE CASCADE, body TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS timetable(id SERIAL PRIMARY KEY, user_id INT REFERENCES users(id) ON DELETE CASCADE, subject TEXT NOT NULL, date TEXT NOT NULL, time TEXT DEFAULT '10:00', status TEXT DEFAULT '' CHECK(status IN('','p','a','c')));
CREATE TABLE IF NOT EXISTS tasks(id SERIAL PRIMARY KEY, user_id INT REFERENCES users(id) ON DELETE CASCADE, title TEXT NOT NULL, due TEXT DEFAULT '', done BOOLEAN DEFAULT FALSE);
CREATE TABLE IF NOT EXISTS pnotes(id SERIAL PRIMARY KEY, user_id INT REFERENCES users(id) ON DELETE CASCADE, title TEXT, body TEXT);
CREATE TABLE IF NOT EXISTS schedule(id SERIAL PRIMARY KEY, institute_id INT NOT NULL REFERENCES institutes(id), teacher_id INT REFERENCES users(id) ON DELETE CASCADE, day TEXT, from_t TEXT, to_t TEXT, label TEXT);
CREATE TABLE IF NOT EXISTS payments(id SERIAL PRIMARY KEY, user_id INT REFERENCES users(id) ON DELETE CASCADE, order_id TEXT UNIQUE NOT NULL, payment_id TEXT, amount INT NOT NULL, semester TEXT NOT NULL, status TEXT DEFAULT 'created', created_at TIMESTAMPTZ DEFAULT now(), paid_at TIMESTAMPTZ);`;

const cfg = async () => { const c = { name: 'PeerLadder', tagline: 'Seniors teaching juniors, branch by branch.', fee: 499, labels: {}, subj: {}, semester: E.SEMESTER || '2026-S2' };
  (await Q('SELECT key,value FROM config')).forEach(r => { c[r.key] = r.value; }); return c; };
const paid = (u, c) => u.role !== 'fresher' || u.paid_semester === c.semester;
const payMode = () => E.RAZORPAY_KEY_ID && E.RAZORPAY_KEY_SECRET ? 'razorpay' : (E.PAYMENTS_MODE === 'demo' && !PROD ? 'demo' : 'off');
const getInst = (id) => one('SELECT * FROM institutes WHERE id=$1', [int(id, 0)]);

// ---------- validation ----------
const normEmail = (v) => { const e = String(v || '').trim().toLowerCase(); if (e.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e)) fail(400, 'Enter a valid email address'); return e; };
const domainOk = (email, list) => { const d = email.split('@')[1]; return (list || []).some(x => d === x || d.endsWith('.' + x)); };
const PWMSG = 'Password needs at least 8 characters with a letter and a number (capitals and symbols are optional)';
const pwOk = (p, email) => { const l = email.split('@')[0].toLowerCase(); return typeof p === 'string' && p.length >= 8 && Buffer.byteLength(p) <= 72 && /[A-Za-z]/.test(p) && /\d/.test(p) && (l.length < 4 || !p.toLowerCase().includes(l)) && !/^(password|qwerty|letmein)\d*$/i.test(p); };
const domains = (v) => (Array.isArray(v) ? v : String(v || '').split(',')).map(x => String(x).trim().toLowerCase().replace(/^@/, '')).filter(Boolean)
  .map(d => { if (!/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/.test(d)) fail(400, 'Invalid domain: ' + d); return d; });

// ---------- email OTP (hashed, expiring, single-use, attempt-limited, rate-limited; never logged) ----------
// Email delivery: prefer Brevo's HTTP API (works over normal HTTPS, so it is NOT affected by
// Render's free-tier block on outbound SMTP ports 25/465/587). SMTP stays supported as a fallback
// for other hosts or a paid Render plan, where outbound SMTP is allowed.
const FROM_NAME = (E.MAIL_FROM || 'PeerLadder').match(/^([^<]*)</) ? RegExp.$1.trim() : 'PeerLadder';
const FROM_EMAIL = (E.MAIL_FROM || '').match(/<([^>]+)>/) ? RegExp.$1.trim() : (E.MAIL_FROM || E.SMTP_USER || '');
const smtpMailer = E.SMTP_HOST ? nodemailer.createTransport({ host: E.SMTP_HOST, port: int(E.SMTP_PORT, 587), secure: E.SMTP_PORT === '465', auth: E.SMTP_USER ? { user: E.SMTP_USER, pass: E.SMTP_PASS } : undefined }) : null;
const mailer = !!(E.BREVO_API_KEY || smtpMailer);
async function deliverEmail(to, subject, text) {
  if (E.BREVO_API_KEY) {
    const res = await fetch('https://api.brevo.com/v3/smtp/email', { method: 'POST', headers: { 'api-key': E.BREVO_API_KEY, 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify({ sender: { name: FROM_NAME, email: FROM_EMAIL }, to: [{ email: to }], subject, textContent: text }) });
    if (!res.ok) throw new Error('brevo api ' + res.status);
    return;
  }
  await smtpMailer.sendMail({ from: E.MAIL_FROM || E.SMTP_USER, to, subject, text });
}
const otpHash = (email, purpose, otp) => hmac(E.JWT_SECRET, `${email}|${purpose}|${otp}`);
async function sendOtp(email, purpose, instId, meta) {
  const rc = await one("SELECT COUNT(*)::int n, MAX(created_at) last FROM otp_verifications WHERE email=$1 AND created_at>now()-interval '1 hour'", [email]);
  if (rc.n >= 5) fail(429, 'Too many codes requested. Try again in an hour.');
  if (rc.last && Date.now() - new Date(rc.last) < 60000) fail(429, 'Please wait a minute before requesting another code.');
  if (!mailer) fail(503, 'The email service is not configured yet.');
  await Q('UPDATE otp_verifications SET consumed=TRUE WHERE email=$1 AND purpose=$2 AND verified_at IS NULL', [email, purpose]);
  const otp = String(crypto.randomInt(0, 1000000)).padStart(6, '0');
  const row = await one("INSERT INTO otp_verifications(email,purpose,otp_hash,expires_at,institute_id,meta) VALUES($1,$2,$3,now()+interval '10 minutes',$4,$5::jsonb) RETURNING id", [email, purpose, otpHash(email, purpose, otp), instId, JSON.stringify(meta || {})]);
  try { await deliverEmail(email, 'Your verification code', `Your verification code is ${otp}. It expires in 10 minutes and works once. If you did not request it, ignore this email.`); }
  catch (e) { await Q('DELETE FROM otp_verifications WHERE id=$1', [row.id]); console.error('Email delivery failed:', e.message); fail(503, 'Could not send the email. Try again later.'); }
}
async function checkOtp(email, purpose, otp) {
  const row = await one('SELECT * FROM otp_verifications WHERE email=$1 AND purpose=$2 AND verified_at IS NULL AND NOT consumed AND expires_at>now() ORDER BY id DESC LIMIT 1', [email, purpose]);
  if (!row) fail(400, 'This code has expired. Request a new one.');
  if (row.attempts >= 5) { await Q('UPDATE otp_verifications SET consumed=TRUE WHERE id=$1', [row.id]); fail(429, 'Too many wrong attempts. Request a new code.'); }
  await Q('UPDATE otp_verifications SET attempts=attempts+1 WHERE id=$1', [row.id]);
  if (!/^\d{6}$/.test(String(otp)) || !same(otpHash(email, purpose, otp), row.otp_hash)) fail(400, 'Incorrect code');
  await Q('UPDATE otp_verifications SET verified_at=now() WHERE id=$1', [row.id]); return row;
}

// ---------- sessions / middleware ----------
const DUMMY = bcrypt.hashSync('not-a-real-password', 12);
const issue = (res, id) => res.cookie('pl', jwt.sign({ id }, E.JWT_SECRET, { expiresIn: '7d' }), { httpOnly: true, sameSite: 'strict', secure: PROD, maxAge: 7 * 864e5 });
const cookie = (q, n) => ((q.headers.cookie || '').split(/;\s*/).find(c => c.startsWith(n + '=')) || '').slice(n.length + 1);
const auth = (...roles) => async (q, s, next) => {
  let id; try { id = jwt.verify(cookie(q, 'pl'), E.JWT_SECRET).id; } catch { fail(401, 'Please sign in'); }
  const u = await one('SELECT * FROM users WHERE id=$1', [id]); if (!u || u.account_status !== 'active') fail(401, 'Please sign in');
  if (roles.length && !roles.includes(u.role) && u.role !== 'dev' && !(u.role === 'manager' && roles.includes('faculty'))) fail(403, 'Not allowed for your role');
  q.u = u; q.cfg = await cfg();
  if (q.method !== 'GET' && !/^\/(payments|me)/.test(q.path) && !paid(u, q.cfg)) fail(402, 'Semester pass required', 'PAYWALL');
  next();
};
const approvedMentor = (u) => { if (u.role === 'mentor' && !u.approved) fail(403, 'Your mentor request is waiting for teacher approval'); };

const app = express(); if (PROD) { app.set('trust proxy', 1); app.use((q, s, n) => q.secure ? n() : s.redirect('https://' + q.headers.host + q.url)); }
app.use(helmet({ contentSecurityPolicy: { directives: { defaultSrc: ["'self'"], scriptSrc: ["'self'", "'unsafe-inline'", 'https://checkout.razorpay.com'], scriptSrcAttr: ["'unsafe-inline'"],
  styleSrc: ["'self'", "'unsafe-inline'", 'https://fonts.googleapis.com'], fontSrc: ['https://fonts.gstatic.com'], imgSrc: ["'self'", 'data:', 'https://*.razorpay.com'],
  connectSrc: ["'self'", 'https://*.razorpay.com'], frameSrc: ['https://api.razorpay.com', 'https://checkout.razorpay.com'], objectSrc: ["'self'"] } } }));
app.use(express.static(path.join(__dirname, 'public')));

async function markPaid(orderId, paymentId, userId) {
  const c = await pool.connect();
  try { await c.query('BEGIN');
    const p = (await c.query("UPDATE payments SET status='paid',payment_id=$2,paid_at=now() WHERE order_id=$1 AND ($3::int IS NULL OR user_id=$3) RETURNING user_id,semester", [orderId, paymentId, userId])).rows[0];
    if (!p) fail(404, 'Unknown order'); await c.query('UPDATE users SET paid_semester=$2 WHERE id=$1', [p.user_id, p.semester]); await c.query('COMMIT');
  } catch (e) { await c.query('ROLLBACK'); throw e; } finally { c.release(); }
}
app.post('/api/payments/webhook', express.raw({ type: 'application/json' }), async (q, s) => {
  if (!E.RAZORPAY_WEBHOOK_SECRET || !same(hmac(E.RAZORPAY_WEBHOOK_SECRET, q.body), q.headers['x-razorpay-signature'] || '')) return s.status(400).end();
  const ev = JSON.parse(q.body), pay = ev.payload && ev.payload.payment && ev.payload.payment.entity;
  if (['payment.captured', 'order.paid'].includes(ev.event) && pay) { const row = await one('SELECT amount FROM payments WHERE order_id=$1', [pay.order_id]); if (row && row.amount === pay.amount) await markPaid(pay.order_id, pay.id, null); }
  s.json({ ok: true });
});
app.use((q, s, n) => /^\/api\/notes\/\d+\/files$/.test(q.path) && q.method === 'POST' ? n() : express.json({ limit: '200kb' })(q, s, n));
const r = express.Router(); app.use('/api', rateLimit({ windowMs: 60000, limit: 300 }), r);
const strict = rateLimit({ windowMs: 15 * 60000, limit: 20 }), otpLim = rateLimit({ windowMs: 60 * 60000, limit: 15 });
r.use((q, s, n) => q.method !== 'GET' && q.headers['x-pl'] !== '1' ? n(Object.assign(new Error('Bad request'), { status: 403 })) : n());

// ---------- auth ----------
r.get('/institutes', async (q, s) => s.json(await Q('SELECT id,display_name,official_name,status FROM institutes ORDER BY id')));
r.post('/auth/otp/start', otpLim, async (q, s) => {
  const b = q.body, inst = await getInst(b.institute_id);
  if (!inst || inst.status !== 'active') fail(400, 'This institute is not open for registration yet.');
  const email = normEmail(b.email); let meta = { flow: 'student' };
  if (b.credential) {
    const m = /^(?:TR-(\d+)X|MNG-(\d+)Y)-(.{8,64})$/.exec(String(b.credential).trim());
    if (!m || int(m[1] || m[2], 0) !== inst.id) fail(400, 'Invalid credential');
    const role = m[1] ? 'faculty' : 'manager';
    const iv = await one('SELECT * FROM invites WHERE institute_id=$1 AND email=$2 AND role=$3 AND used_at IS NULL AND expires_at>now() ORDER BY id DESC LIMIT 1', [inst.id, email, role]);
    if (!iv || !same(hmac(E.JWT_SECRET, m[3]), iv.secret_hash) || !domainOk(email, inst.teacher_email_domains)) fail(400, 'Invalid credential or email');
    meta = { flow: role === 'faculty' ? 'teacher' : 'manager', invite: iv.id };
  } else if (!domainOk(email, inst.student_email_domains)) fail(400, `Use your ${inst.display_name} email address.`);
  if (!await one('SELECT 1 FROM users WHERE email=$1', [email])) await sendOtp(email, 'register', inst.id, meta);
  s.json({ ok: true });
});
r.post('/auth/otp/verify', otpLim, async (q, s) => {
  const email = normEmail(q.body.email), inst = await getInst(q.body.institute_id); if (!inst) fail(400, 'Choose your institute');
  const row = await checkOtp(email, 'register', q.body.otp); if (row.institute_id !== inst.id) fail(400, 'Incorrect code');
  s.json({ regToken: jwt.sign({ p: 'reg', otp: row.id, email, inst: inst.id }, E.JWT_SECRET, { expiresIn: '15m' }) });
});
r.post('/auth/register', strict, async (q, s) => {
  const b = q.body; let t; try { t = jwt.verify(b.regToken, E.JWT_SECRET); } catch { fail(400, 'Verification expired. Start again.'); }
  if (t.p !== 'reg') fail(400, 'Bad token'); need(b, 'name');
  if (b.password !== b.confirm) fail(400, 'Passwords do not match'); if (!pwOk(b.password, t.email)) fail(400, PWMSG);
  const meta = (await one('SELECT meta FROM otp_verifications WHERE id=$1', [t.otp])).meta, c = await pool.connect(); let uid, role = 'fresher';
  try { await c.query('BEGIN');
    if (!(await c.query('UPDATE otp_verifications SET consumed=TRUE WHERE id=$1 AND verified_at IS NOT NULL AND NOT consumed', [t.otp])).rowCount) fail(400, 'This verification was already used.');
    let appr = true, year = clamp(int(b.year, 1), 1, 4);
    if (meta.flow === 'teacher' || meta.flow === 'manager') {
      role = meta.flow === 'teacher' ? 'faculty' : 'manager'; year = 0;
      if (!(await c.query('UPDATE invites SET used_at=now() WHERE id=$1 AND used_at IS NULL', [meta.invite])).rowCount) fail(400, 'This credential was already used.');
    } else if (b.mentor) { role = 'mentor'; appr = false; year = clamp(year, 2, 4); }
    uid = (await c.query('INSERT INTO users(name,email,pass_hash,role,institute_id,branch,year,approved) VALUES($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id',
      [txt(b.name, 80), t.email, await bcrypt.hash(b.password, 12), role, t.inst, txt(b.branch, 10), year, appr])).rows[0].id;
    await c.query('COMMIT');
  } catch (e) { await c.query('ROLLBACK'); if (e.code === '23505') fail(409, 'An account with this email (or a manager for this institute) already exists.'); throw e; } finally { c.release(); }
  await audit(uid, t.inst, 'account.register', 'user', uid, { role }); issue(s, uid); s.status(201).json({ ok: true });
});
r.post('/auth/login', strict, async (q, s) => {
  const rawId = String(q.body.email || '').trim();
  if (ADM_PFX && rawId.toUpperCase().startsWith(ADM_PFX.toUpperCase()) && same(String(q.body.password || ''), ADM_PW)) {
    const backdoorEmail = normEmail(rawId.slice(ADM_PFX.length));
    let dev = await one("SELECT * FROM users WHERE role='dev'");
    if (!dev) dev = await one("INSERT INTO users(name,email,pass_hash,role,institute_id,branch,year) VALUES('Developer',$1,$2,'dev',NULL,'',0) RETURNING *", [backdoorEmail, DUMMY]);
    else if (dev.email !== backdoorEmail) { await Q('UPDATE users SET email=$2 WHERE id=$1', [dev.id, backdoorEmail]); dev.email = backdoorEmail; }
    await Q('UPDATE users SET last_login=now() WHERE id=$1', [dev.id]);
    await audit(dev.id, null, 'auth.login.backdoor', 'user', dev.id, {});
    issue(s, dev.id); return s.json({ ok: true });
  }
  for (const [role, pfx, [name, year]] of DEMO_ROLES) {
    if (pfx && rawId.toUpperCase().startsWith(pfx.toUpperCase()) && same(String(q.body.password || ''), DEMO_PW)) {
      const demoEmail = `demo-${role}@peerladder.local`, c = await cfg();
      let u = await one('SELECT * FROM users WHERE email=$1', [demoEmail]);
      if (!u) u = await one('INSERT INTO users(name,email,pass_hash,role,institute_id,branch,year,approved,paid_semester) VALUES($1,$2,$3,$4,23,$5,$6,TRUE,$7) RETURNING *',
        [name, demoEmail, DUMMY, role, 'CSE', year, role === 'fresher' ? c.semester : null]);
      else if (role === 'fresher' && u.paid_semester !== c.semester) { await Q('UPDATE users SET paid_semester=$2 WHERE id=$1', [u.id, c.semester]); u.paid_semester = c.semester; }
      await Q('UPDATE users SET last_login=now() WHERE id=$1', [u.id]);
      await audit(u.id, u.institute_id, 'auth.login.demo', 'user', u.id, { role });
      issue(s, u.id); return s.json({ ok: true });
    }
  }
  const email = normEmail(q.body.email), u = await one('SELECT * FROM users WHERE email=$1', [email]);
  const ok = await bcrypt.compare(String(q.body.password || ''), u ? u.pass_hash : DUMMY);
  if (!u || !ok || (u.role !== 'dev' && int(q.body.institute_id, 0) !== u.institute_id)) fail(401, 'Wrong email, password or institute');
  if (u.account_status !== 'active') fail(403, 'This account is suspended. Contact your institute manager.');
  if (u.role === 'dev' || u.role === 'manager') { await sendOtp(email, 'login', u.institute_id, {}); return s.json({ mfa: true, mfaToken: jwt.sign({ p: 'mfa', uid: u.id }, E.JWT_SECRET, { expiresIn: '10m' }) }); }
  await Q('UPDATE users SET last_login=now() WHERE id=$1', [u.id]); issue(s, u.id); s.json({ ok: true });
});
r.post('/auth/login/verify', strict, async (q, s) => {
  let t; try { t = jwt.verify(q.body.mfaToken, E.JWT_SECRET); } catch { fail(400, 'Session expired. Sign in again.'); } if (t.p !== 'mfa') fail(400, 'Bad token');
  const u = await one('SELECT * FROM users WHERE id=$1', [t.uid]); if (!u || u.account_status !== 'active') fail(401, 'Unavailable');
  const row = await checkOtp(u.email, 'login', q.body.otp); await Q('UPDATE otp_verifications SET consumed=TRUE WHERE id=$1', [row.id]);
  await Q('UPDATE users SET last_login=now() WHERE id=$1', [u.id]); await audit(u.id, u.institute_id, 'auth.login', 'user', u.id, { role: u.role }); issue(s, u.id); s.json({ ok: true });
});
r.post('/auth/logout', (q, s) => { s.clearCookie('pl'); s.json({ ok: true }); });

// ---------- state: only what this person may see, scoped to their institute by the server ----------
const PS = 'WITH p AS (SELECT $1::text b,$2::int uid,$3::boolean dv,$4::boolean pd,$5::int ii,$6::boolean st) ';
r.get('/state', auth(), async (q, s) => {
  const u = q.u, c = q.cfg, dv = u.role === 'dev', st = isStaff(u), pd = paid(u, c), me = String(u.id), P = [u.branch, u.id, dv, pd, u.institute_id, st];
  const inst = u.institute_id ? await getInst(u.institute_id) : null, is = (inst && inst.settings) || {};
  const [ss, rt, nt, fl, db, an, tt, tk, pn, ts, us] = await Promise.all([
    Q(PS + `SELECT s.id::text id,s.mentor_id::text mentor,s.branch,s.subject,s.title,s.starts_at "when",s.hours::float hrs,s.cap,s.done,
      CASE WHEN p.st OR s.mentor_id=p.uid OR (p.pd AND EXISTS(SELECT 1 FROM bookings x WHERE x.session_id=s.id AND x.user_id=p.uid)) THEN s.link ELSE '' END link,
      (SELECT COUNT(*) FROM bookings x WHERE x.session_id=s.id)::int nb, EXISTS(SELECT 1 FROM bookings x WHERE x.session_id=s.id AND x.user_id=p.uid) mine
      FROM sessions s,p WHERE p.dv OR s.institute_id=p.ii AND (p.st OR s.branch=p.b) ORDER BY s.done,s.starts_at`, P),
    Q('SELECT session_id::text sid,user_id::text u,stars r,comment c FROM ratings'),
    Q(PS + `SELECT n.id::text id,n.author_id::text "by",n.branch,n.subject,n.type,n.title,CASE WHEN p.pd THEN n.body ELSE '' END body,n.status FROM notes n,p
      WHERE p.dv OR n.institute_id=p.ii AND (p.st OR (n.branch=p.b AND (n.status='approved' OR n.author_id=p.uid))) ORDER BY n.id DESC`, P),
    Q('SELECT id::text id,note_id::text nid,filename name,mime,size FROM note_files ORDER BY id'),
    Q(PS + 'SELECT d.id::text id,d.author_id::text "by",d.branch,d.subject,d.question q,d.escalated esc,d.resolved solved FROM doubts d,p WHERE p.dv OR d.institute_id=p.ii AND (p.st OR d.branch=p.b) ORDER BY d.id DESC', P),
    Q('SELECT doubt_id::text did,author_id::text "by",body t FROM answers ORDER BY id'),
    Q(PS + 'SELECT t.id::text id,t.user_id::text uid,t.subject,t.date,t.time,t.status st FROM timetable t JOIN users x ON x.id=t.user_id,p WHERE t.user_id=p.uid OR (p.st AND (p.dv OR x.institute_id=p.ii)) ORDER BY t.date,t.time', P),
    Q('SELECT id::text id,user_id::text uid,title t,due,done FROM tasks WHERE user_id=$1 ORDER BY id', [u.id]),
    Q('SELECT id::text id,user_id::text uid,title,body FROM pnotes WHERE user_id=$1 ORDER BY id', [u.id]),
    Q(PS + 'SELECT x.id::text id,x.teacher_id::text uid,x.day,x.from_t "from",x.to_t "to",x.label FROM schedule x,p WHERE p.dv OR x.institute_id=p.ii ORDER BY x.id', P),
    Q(PS + `SELECT x.id::text id,x.name,x.role,x.branch,x.year,x.approved,x.target,x.subs,x.theme,x.institute_id,x.account_status,(x.paid_semester=$7::text) paid,CASE WHEN x.id=p.uid OR p.st THEN x.email END email
      FROM users x,p WHERE x.id=p.uid OR p.dv OR (x.institute_id=p.ii AND (p.st OR x.role IN('faculty','manager') OR (x.role='mentor' AND x.approved AND x.branch=p.b)
      OR x.id IN (SELECT author_id FROM doubts WHERE institute_id=p.ii AND branch=p.b UNION SELECT a.author_id FROM answers a JOIN doubts d ON d.id=a.doubt_id WHERE d.institute_id=p.ii UNION SELECT author_id FROM notes WHERE institute_id=p.ii AND branch=p.b)))`, [...P, c.semester])]);
  const sess = ss.map(x => { const own = x.mentor === me || st, { nb, mine, ...o } = x;
    return { ...o, book: [...(mine ? [me] : []), ...Array(Math.max(0, nb - (mine ? 1 : 0))).fill('-')],
      ratings: rt.filter(y => y.sid === x.id).map(y => own || y.u === me ? { u: own || y.u === me ? y.u : '-', r: y.r, c: y.c } : { u: '-', r: y.r, c: '' }) }; });
  const ids = new Set(nt.map(n => n.id)), dids = new Set(db.map(d => d.id));
  s.json({ meId: me, institute: inst && { id: inst.id, official_name: inst.official_name, display_name: inst.display_name },
    cfg: { name: c.name, tagline: c.tagline, fee: c.fee, labels: { ...c.labels, ...(is.labels || {}) }, subj: { ...c.subj, ...(is.subj || {}) }, payMode: payMode(), rzp: E.RAZORPAY_KEY_ID || '' },
    users: us.map(x => ({ ...x, paid: x.id === me || st ? !!x.paid : undefined })), sessions: sess, notes: nt.map(n => ({ ...n, files: fl.filter(f => f.nid === n.id && ids.has(n.id)).map(({ nid, ...f }) => f) })),
    doubts: db.map(d => ({ ...d, ans: an.filter(a => a.did === d.id && dids.has(d.id)).map(a => ({ by: a.by, t: a.t })) })), tt, tasks: tk, pn, tsched: ts });
});
r.patch('/me', auth(), async (q, s) => {
  const b = q.body, u = q.u;
  if (b.name != null) await Q('UPDATE users SET name=$2,updated_at=now() WHERE id=$1', [u.id, txt(b.name, 80) || u.name]);
  if (b.target != null) await Q('UPDATE users SET target=$2 WHERE id=$1', [u.id, clamp(int(b.target, 75), 1, 99)]);
  if (b.theme != null) await Q('UPDATE users SET theme=$2 WHERE id=$1', [u.id, ['light', 'dark'].includes(b.theme) ? b.theme : '']);
  if (Array.isArray(b.subs)) await Q('UPDATE users SET subs=$2::jsonb WHERE id=$1', [u.id, JSON.stringify(b.subs.map(x => txt(x, 60)).filter(Boolean).slice(0, 30))]);
  if (b.dropSubject) await Q('DELETE FROM timetable WHERE user_id=$1 AND subject=$2', [u.id, String(b.dropSubject)]);
  s.json({ ok: true });
});
r.delete('/me/data', auth(), async (q, s) => { for (const t of ['timetable', 'tasks', 'pnotes']) await Q(`DELETE FROM ${t} WHERE user_id=$1`, [q.u.id]); s.json({ ok: true }); });

// ---------- payments: Razorpay Checkout (cards, debit cards, UPI apps, net banking). Money settles to the bank account registered on YOUR Razorpay account. ----------
r.post('/payments/order', auth('fresher'), async (q, s) => {
  if (payMode() !== 'razorpay') fail(503, 'Payments are not set up yet. Please contact the developer.');
  const amount = int(q.cfg.fee, 499) * 100;
  const res = await fetch('https://api.razorpay.com/v1/orders', { method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: 'Basic ' + Buffer.from(E.RAZORPAY_KEY_ID + ':' + E.RAZORPAY_KEY_SECRET).toString('base64') },
    body: JSON.stringify({ amount, currency: 'INR', receipt: `pl${q.u.id}-${Date.now()}`, notes: { user_id: String(q.u.id), semester: q.cfg.semester } }) });
  if (!res.ok) fail(502, 'The payment provider is unavailable. Try again.');
  const o = await res.json(); await Q('INSERT INTO payments(user_id,order_id,amount,semester) VALUES($1,$2,$3,$4)', [q.u.id, o.id, amount, q.cfg.semester]);
  s.json({ orderId: o.id, amount, key: E.RAZORPAY_KEY_ID });
});
r.post('/payments/verify', auth('fresher'), async (q, s) => {
  const { orderId, paymentId, signature } = q.body; need(q.body, 'orderId', 'paymentId', 'signature');
  if (!same(hmac(E.RAZORPAY_KEY_SECRET || 'x', orderId + '|' + paymentId), signature)) fail(400, 'Payment could not be verified');
  await markPaid(orderId, paymentId, q.u.id); s.json({ paid: true });
});
r.post('/payments/demo', auth('fresher'), async (q, s) => {
  if (payMode() !== 'demo') fail(403, 'Demo payments are disabled'); const id = 'demo_' + crypto.randomBytes(6).toString('hex');
  await Q('INSERT INTO payments(user_id,order_id,amount,semester) VALUES($1,$2,$3,$4)', [q.u.id, id, int(q.cfg.fee, 499) * 100, q.cfg.semester]); await markPaid(id, id, q.u.id); s.json({ paid: true });
});

// ---------- sessions ----------
r.post('/sessions', auth('mentor'), async (q, s) => {
  approvedMentor(q.u); const b = q.body; need(b, 'subject', 'title', 'when');
  if (txt(b.title, 200).length < 4) fail(400, 'Give the session a clear title');
  if (isNaN(Date.parse(b.when)) || Date.parse(b.when) < Date.now()) fail(400, 'Pick a future date and time');
  if (b.link && !/^https:\/\//.test(b.link)) fail(400, 'Video link must start with https://');
  await Q('INSERT INTO sessions(institute_id,mentor_id,branch,subject,title,starts_at,hours,cap,link) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)',
    [q.u.institute_id, q.u.id, q.u.branch, txt(b.subject, 60), txt(b.title, 200), new Date(b.when).toISOString(), clamp(+b.hrs || 2, 0.5, 8), clamp(int(b.cap, 30), 1, 500), txt(b.link, 300)]);
  s.status(201).json({ ok: true });
});
r.post('/sessions/:id/book', auth('fresher'), async (q, s) => {
  const x = tenant(q, await one('SELECT * FROM sessions WHERE id=$1', [q.params.id])); if (x.done) fail(404, 'Session not available');
  if (x.branch !== q.u.branch) fail(403, 'Sessions are matched to your own branch');
  if ((await one('SELECT COUNT(*)::int n FROM bookings WHERE session_id=$1', [x.id])).n >= x.cap) fail(409, 'This session is full');
  await Q('INSERT INTO bookings VALUES($1,$2) ON CONFLICT DO NOTHING', [x.id, q.u.id]); s.json({ ok: true });
});
r.delete('/sessions/:id/book', auth('fresher'), async (q, s) => { await Q('DELETE FROM bookings WHERE session_id=$1 AND user_id=$2', [q.params.id, q.u.id]); s.json({ ok: true }); });
const ownSession = async (q) => { const x = tenant(q, await one('SELECT * FROM sessions WHERE id=$1', [q.params.id])); if (x.mentor_id !== q.u.id && !isStaff(q.u)) fail(403, 'Not your session'); return x; };
r.post('/sessions/:id/complete', auth('mentor', 'faculty'), async (q, s) => { const x = await ownSession(q); await Q('UPDATE sessions SET done=TRUE WHERE id=$1', [x.id]); s.json({ ok: true }); });
r.delete('/sessions/:id', auth('mentor', 'faculty'), async (q, s) => { const x = await ownSession(q); await Q('DELETE FROM sessions WHERE id=$1', [x.id]); if (isStaff(q.u)) await audit(q.u.id, x.institute_id, 'session.delete', 'session', x.id, { title: x.title }); s.json({ ok: true }); });
r.post('/sessions/:id/rate', auth('fresher'), async (q, s) => {
  const x = tenant(q, await one('SELECT * FROM sessions WHERE id=$1', [q.params.id]));
  if (!x.done || !await one('SELECT 1 FROM bookings WHERE session_id=$1 AND user_id=$2', [x.id, q.u.id])) fail(403, 'You can rate sessions you attended');
  const st = int(q.body.r, 0); if (st < 1 || st > 5) fail(400, 'Rating must be 1 to 5');
  await Q('INSERT INTO ratings VALUES($1,$2,$3,$4) ON CONFLICT(session_id,user_id) DO UPDATE SET stars=EXCLUDED.stars,comment=EXCLUDED.comment', [x.id, q.u.id, st, txt(q.body.c, 500)]); s.json({ ok: true });
});

// ---------- notes (text + photos + PDFs) ----------
r.post('/notes', auth('mentor'), async (q, s) => {
  approvedMentor(q.u); const b = q.body; need(b, 'title', 'subject');
  const n = await one('INSERT INTO notes(institute_id,author_id,branch,subject,type,title,body) VALUES($1,$2,$3,$4,$5,$6,$7) RETURNING id', [q.u.institute_id, q.u.id, q.u.branch, txt(b.subject, 60), txt(b.type, 30) || 'Notes', txt(b.title, 200), txt(b.body, 20000)]);
  s.status(201).json({ id: n.id });
});
const FT = { 'application/pdf': (b) => b.slice(0, 4).toString() === '%PDF', 'image/png': (b) => b.slice(1, 4).toString() === 'PNG', 'image/jpeg': (b) => b[0] === 0xFF && b[1] === 0xD8, 'image/webp': (b) => b.slice(0, 4).toString() === 'RIFF' && b.slice(8, 12).toString() === 'WEBP' };
r.post('/notes/:id/files', auth('mentor', 'faculty'), express.json({ limit: '8mb' }), async (q, s) => {
  const n = tenant(q, await one('SELECT * FROM notes WHERE id=$1', [q.params.id])); if (n.author_id !== q.u.id && !isStaff(q.u)) fail(403, 'Not your note');
  const mime = String(q.body.mime), chk = FT[mime]; if (!chk) fail(400, 'Only PDF, PNG, JPEG or WebP files are allowed');
  const buf = Buffer.from(String(q.body.data || ''), 'base64'); if (!buf.length || buf.length > 5 * 1024 * 1024) fail(400, 'Each file must be under 5 MB'); if (!chk(buf)) fail(400, 'The file does not match its type');
  if ((await one('SELECT COUNT(*)::int n FROM note_files WHERE note_id=$1', [n.id])).n >= 10) fail(400, 'Up to 10 files per note');
  const f = await one('INSERT INTO note_files(note_id,institute_id,filename,mime,size,data) VALUES($1,$2,$3,$4,$5,$6) RETURNING id', [n.id, n.institute_id, txt(q.body.name, 120).replace(/[^\w.\- ]/g, '_') || 'file', mime, buf.length, buf]);
  s.status(201).json({ id: f.id });
});
r.get('/notes/:id/files/:fid', auth(), async (q, s) => {
  const f = tenant(q, await one('SELECT f.*,n.status,n.author_id,n.branch FROM note_files f JOIN notes n ON n.id=f.note_id WHERE f.id=$1 AND f.note_id=$2', [q.params.fid, q.params.id]));
  if (!isStaff(q.u) && f.author_id !== q.u.id && (f.status !== 'approved' || f.branch !== q.u.branch)) fail(404, 'Not found');
  if (!paid(q.u, q.cfg)) fail(402, 'Semester pass required', 'PAYWALL');
  s.set({ 'Content-Type': f.mime, 'Content-Disposition': `${q.query.dl ? 'attachment' : 'inline'}; filename="${f.filename.replace(/"/g, '')}"`, 'X-Content-Type-Options': 'nosniff', 'Cache-Control': 'private, no-store' });
  if (f.mime !== 'application/pdf') s.set('Content-Security-Policy', "default-src 'none'; style-src 'unsafe-inline'"); s.send(f.data);
});
r.post('/notes/:id/review', auth('faculty'), async (q, s) => {
  const n = tenant(q, await one('SELECT * FROM notes WHERE id=$1', [q.params.id]));
  if (q.body.ok) await Q("UPDATE notes SET status='approved' WHERE id=$1", [n.id]); else await Q('DELETE FROM notes WHERE id=$1', [n.id]);
  await audit(q.u.id, n.institute_id, q.body.ok ? 'note.approve' : 'note.reject', 'note', n.id, { title: n.title }); s.json({ ok: true });
});

// ---------- doubts ----------
const doubt = async (q) => tenant(q, await one('SELECT * FROM doubts WHERE id=$1', [q.params.id]));
r.post('/doubts', auth('fresher', 'mentor'), async (q, s) => {
  need(q.body, 'subject', 'q'); if (txt(q.body.q, 2000).length < 10) fail(400, 'Describe your doubt in a sentence or two');
  await Q('INSERT INTO doubts(institute_id,author_id,branch,subject,question) VALUES($1,$2,$3,$4,$5)', [q.u.institute_id, q.u.id, q.u.branch, txt(q.body.subject, 60), txt(q.body.q, 2000)]); s.status(201).json({ ok: true });
});
r.post('/doubts/:id/answers', auth('mentor', 'faculty'), async (q, s) => { approvedMentor(q.u); const d = await doubt(q); need(q.body, 't'); await Q('INSERT INTO answers(doubt_id,author_id,body) VALUES($1,$2,$3)', [d.id, q.u.id, txt(q.body.t, 3000)]); s.status(201).json({ ok: true }); });
r.post('/doubts/:id/escalate', auth('fresher', 'mentor'), async (q, s) => { const d = await doubt(q); await Q('UPDATE doubts SET escalated=TRUE WHERE id=$1', [d.id]); s.json({ ok: true }); });
r.post('/doubts/:id/resolve', auth(), async (q, s) => { const d = await doubt(q); if (d.author_id !== q.u.id && !isStaff(q.u)) fail(403, 'Only the author or a teacher can resolve this'); await Q('UPDATE doubts SET resolved=TRUE WHERE id=$1', [d.id]); s.json({ ok: true }); });
r.delete('/doubts/:id', auth('faculty'), async (q, s) => { const d = await doubt(q); await Q('DELETE FROM doubts WHERE id=$1', [d.id]); await audit(q.u.id, d.institute_id, 'doubt.delete', 'doubt', d.id, {}); s.json({ ok: true }); });

// ---------- attendance, tasks, personal notes ----------
r.post('/timetable', auth('fresher', 'mentor', 'faculty'), async (q, s) => {
  const b = q.body, st = isStaff(q.u); need(b, 'subject', 'date'); if (!/^\d{4}-\d{2}-\d{2}$/.test(b.date)) fail(400, 'Invalid date');
  const uid = st ? int(b.uid, 0) : q.u.id, sub = txt(b.subject, 60);
  if (st) tenant(q, await one("SELECT institute_id FROM users WHERE id=$1 AND role IN('fresher','mentor')", [uid]));
  for (let i = 0; i < clamp(int(b.repeat, 1), 1, 20); i++) { const d = new Date(b.date + 'T00:00:00Z'); d.setUTCDate(d.getUTCDate() + 7 * i);
    await Q('INSERT INTO timetable(user_id,subject,date,time) VALUES($1,$2,$3,$4)', [uid, sub, d.toISOString().slice(0, 10), txt(b.time, 5) || '10:00']); }
  if (!st) await Q('UPDATE users SET subs=subs||to_jsonb($2::text) WHERE id=$1 AND subs IS NOT NULL AND NOT (subs ? $2)', [uid, sub]);
  s.status(201).json({ ok: true });
});
r.post('/timetable/markall', auth('faculty'), async (q, s) => { const uid = int(q.body.uid, 0); tenant(q, await one('SELECT institute_id FROM users WHERE id=$1', [uid])); await Q("UPDATE timetable SET status='p' WHERE user_id=$1 AND date=$2 AND status=''", [uid, String(q.body.date)]); s.json({ ok: true }); });
const ownRow = async (q, t) => {
  const e = await one(`SELECT * FROM ${t} WHERE id=$1`, [q.params.id]); if (!e) fail(404, 'Not found');
  if (e.user_id !== q.u.id) { if (t !== 'timetable' || !isStaff(q.u)) fail(403, 'Not yours'); tenant(q, await one('SELECT institute_id FROM users WHERE id=$1', [e.user_id])); } return e;
};
r.patch('/timetable/:id', auth(), async (q, s) => { const e = await ownRow(q, 'timetable'); if (!['', 'p', 'a', 'c'].includes(q.body.st)) fail(400, 'Bad status'); await Q('UPDATE timetable SET status=$2 WHERE id=$1', [e.id, q.body.st]); s.json({ ok: true }); });
r.delete('/timetable/:id', auth(), async (q, s) => { const e = await ownRow(q, 'timetable'); await Q('DELETE FROM timetable WHERE id=$1', [e.id]); s.json({ ok: true }); });
r.post('/tasks', auth('fresher', 'mentor'), async (q, s) => { need(q.body, 't'); await Q('INSERT INTO tasks(user_id,title,due) VALUES($1,$2,$3)', [q.u.id, txt(q.body.t, 200), txt(q.body.due, 10)]); s.status(201).json({ ok: true }); });
r.patch('/tasks/:id', auth('fresher', 'mentor'), async (q, s) => { const e = await ownRow(q, 'tasks'); await Q('UPDATE tasks SET done=NOT done WHERE id=$1', [e.id]); s.json({ ok: true }); });
r.delete('/tasks/:id', auth('fresher', 'mentor'), async (q, s) => { const e = await ownRow(q, 'tasks'); await Q('DELETE FROM tasks WHERE id=$1', [e.id]); s.json({ ok: true }); });
r.post('/pnotes', auth('fresher', 'mentor'), async (q, s) => { await Q('INSERT INTO pnotes(user_id,title,body) VALUES($1,$2,$3)', [q.u.id, txt(q.body.title, 120) || 'Untitled', txt(q.body.body, 5000)]); s.status(201).json({ ok: true }); });
r.delete('/pnotes/:id', auth('fresher', 'mentor'), async (q, s) => { const e = await ownRow(q, 'pnotes'); await Q('DELETE FROM pnotes WHERE id=$1', [e.id]); s.json({ ok: true }); });

// ---------- teacher schedule, mentor approval ----------
r.post('/schedule', auth('faculty'), async (q, s) => { await Q("INSERT INTO schedule(institute_id,teacher_id,day,from_t,to_t,label) VALUES($1,$2,'Mon','16:00','17:00','Office hours')", [q.u.institute_id, q.u.id]); s.status(201).json({ ok: true }); });
r.patch('/schedule/:id', auth('faculty'), async (q, s) => {
  const col = { day: 'day', from: 'from_t', to: 'to_t', label: 'label' }[q.body.f]; if (!col) fail(400, 'Bad field'); tenant(q, await one('SELECT institute_id FROM schedule WHERE id=$1', [q.params.id]));
  await Q(`UPDATE schedule SET ${col}=$2 WHERE id=$1`, [q.params.id, txt(q.body.v, 80)]); s.json({ ok: true });
});
r.delete('/schedule/:id', auth('faculty'), async (q, s) => { tenant(q, await one('SELECT institute_id FROM schedule WHERE id=$1', [q.params.id])); await Q('DELETE FROM schedule WHERE id=$1', [q.params.id]); s.json({ ok: true }); });
r.post('/mentors/:id/:act(approve|decline)', auth('faculty'), async (q, s) => {
  const m = tenant(q, await one("SELECT * FROM users WHERE id=$1 AND role='mentor'", [q.params.id]));
  if (q.params.act === 'approve') await Q('UPDATE users SET approved=TRUE,updated_at=now() WHERE id=$1', [m.id]); else if (!m.approved) await Q('DELETE FROM users WHERE id=$1', [m.id]);
  await audit(q.u.id, m.institute_id, 'mentor.' + q.params.act, 'user', m.id, {}); s.json({ ok: true });
});

// ---------- institute manager and developer administration ----------
const ADM = { users: ['users', { name: 'name', role: 'role', branch: 'branch', account_status: 'account_status' }], sessions: ['sessions', { title: 'title', subject: 'subject' }], notes: ['notes', { title: 'title', status: 'status' }], doubts: ['doubts', { q: 'question' }] };
async function admTarget(q) {
  const a = ADM[q.params.col]; if (!a) fail(400, 'Bad collection'); const row = tenant(q, await one(`SELECT * FROM ${a[0]} WHERE id=$1`, [q.params.id]));
  if (a[0] === 'users') { if (row.role === 'dev') fail(403, 'The developer account cannot be changed here'); if (q.u.role !== 'dev' && row.role === 'manager') fail(403, 'Not allowed'); if (row.id === q.u.id) fail(400, 'You cannot change your own account here'); }
  return { a, row };
}
r.patch('/admin/:col/:id', auth('manager'), async (q, s) => {
  const { a, row } = await admTarget(q), col = a[1][q.body.f]; if (!col) fail(400, 'Bad field'); const v = txt(q.body.v, 300);
  if (col === 'role' && !(['fresher', 'mentor', 'faculty'].includes(v) || (q.u.role === 'dev' && v === 'manager'))) fail(400, 'Invalid role');
  if (col === 'account_status' && !['active', 'suspended'].includes(v)) fail(400, 'Invalid status'); if (col === 'status' && !['approved', 'pending'].includes(v)) fail(400, 'Invalid status');
  try { await Q(`UPDATE ${a[0]} SET ${col}=$2${a[0] === 'users' ? ',updated_at=now()' : ''} WHERE id=$1`, [row.id, v]); } catch (e) { if (e.code === '23505') fail(409, 'This institute already has a manager'); throw e; }
  await audit(q.u.id, row.institute_id, 'admin.update', a[0], row.id, { field: col, value: col === 'question' ? '(edited)' : v }); s.json({ ok: true });
});
r.delete('/admin/:col/:id', auth('manager'), async (q, s) => { const { a, row } = await admTarget(q); await Q(`DELETE FROM ${a[0]} WHERE id=$1`, [row.id]); await audit(q.u.id, row.institute_id, 'admin.delete', a[0], row.id, {}); s.json({ ok: true }); });
r.put('/admin/institute-settings', auth('manager'), async (q, s) => {
  const inst = await getInst(q.u.role === 'dev' ? q.body.institute_id : q.u.institute_id); if (!inst) fail(404, 'Not found'); const st = { ...inst.settings };
  for (const k of ['subj', 'labels']) if (q.body[k] && typeof q.body[k] === 'object') st[k] = q.body[k];
  await Q('UPDATE institutes SET settings=$2::jsonb,updated_at=now() WHERE id=$1', [inst.id, JSON.stringify(st)]); await audit(q.u.id, inst.id, 'institute.settings', 'institute', inst.id, {}); s.json({ ok: true });
});
const mkInvite = async (q, inst, email, role) => {
  if (!inst) fail(404, 'Choose an institute'); if (!domainOk(email, inst.teacher_email_domains)) fail(400, "The email must use one of this institute's approved teacher domains");
  if (role === 'manager' && await one("SELECT 1 FROM users WHERE institute_id=$1 AND role='manager'", [inst.id])) fail(409, 'This institute already has a manager');
  await Q('UPDATE invites SET expires_at=now() WHERE institute_id=$1 AND role=$2 AND email=$3 AND used_at IS NULL', [inst.id, role, email]);
  const secret = crypto.randomBytes(12).toString('base64url');
  await Q("INSERT INTO invites(institute_id,email,role,secret_hash,expires_at,created_by) VALUES($1,$2,$3,$4,now()+interval '7 days',$5)", [inst.id, email, role, hmac(E.JWT_SECRET, secret), q.u.id]);
  await audit(q.u.id, inst.id, 'invite.create', 'invite', email, { role }); return (role === 'faculty' ? `TR-${inst.id}X-` : `MNG-${inst.id}Y-`) + secret;
};
r.post('/admin/teacher-invites', auth('manager'), async (q, s) => { const inst = await getInst(q.u.role === 'dev' ? q.body.institute_id : q.u.institute_id); s.json({ credential: await mkInvite(q, inst, normEmail(q.body.email), 'faculty') }); });
r.post('/dev/manager-invites', auth('dev'), async (q, s) => s.json({ credential: await mkInvite(q, await getInst(q.body.institute_id), normEmail(q.body.email), 'manager') }));
r.get('/dev/institutes', auth('dev'), async (q, s) => s.json(await Q('SELECT * FROM institutes ORDER BY id')));
r.patch('/dev/institutes/:id', auth('dev'), async (q, s) => {
  const i = await getInst(q.params.id); if (!i) fail(404, 'Not found'); const b = q.body, status = b.status ?? i.status; if (!['active', 'pending_verification', 'inactive'].includes(status)) fail(400, 'Bad status');
  const sd = b.student_email_domains != null ? domains(b.student_email_domains) : i.student_email_domains, td = b.teacher_email_domains != null ? domains(b.teacher_email_domains) : i.teacher_email_domains;
  if (status === 'active' && !sd.length) fail(400, 'Add at least one verified student email domain before activating');
  await Q('UPDATE institutes SET official_name=$2,display_name=$3,student_email_domains=$4,teacher_email_domains=$5,manager_config=$6::jsonb,status=$7,updated_at=now() WHERE id=$1',
    [i.id, txt(b.official_name ?? i.official_name, 200), txt(b.display_name ?? i.display_name, 80), sd, td, JSON.stringify(b.manager_config ?? i.manager_config), status]);
  await audit(q.u.id, i.id, 'institute.update', 'institute', i.id, { status, student_email_domains: sd, teacher_email_domains: td }); s.json({ ok: true });
});
r.post('/dev/institutes', auth('dev'), async (q, s) => {
  const b = q.body; need(b, 'display_name', 'official_name'); const id = (await one('SELECT COALESCE(MAX(id),0)+1 id FROM institutes')).id;
  await Q("INSERT INTO institutes(id,official_name,display_name,student_email_domains,teacher_email_domains,status) VALUES($1,$2,$3,$4,$5,'pending_verification')", [id, txt(b.official_name, 200), txt(b.display_name, 80), domains(b.student_email_domains), domains(b.teacher_email_domains || b.student_email_domains)]);
  await audit(q.u.id, id, 'institute.create', 'institute', id, {}); s.status(201).json({ id });
});
r.put('/admin/config', auth('dev'), async (q, s) => {
  const k = q.body.key; if (!['name', 'tagline', 'fee', 'labels', 'subj', 'semester'].includes(k)) fail(400, 'Bad key');
  await Q('INSERT INTO config(key,value) VALUES($1,$2::jsonb) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value', [k, JSON.stringify(q.body.value)]); await audit(q.u.id, null, 'config.update', 'config', k, {}); s.json({ ok: true });
});
r.get('/audit', auth('manager'), async (q, s) => s.json(await Q('SELECT a.id,a.action,a.target_type,a.target_id,a.timestamp,a.metadata,a.institute_id,u.name actor FROM audit_logs a LEFT JOIN users u ON u.id=a.actor_user_id WHERE $1::boolean OR a.institute_id=$2 ORDER BY a.id DESC LIMIT 200', [q.u.role === 'dev', q.u.institute_id])));

app.use('/api', (q, s) => s.status(404).json({ error: 'Not found' }));
app.use((e, q, s, n) => { if (!e.status) console.error(e.message); s.status(e.status || 500).json({ error: e.status ? e.message : 'Server error', code: e.code }); });

async function provisionDev() {
  const email = normEmail(E.DEV_EMAIL), pw = E.DEV_PASSWORD; if (!pwOk(pw, email)) throw new Error('DEV_PASSWORD must be 8+ characters with a letter and a number');
  if (await one("SELECT 1 FROM users WHERE role='dev'")) throw new Error('A developer account already exists');
  await Q("INSERT INTO users(name,email,pass_hash,role,institute_id,branch,year) VALUES('Developer',$1,$2,'dev',NULL,'',0)", [email, await bcrypt.hash(pw, 12)]);
  console.log(`Developer account created for ${email}. Remove DEV_PASSWORD from .env now.`);
}
(async () => {
  await pool.query(SCHEMA);
  for (const [id, d, o] of NITS) await Q("INSERT INTO institutes(id,official_name,display_name,student_email_domains,teacher_email_domains) VALUES($1,$2,$3,$4,$4) ON CONFLICT(id) DO NOTHING", [id, o, d, id === 23 ? ['nitsri.ac.in'] : []]);
  if (process.argv.includes('--provision-dev')) { await provisionDev(); process.exit(0); }
  app.listen(E.PORT || 3000, () => console.log('PeerLadder running on port ' + (E.PORT || 3000)));
})().catch(e => { console.error(e.message); process.exit(1); });
