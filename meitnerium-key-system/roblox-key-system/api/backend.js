'use strict';

// Meitnerium secure backend (API-compatible with the ASP.NET Core backend).
// Uses the existing EthioDeploy project's PostgreSQL pool; no extra project or
// card required. All authorization decisions happen here from database state.

const crypto = require('crypto');
const express = require('express');

const ACCESS_MINUTES = 15;
const REFRESH_DAYS = 7;

function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const key = crypto.pbkdf2Sync(password, salt, 600_000, 32, 'sha256');
  return `pbkdf2-sha256$600000$${salt.toString('base64')}$${key.toString('base64')}`;
}

function verifyPassword(password, stored) {
  const p = String(stored || '').split('$');
  if (p.length !== 4 || p[0] !== 'pbkdf2-sha256') return false;
  const iterations = Number(p[1]);
  if (!Number.isInteger(iterations) || iterations < 100_000) return false;
  try {
    const salt = Buffer.from(p[2], 'base64');
    const expected = Buffer.from(p[3], 'base64');
    const actual = crypto.pbkdf2Sync(password, salt, iterations, expected.length, 'sha256');
    return expected.length === actual.length && crypto.timingSafeEqual(actual, expected);
  } catch { return false; }
}

const DummyHash = 'pbkdf2-sha256$600000$AAAAAAAAAAAAAAAAAAAAAA==$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=';
const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');
const randomToken = (bytes = 48) => crypto.randomBytes(bytes).toString('hex');
const ipHash = (ip, pepper) => crypto.createHmac('sha256', pepper).update(String(ip || 'unknown')).digest('hex').slice(0, 16);
const uaHash = (ua, pepper) => ua ? crypto.createHmac('sha256', pepper).update(String(ua)).digest('hex').slice(0, 16) : null;

const SCHEMA = `
CREATE TABLE IF NOT EXISTS meitnerium_users (
  id uuid PRIMARY KEY, username text NOT NULL UNIQUE, email text NOT NULL UNIQUE,
  password_hash text NOT NULL, status text NOT NULL DEFAULT 'active',
  is_admin boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz
);
CREATE TABLE IF NOT EXISTS meitnerium_sessions (
  id uuid PRIMARY KEY, user_id uuid NOT NULL REFERENCES meitnerium_users(id) ON DELETE CASCADE,
  token_hash text NOT NULL UNIQUE, created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL, revoked_at timestamptz,
  user_agent_hash text, ip_hash text
);
CREATE INDEX IF NOT EXISTS meitnerium_sessions_user_idx ON meitnerium_sessions(user_id);
CREATE TABLE IF NOT EXISTS meitnerium_refresh_tokens (
  id uuid PRIMARY KEY, user_id uuid NOT NULL REFERENCES meitnerium_users(id) ON DELETE CASCADE,
  session_id uuid NOT NULL REFERENCES meitnerium_sessions(id) ON DELETE CASCADE,
  token_hash text NOT NULL UNIQUE, created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL, revoked_at timestamptz, replaced_by_hash text
);
CREATE INDEX IF NOT EXISTS meitnerium_refresh_session_idx ON meitnerium_refresh_tokens(session_id);
CREATE TABLE IF NOT EXISTS meitnerium_settings (
  id uuid PRIMARY KEY, user_id uuid NOT NULL REFERENCES meitnerium_users(id) ON DELETE CASCADE,
  name text NOT NULL, value text NOT NULL, updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (user_id, name)
);
CREATE TABLE IF NOT EXISTS meitnerium_audit_logs (
  id uuid PRIMARY KEY, user_id uuid REFERENCES meitnerium_users(id) ON DELETE SET NULL,
  action text NOT NULL, metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
  ip_hash text, timestamp timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS meitnerium_audit_ts_idx ON meitnerium_audit_logs(timestamp);
CREATE TABLE IF NOT EXISTS meitnerium_licenses (
  id uuid PRIMARY KEY, user_id uuid NOT NULL REFERENCES meitnerium_users(id) ON DELETE CASCADE,
  plan text NOT NULL DEFAULT 'standard', status text NOT NULL DEFAULT 'inactive',
  created_at timestamptz NOT NULL DEFAULT now(), expires_at timestamptz
);
CREATE INDEX IF NOT EXISTS meitnerium_licenses_user_idx ON meitnerium_licenses(user_id);
CREATE TABLE IF NOT EXISTS meitnerium_update_reports (
  id uuid PRIMARY KEY, event text NOT NULL, from_version text NOT NULL DEFAULT '',
  to_version text NOT NULL DEFAULT '', status text NOT NULL DEFAULT 'ok',
  ip_hash text, user_agent_hash text, details jsonb NOT NULL DEFAULT '{}'::jsonb,
  timestamp timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS meitnerium_update_reports_ts_idx ON meitnerium_update_reports(timestamp);
CREATE TABLE IF NOT EXISTS meitnerium_subscriptions (
  id uuid PRIMARY KEY, user_id uuid NOT NULL REFERENCES meitnerium_users(id) ON DELETE CASCADE,
  license_id uuid NOT NULL REFERENCES meitnerium_licenses(id) ON DELETE CASCADE,
  provider text NOT NULL, external_reference text NOT NULL,
  status text NOT NULL DEFAULT 'active', current_period_end timestamptz,
  UNIQUE (provider, external_reference)
);
`;

function canonicalManifest(version, sha, pkg, publishedAt) {
  return [version, String(sha).toLowerCase(), pkg, publishedAt].join('\n');
}

function signManifest(manifest, privatePem) {
  const data = Buffer.from(canonicalManifest(
    manifest.version, manifest.sha256, manifest.package, manifest.publishedAt), 'utf8');
  return crypto.sign('sha256', data, {
    key: privatePem.replace(/\\n/g, '\n'),
    padding: crypto.constants.RSA_PKCS1_PSS_PADDING,
    saltLength: crypto.constants.RSA_PSS_SALTLEN_DIGEST
  }).toString('base64');
}

function registerBackendRoutes(app, pool) {
  const pepper = process.env.IP_PEPPER || crypto.createHmac('sha256', String(process.env.SESSION_SECRET || 'dev'))
    .update('meitnerium:ip-pepper:v1').digest('hex');
  const jwtSecret = process.env.JWT_SECRET || crypto.createHmac('sha256', String(process.env.SESSION_SECRET || 'dev'))
    .update('meitnerium:jwt-secret:v1').digest();
  const issuer = process.env.JWT_ISSUER || 'meitnerium';
  const audience = process.env.JWT_AUDIENCE || 'meitnerium-client';

  const audit = (userId, action, metadata = {}) =>
    pool.query('INSERT INTO meitnerium_audit_logs(id,user_id,action,metadata,ip_hash) VALUES($1,$2,$3,$4::jsonb,$5)',
      [crypto.randomUUID(), userId || null, action, JSON.stringify(metadata).slice(0, 4000), null])
      .catch(() => {});

  const signJwt = (user, sessionId) => {
    const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
    const now = Math.floor(Date.now() / 1000);
    const payload = Buffer.from(JSON.stringify({
      sub: user.id, unique_name: user.username, sid: sessionId,
      role: user.is_admin ? 'admin' : 'user', jti: crypto.randomUUID(),
      iss: issuer, aud: audience, nbf: now, exp: now + ACCESS_MINUTES * 60
    })).toString('base64url');
    const data = `${header}.${payload}`;
    const sig = crypto.createHmac('sha256', jwtSecret).update(data).digest('base64url');
    return `${data}.${sig}`;
  };

  const verifyJwt = (token) => {
    try {
      const parts = String(token || '').split('.');
      if (parts.length !== 3) return null;
      const expected = crypto.createHmac('sha256', jwtSecret).update(`${parts[0]}.${parts[1]}`).digest();
      const actual = Buffer.from(parts[2], 'base64url');
      if (expected.length !== actual.length || !crypto.timingSafeEqual(expected, actual)) return null;
      const p = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
      if (p.exp <= Math.floor(Date.now() / 1000) || p.iss !== issuer || p.aud !== audience) return null;
      return p;
    } catch { return null; }
  };

  const requireAuth = (req, res, next) => {
    const p = verifyJwt(String(req.headers.authorization || '').replace(/^Bearer\s+/i, ''));
    if (!p) return res.status(401).json({ error: 'Invalid or expired access token.', code: 'unauthorized' });
    req.auth = p;
    next();
  };
  const requireAdmin = (req, res, next) =>
    req.auth.role === 'admin' ? next() : res.status(403).json({ error: 'Admin access required.', code: 'forbidden' });

  const profile = (u) => ({ id: u.id, username: u.username, email: u.email, isAdmin: !!u.is_admin, createdAt: u.created_at });
  const issueSession = async (user, req) => {
    const now = new Date();
    const sid = crypto.randomUUID();
    const expires = new Date(now.getTime() + REFRESH_DAYS * 86400_000);
    const refresh = randomToken();
    await pool.query(
      'INSERT INTO meitnerium_sessions(id,user_id,token_hash,created_at,expires_at,ip_hash,user_agent_hash) VALUES($1,$2,$3,$4,$5,$6,$7)',
      [sid, user.id, sha256(randomToken()), now, expires, ipHash(req.ip, pepper), uaHash(req.headers['user-agent'], pepper)]);
    await pool.query(
      'INSERT INTO meitnerium_refresh_tokens(id,user_id,session_id,token_hash,created_at,expires_at) VALUES($1,$2,$3,$4,$5,$6)',
      [crypto.randomUUID(), user.id, sid, sha256(refresh), now, expires]);
    return {
      accessToken: signJwt(user, sid), refreshToken: refresh,
      accessExpiresAt: new Date(now.getTime() + ACCESS_MINUTES * 60_000).toISOString(),
      refreshExpiresAt: expires.toISOString(), user: profile(user)
    };
  };

  // Fixed-window rate limiters (per client IP).
  const windows = new Map();
  const limit = (bucket, max, ms) => (req, res, next) => {
    const key = `${bucket}:${ipHash(req.ip, pepper)}`;
    const now = Date.now();
    const w = windows.get(key);
    if (!w || now >= w.reset) { windows.set(key, { count: 1, reset: now + ms }); return next(); }
    if (w.count >= max) return res.status(429).json({ error: 'Too many requests.', code: 'rate_limited' });
    w.count++;
    return next();
  };
  const authLimit = limit('auth', 12, 300_000);
  const apiLimit = limit('api', 180, 60_000);

  const router = express.Router();
  router.use(express.json({ limit: '64kb' }));

  router.get('/health', async (_req, res) => {
    try { await pool.query('SELECT 1'); res.json({ ok: true }); }
    catch { res.status(503).json({ ok: false }); }
  });

  router.post('/auth/register', authLimit, async (req, res) => {
    try {
      const username = String(req.body?.username || '').trim();
      const email = String(req.body?.email || '').trim().toLowerCase();
      const password = String(req.body?.password || '');
      if (username.length < 3 || username.length > 32 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || password.length < 10 || password.length > 128)
        return res.status(400).json({ error: 'Invalid request.', code: 'bad_request' });
      const exists = await pool.query('SELECT 1 FROM meitnerium_users WHERE lower(username)=lower($1) OR email=$2', [username, email]);
      if (exists.rowCount) return res.status(409).json({ error: 'Username or email already in use.', code: 'conflict' });
      const user = { id: crypto.randomUUID(), username, email, is_admin: false, created_at: new Date().toISOString() };
      await pool.query('INSERT INTO meitnerium_users(id,username,email,password_hash,status) VALUES($1,$2,$3,$4,$5)',
        [user.id, username, email, hashPassword(password), 'active']);
      await audit(user.id, 'auth.register', { username });
      res.json(await issueSession(user, req));
    } catch (e) { console.error('[api] register', e.message); res.status(500).json({ error: 'An internal error occurred.', code: 'internal_error' }); }
  });

  router.post('/auth/login', authLimit, async (req, res) => {
    try {
      const id = String(req.body?.identifier || '').trim().toLowerCase();
      const password = String(req.body?.password || '');
      const r = await pool.query('SELECT * FROM meitnerium_users WHERE lower(username)=$1 OR email=$1 LIMIT 1', [id]);
      const user = r.rows[0];
      const ok = verifyPassword(password, user?.password_hash || DummyHash);
      if (!user || !ok || user.status !== 'active')
        return res.status(401).json({ error: 'Invalid credentials.', code: 'invalid_credentials' });
      await audit(user.id, 'auth.login');
      res.json(await issueSession(user, req));
    } catch (e) { console.error('[api] login', e.message); res.status(500).json({ error: 'An internal error occurred.', code: 'internal_error' }); }
  });

  router.post('/auth/refresh', apiLimit, async (req, res) => {
    try {
      const h = sha256(String(req.body?.refreshToken || ''));
      const r = await pool.query(`SELECT t.id AS token_id, t.user_id, t.session_id, t.expires_at, t.revoked_at,
          s.expires_at AS session_expires, s.revoked_at AS session_revoked,
          u.username, u.email, u.is_admin, u.status AS user_status
          FROM meitnerium_refresh_tokens t
          JOIN meitnerium_sessions s ON s.id = t.session_id
          JOIN meitnerium_users u ON u.id = t.user_id
          WHERE t.token_hash = $1 LIMIT 1`, [h]);
      const row = r.rows[0];
      const now = new Date();
      if (!row || row.revoked_at || row.expires_at <= now || row.session_revoked || row.session_expires <= now || row.user_status !== 'active')
        return res.status(401).json({ error: 'Invalid or expired refresh session.', code: 'invalid_session' });
      const raw = randomToken();
      const nextHash = sha256(raw);
      await pool.query('UPDATE meitnerium_refresh_tokens SET revoked_at=$1, replaced_by_hash=$2 WHERE id=$3', [now, nextHash, row.token_id]);
      const expires = new Date(now.getTime() + REFRESH_DAYS * 86400_000);
      await pool.query('INSERT INTO meitnerium_refresh_tokens(id,user_id,session_id,token_hash,created_at,expires_at) VALUES($1,$2,$3,$4,$5,$6)',
        [crypto.randomUUID(), row.user_id, row.session_id, nextHash, now, expires]);
      await audit(row.user_id, 'auth.refresh_rotate', { sid: row.session_id });
      const user = { id: row.user_id, username: row.username, email: row.email, is_admin: row.is_admin };
      res.json({
        accessToken: signJwt(user, row.session_id), refreshToken: raw,
        accessExpiresAt: new Date(now.getTime() + ACCESS_MINUTES * 60_000).toISOString(),
        refreshExpiresAt: expires.toISOString(), user: profile(user)
      });
    } catch (e) { console.error('[api] refresh', e.message); res.status(500).json({ error: 'An internal error occurred.', code: 'internal_error' }); }
  });

  router.post('/auth/revoke', apiLimit, async (req, res) => {
    try {
      const h = sha256(String(req.body?.refreshToken || ''));
      const r = await pool.query('SELECT * FROM meitnerium_refresh_tokens WHERE token_hash=$1', [h]);
      if (r.rows[0]) {
        const now = new Date();
        await pool.query('UPDATE meitnerium_refresh_tokens SET revoked_at=COALESCE(revoked_at,$1) WHERE id=$2', [now, r.rows[0].id]);
        await pool.query('UPDATE meitnerium_sessions SET revoked_at=COALESCE(revoked_at,$1) WHERE id=$2', [now, r.rows[0].session_id]);
        await audit(r.rows[0].user_id, 'auth.revoke', { sid: r.rows[0].session_id });
      }
      res.status(204).end();
    } catch (e) { console.error('[api] revoke', e.message); res.status(500).json({ error: 'An internal error occurred.', code: 'internal_error' }); }
  });

  router.get('/auth/me', requireAuth, async (req, res) => {
    try {
      const r = await pool.query('SELECT id,username,email,is_admin,created_at FROM meitnerium_users WHERE id=$1', [req.auth.sub]);
      if (!r.rows[0]) return res.status(401).json({ error: 'Account not found.', code: 'unauthorized' });
      res.json(profile(r.rows[0]));
    } catch { res.status(500).json({ error: 'An internal error occurred.', code: 'internal_error' }); }
  });

  router.get('/settings', requireAuth, apiLimit, async (req, res) => {
    try {
      const r = await pool.query('SELECT name,value,updated_at FROM meitnerium_settings WHERE user_id=$1 ORDER BY name', [req.auth.sub]);
      res.json(r.rows.map(s => ({ name: s.name, value: s.value, updatedAt: s.updated_at })));
    } catch { res.status(500).json({ error: 'An internal error occurred.', code: 'internal_error' }); }
  });

  router.put('/settings/:name', requireAuth, apiLimit, async (req, res) => {
    try {
      const name = String(req.params.name || '').slice(0, 64);
      const value = String(req.body?.value ?? '');
      if (!name || value.length > 8192 || (req.body?.name && req.body.name !== name))
        return res.status(400).json({ error: 'Invalid request.', code: 'bad_request' });
      const r = await pool.query(`INSERT INTO meitnerium_settings(id,user_id,name,value,updated_at)
          VALUES($1,$2,$3,$4,now()) ON CONFLICT (user_id,name) DO UPDATE SET value=EXCLUDED.value, updated_at=now()
          RETURNING name,value,updated_at`, [crypto.randomUUID(), req.auth.sub, name, value]);
      await audit(req.auth.sub, 'settings.upsert', { setting: name });
      res.json({ name: r.rows[0].name, value: r.rows[0].value, updatedAt: r.rows[0].updated_at });
    } catch { res.status(500).json({ error: 'An internal error occurred.', code: 'internal_error' }); }
  });

  router.delete('/settings/:name', requireAuth, apiLimit, async (req, res) => {
    try {
      const r = await pool.query('DELETE FROM meitnerium_settings WHERE user_id=$1 AND name=$2', [req.auth.sub, req.params.name]);
      if (!r.rowCount) return res.status(404).json({ error: 'Setting not found.', code: 'not_found' });
      await audit(req.auth.sub, 'settings.delete', { setting: req.params.name });
      res.status(204).end();
    } catch { res.status(500).json({ error: 'An internal error occurred.', code: 'internal_error' }); }
  });

  router.get('/licenses/me', requireAuth, apiLimit, async (req, res) => {
    try {
      const r = await pool.query(`SELECT id,plan,status,expires_at FROM meitnerium_licenses
          WHERE user_id=$1 AND status='active' ORDER BY expires_at DESC NULLS LAST LIMIT 1`, [req.auth.sub]);
      if (!r.rows[0]) return res.json({ status: 'none' });
      const l = r.rows[0];
      res.json({ id: l.id, plan: l.plan,
        status: l.expires_at && new Date(l.expires_at) <= new Date() ? 'expired' : 'active',
        expiresAt: l.expires_at });
    } catch { res.status(500).json({ error: 'An internal error occurred.', code: 'internal_error' }); }
  });

  router.post('/admin/licenses', requireAuth, requireAdmin, apiLimit, async (req, res) => {
    try {
      const userId = String(req.body?.userId || '');
      const plan = String(req.body?.plan || 'standard').slice(0, 32).toLowerCase();
      const days = Math.max(0, Math.min(3650, Number(req.body?.durationDays ?? 30)));
      const u = await pool.query('SELECT 1 FROM meitnerium_users WHERE id=$1', [userId]);
      if (!u.rowCount) return res.status(400).json({ error: 'User not found.', code: 'bad_request' });
      const expires = days > 0 ? new Date(Date.now() + days * 86400_000).toISOString() : null;
      const r = await pool.query(`INSERT INTO meitnerium_licenses(id,user_id,plan,status,expires_at)
          VALUES($1,$2,$3,'active',$4) RETURNING id,plan,status,expires_at`, [crypto.randomUUID(), userId, plan, expires]);
      await audit(userId, 'license.grant', { plan, days });
      res.status(201).json({ id: r.rows[0].id, plan: r.rows[0].plan, status: 'active', expiresAt: r.rows[0].expires_at });
    } catch { res.status(500).json({ error: 'An internal error occurred.', code: 'internal_error' }); }
  });

  router.get('/releases/manifest', apiLimit, (_req, res) => {
    const version = process.env.RELEASE_VERSION || '';
    const sha = process.env.RELEASE_SHA256 || '';
    const pkg = process.env.RELEASE_PACKAGE_URL || '';
    const key = process.env.RELEASE_PRIVATE_KEY_PEM || '';
    if (!/^\d+\.\d+\.\d+$/.test(version) || !/^[a-fA-F0-9]{64}$/.test(sha) || !/^https?:\/\//.test(pkg) || !key)
      return res.status(503).json({ error: 'Release channel not configured.', code: 'release_not_configured' });
    const manifest = { version, sha256: sha.toLowerCase(), package: pkg, publishedAt: new Date().toISOString() };
    try {
      manifest.signature = signManifest(manifest, key);
      manifest.algorithm = 'RSA-PSS-SHA256';
      res.set('Cache-Control', 'no-store');
      res.json(manifest);
    } catch {
      res.status(503).json({ error: 'Release signing key invalid.', code: 'signing_error' });
    }
  });

  // Client update telemetry (non-sensitive; no credentials or raw IPs stored).
  router.post('/releases/report', apiLimit, async (req, res) => {
    const allowed = new Set(['check', 'deferred', 'update_applied', 'startup']);
    const event = String(req.body?.event || '');
    const from = String(req.body?.fromVersion || '').slice(0, 24);
    const to = String(req.body?.toVersion || '').slice(0, 24);
    if (!allowed.has(event)) return res.status(400).json({ error: 'Invalid event.', code: 'bad_request' });
    try {
      await pool.query(
        'INSERT INTO meitnerium_update_reports(id,event,from_version,to_version,status,ip_hash,user_agent_hash,details) VALUES($1,$2,$3,$4,$5,$6,$7,$8::jsonb)',
        [crypto.randomUUID(), event, from, to, 'ok', ipHash(req.ip, pepper), uaHash(req.headers['user-agent'], pepper),
         JSON.stringify({ client: String(req.headers['x-client-version'] || '').slice(0, 24) })]);
      console.log(`[update-report] ${event} ${from || '-'} -> ${to || '-'}`);
      res.json({ ok: true });
    } catch (e) { console.error('[api] update report', e.message); res.status(500).json({ error: 'An internal error occurred.', code: 'internal_error' }); }
  });

  router.get('/admin/update-reports', requireAuth, requireAdmin, apiLimit, async (_req, res) => {
    try {
      const r = await pool.query(
        'SELECT event,from_version,to_version,status,ip_hash,timestamp FROM meitnerium_update_reports ORDER BY timestamp DESC LIMIT 100');
      res.json(r.rows);
    } catch { res.status(500).json({ error: 'An internal error occurred.', code: 'internal_error' }); }
  });

  app.use('/api', router);

  // Apply schema at startup (never during build; DB isn't reachable then).
  pool.query(SCHEMA).catch(e => console.error('[api] schema init failed:', e.message));
}

module.exports = { registerBackendRoutes, hashPassword, verifyPassword, canonicalManifest, signManifest };
