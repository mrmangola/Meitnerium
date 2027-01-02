'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const express = require('express');
const { registerBackendRoutes, hashPassword, verifyPassword, canonicalManifest, signManifest } = require('./backend');

function fakePool() {
  const rows = { users: [], sessions: [], tokens: [], settings: [], licenses: [], audit: [], reports: [] };
  const rowMatches = (row, where) => Object.entries(where).every(([k, v]) =>
    String(row[k]?.toISOString?.() ?? row[k]) === String(v?.toISOString?.() ?? v));
  return {
    rows,
    async query(sql, params = []) {
      const s = sql.trim();
      if (s === 'SELECT 1' || s.startsWith('CREATE TABLE') || s.startsWith('CREATE INDEX'))
        return { rows: [], rowCount: 0 };
      if (s.startsWith('INSERT INTO meitnerium_audit_logs')) { rows.audit.push(params); return { rowCount: 1 }; }
      if (s.startsWith('INSERT INTO meitnerium_update_reports')) {
        rows.reports.push({ event: params[1], from_version: params[2], to_version: params[3], status: params[4], ip_hash: params[5], timestamp: new Date() });
        return { rowCount: 1 };
      }
      if (s.startsWith('SELECT event,from_version,to_version,status,ip_hash,timestamp FROM meitnerium_update_reports'))
        return { rows: rows.reports.slice(0, 100) };
      if (s.startsWith('SELECT 1 FROM meitnerium_users WHERE lower(username)')) {
        return { rowCount: rows.users.some(u => u.username.toLowerCase() === params[0].toLowerCase() || u.email === params[1]) ? 1 : 0 };
      }
      if (s.startsWith('INSERT INTO meitnerium_users')) {
        rows.users.push({ id: params[0], username: params[1], email: params[2], password_hash: params[3], status: params[4], is_admin: false, created_at: new Date() });
        return { rowCount: 1 };
      }
      if (s.startsWith('SELECT * FROM meitnerium_users WHERE lower(username)=$1 OR email=$1')) {
        const u = rows.users.find(u => u.username.toLowerCase() === params[0] || u.email === params[0]);
        return { rows: u ? [u] : [], rowCount: u ? 1 : 0 };
      }
      if (s.startsWith('INSERT INTO meitnerium_sessions')) {
        rows.sessions.push({ id: params[0], user_id: params[1], token_hash: params[2], created_at: params[3], expires_at: params[4], revoked_at: null });
        return { rowCount: 1 };
      }
      if (s.startsWith('INSERT INTO meitnerium_refresh_tokens')) {
        rows.tokens.push({ id: params[0], user_id: params[1], session_id: params[2], token_hash: params[3], created_at: params[4], expires_at: params[5], revoked_at: null });
        return { rowCount: 1 };
      }
      if (s.startsWith('SELECT t.id AS token_id')) {
        const t = rows.tokens.find(t => t.token_hash === params[0]);
        if (!t) return { rows: [], rowCount: 0 };
        const sess = rows.sessions.find(x => x.id === t.session_id);
        const user = rows.users.find(x => x.id === t.user_id);
        return { rows: [{ token_id: t.id, user_id: t.user_id, session_id: t.session_id,
          expires_at: t.expires_at, revoked_at: t.revoked_at,
          session_expires: sess.expires_at, session_revoked: sess.revoked_at,
          username: user.username, email: user.email, is_admin: user.is_admin, user_status: user.status }], rowCount: 1 };
      }
      if (s.startsWith('UPDATE meitnerium_refresh_tokens SET revoked_at=$1, replaced_by_hash=$2')) {
        const t = rows.tokens.find(t => t.id === params[2]);
        if (t) { t.revoked_at = params[0]; t.replaced_by_hash = params[1]; }
        return { rowCount: t ? 1 : 0 };
      }
      if (s.startsWith('SELECT * FROM meitnerium_refresh_tokens WHERE token_hash=$1')) {
        const t = rows.tokens.find(t => t.token_hash === params[0]);
        return { rows: t ? [t] : [], rowCount: t ? 1 : 0 };
      }
      if (s.startsWith('UPDATE meitnerium_refresh_tokens SET revoked_at=COALESCE')) {
        const t = rows.tokens.find(t => t.id === params[1]);
        if (t) t.revoked_at = params[0];
        return { rowCount: t ? 1 : 0 };
      }
      if (s.startsWith('UPDATE meitnerium_sessions SET revoked_at=COALESCE')) {
        const ss = rows.sessions.find(x => x.id === params[1]);
        if (ss) ss.revoked_at = params[0];
        return { rowCount: ss ? 1 : 0 };
      }
      if (s.startsWith('SELECT id,username,email,is_admin,created_at FROM meitnerium_users WHERE id=$1')) {
        const u = rows.users.find(u => u.id === params[0]);
        return { rows: u ? [u] : [], rowCount: u ? 1 : 0 };
      }
      if (s.startsWith('SELECT name,value,updated_at FROM meitnerium_settings')) {
        return { rows: rows.settings.filter(x => x.user_id === params[0]).map(x => ({ name: x.name, value: x.value, updated_at: x.updated_at })) };
      }
      if (s.startsWith('INSERT INTO meitnerium_settings')) {
        const existing = rows.settings.find(x => x.user_id === params[1] && x.name === params[2]);
        if (existing) { existing.value = params[3]; existing.updated_at = new Date(); return { rows: [{ ...existing }], rowCount: 1 }; }
        const item = { id: params[0], user_id: params[1], name: params[2], value: params[3], updated_at: new Date() };
        rows.settings.push(item);
        return { rows: [{ ...item }], rowCount: 1 };
      }
      if (s.startsWith('DELETE FROM meitnerium_settings')) {
        const before = rows.settings.length;
        rows.settings = rows.settings.filter(x => !(x.user_id === params[0] && x.name === params[1]));
        return { rowCount: before - rows.settings.length };
      }
      if (s.startsWith('SELECT id,plan,status,expires_at FROM meitnerium_licenses')) {
        return { rows: rows.licenses.filter(x => x.user_id === params[0] && x.status === 'active') };
      }
      if (s.startsWith('SELECT 1 FROM meitnerium_users WHERE id=$1')) {
        return { rowCount: rows.users.some(u => u.id === params[0]) ? 1 : 0 };
      }
      if (s.startsWith('INSERT INTO meitnerium_licenses')) {
        const l = { id: params[0], user_id: params[1], plan: params[2], status: 'active', expires_at: params[3] };
        rows.licenses.push(l);
        return { rows: [l], rowCount: 1 };
      }
      throw new Error('Unhandled fake query: ' + s.slice(0, 90));
    }
  };
}

function start(pool) {
  const app = express();
  app.set('trust proxy', 1);
  registerBackendRoutes(app, pool);
  return new Promise(resolve => {
    const srv = app.listen(0, '127.0.0.1', () => resolve({ srv, base: `http://127.0.0.1:${srv.address().port}` }));
  });
}

async function call(base, method, path, body, token) {
  const r = await fetch(base + path, {
    method, headers: { ...(body ? { 'Content-Type': 'application/json' } : {}), ...(token ? { Authorization: 'Bearer ' + token } : {}) },
    body: body ? JSON.stringify(body) : undefined
  });
  const text = await r.text();
  return { status: r.status, body: text ? JSON.parse(text) : null };
}

test('PBKDF2 hash format is interoperable with ASP.NET Core backend', () => {
  const h = hashPassword('Str0ngPassw0rd!');
  assert.match(h, /^pbkdf2-sha256\$600000\$[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+$/);
  assert.equal(verifyPassword('Str0ngPassw0rd!', h), true);
  assert.equal(verifyPassword('wrong', h), false);
});

test('signed release manifest verifies with the embedded RSA public key', () => {
  const pub = fs.readFileSync(path.join(__dirname, 'release-public.pem'), 'utf8');
  const privPath = path.join(process.env.TEMP || '/tmp', 'opencode', 'release-private.key.txt');
  if (!fs.existsSync(privPath)) return; // local signing key optional in CI
  const priv = fs.readFileSync(privPath, 'utf8');
  if (!priv.includes('BEGIN PRIVATE KEY')) return; // local signing key optional in CI
  const manifest = { version: '3.0.3', sha256: 'a'.repeat(64), package: 'https://meitnerium.site/download/update.mtu', publishedAt: new Date().toISOString() };
  manifest.signature = signManifest(manifest, priv);
  const data = Buffer.from(canonicalManifest(manifest.version, manifest.sha256, manifest.package, manifest.publishedAt));
  assert.equal(crypto.verify('sha256', data, { key: pub, padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: crypto.constants.RSA_PSS_SALTLEN_DIGEST }, Buffer.from(manifest.signature, 'base64')), true);
  assert.equal(crypto.verify('sha256', Buffer.from('tampered'), { key: pub, padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: crypto.constants.RSA_PSS_SALTLEN_DIGEST }, Buffer.from(manifest.signature, 'base64')), false);
});

test('auth, settings, refresh rotation and server-side admin licensing', async () => {
  const pool = fakePool();
  const { srv, base } = await start(pool);
  try {
    const reg = await call(base, 'POST', '/api/auth/register', { username: 'alice', email: 'alice@example.test', password: 'Str0ngPassw0rd!' });
    assert.equal(reg.status, 200);
    assert.ok(reg.body.accessToken && reg.body.refreshToken);
    const token = reg.body.accessToken;

    assert.equal((await call(base, 'POST', '/api/auth/register', { username: 'alice', email: 'alice@example.test', password: 'Str0ngPassw0rd!' })).status, 409);
    assert.equal((await call(base, 'POST', '/api/auth/login', { identifier: 'alice', password: 'badpassword123' })).status, 401);
    assert.equal((await call(base, 'GET', '/api/auth/me')).status, 401);
    assert.equal((await call(base, 'GET', '/api/auth/me', null, token)).body.username, 'alice');

    assert.equal((await call(base, 'PUT', '/api/settings/theme', { name: 'theme', value: 'ocean' }, token)).status, 200);
    assert.equal((await call(base, 'GET', '/api/settings', null, token)).body[0].value, 'ocean');
    assert.equal((await call(base, 'DELETE', '/api/settings/theme', null, token)).status, 204);

    const refreshed = await call(base, 'POST', '/api/auth/refresh', { refreshToken: reg.body.refreshToken });
    assert.equal(refreshed.status, 200);
    assert.notEqual(refreshed.body.refreshToken, reg.body.refreshToken);
    assert.equal((await call(base, 'POST', '/api/auth/refresh', { refreshToken: reg.body.refreshToken })).status, 401);

    assert.equal((await call(base, 'POST', '/api/admin/licenses', { userId: reg.body.user.id, plan: 'pro', durationDays: 30 }, token)).status, 403);
    pool.rows.users[0].is_admin = true;
    const adminLogin = await call(base, 'POST', '/api/auth/login', { identifier: 'alice', password: 'Str0ngPassw0rd!' });
    assert.equal((await call(base, 'POST', '/api/admin/licenses', { userId: reg.body.user.id, plan: 'pro', durationDays: 30 }, adminLogin.body.accessToken)).status, 201);
    const lic = await call(base, 'GET', '/api/licenses/me', null, adminLogin.body.accessToken);
    assert.equal(lic.body.plan, 'pro');
    assert.equal(lic.body.status, 'active');

    assert.equal((await call(base, 'POST', '/api/auth/revoke', { refreshToken: refreshed.body.refreshToken })).status, 204);
    assert.equal((await call(base, 'POST', '/api/auth/refresh', { refreshToken: refreshed.body.refreshToken })).status, 401);
    assert.ok(pool.rows.audit.length > 0);

    // Update telemetry: reports are stored server-side and admin-readable only.
    assert.equal((await call(base, 'POST', '/api/releases/report', { event: 'bogus' })).status, 400);
    assert.equal((await call(base, 'POST', '/api/releases/report', { event: 'update_applied', fromVersion: '3.0.4', toVersion: '3.0.5' })).status, 200);
    assert.equal((await call(base, 'GET', '/api/admin/update-reports')).status, 401);
    const adminReports = await call(base, 'GET', '/api/admin/update-reports', null, adminLogin.body.accessToken);
    assert.equal(adminReports.status, 200);
    assert.equal(adminReports.body[0].event, 'update_applied');
    assert.equal(adminReports.body[0].to_version, '3.0.5');
  } finally { srv.close(); }
});
