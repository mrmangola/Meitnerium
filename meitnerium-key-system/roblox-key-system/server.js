require("dotenv").config();

const crypto = require("crypto");
const path = require("path");
const express = require("express");
const session = require("express-session");
const PgSession = require("connect-pg-simple")(session);
const { Pool } = require("pg");
const bcrypt = require("bcryptjs");
const helmet = require("helmet");
const { rateLimit } = require("express-rate-limit");

const required = ["DATABASE_URL", "SESSION_SECRET", "ADMIN_USERNAME", "ADMIN_PASSWORD", "APP_URL", "WORKINK_URL"];
for (const name of required) {
  if (!process.env[name]) {
    console.error(`Missing required environment variable: ${name}`);
    process.exit(1);
  }
}
if (process.env.SESSION_SECRET.length < 32) {
  console.error("SESSION_SECRET must be at least 32 characters.");
  process.exit(1);
}

const LOOTLABS_URL = process.env.LOOTLABS_URL || "";
const LOOTLABS_POSTBACK_SECRET = process.env.LOOTLABS_POSTBACK_SECRET || "";

if (LOOTLABS_POSTBACK_SECRET && LOOTLABS_POSTBACK_SECRET.length < 32) {
  console.error("LOOTLABS_POSTBACK_SECRET must be at least 32 characters.");
  process.exit(1);
}

if (LOOTLABS_URL) {
  try {
    const url = new URL(LOOTLABS_URL);
    if (url.protocol !== "https:" || !["loot-link.com", "www.loot-link.com", "lootdest.org", "www.lootdest.org"].includes(url.hostname)) {
      throw new Error("Unexpected LootLabs URL host.");
    }
  } catch {
    console.error("LOOTLABS_URL must be a valid HTTPS LootLabs short link.");
    process.exit(1);
  }
}

const app = express();
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL.includes("localhost") ? false : { rejectUnauthorized: false }
});
const PORT = Number(process.env.PORT || 3000);
const DEFAULT_HOURS = Math.max(1, Math.min(8760, Number(process.env.DEFAULT_KEY_HOURS || 24)));
const APP_URL = process.env.APP_URL.replace(/\/+$/, "");
const WORKINK_URL = process.env.WORKINK_URL;
const ADMIN_USERNAME = process.env.ADMIN_USERNAME;
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD;
const ADMIN_PASSWORD_HASH = bcrypt.hashSync(ADMIN_PASSWORD, 12);

app.set("trust proxy", 1);
app.disable("x-powered-by");
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'"],
      styleSrc: ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com"],
      fontSrc: ["'self'", "https://fonts.gstatic.com", "data:"],
      imgSrc: ["'self'", "data:"],
      connectSrc: ["'self'"],
      objectSrc: ["'none'"],
      frameAncestors: ["'none'"],
      upgradeInsecureRequests: process.env.NODE_ENV === "production" ? [] : null
    }
  },
  crossOriginEmbedderPolicy: false
}));
app.use(express.json({ limit: "20kb" }));
app.use(express.urlencoded({ extended: false, limit: "10kb" }));

app.use(session({
  store: new PgSession({
    pool,
    tableName: "user_sessions",
    createTableIfMissing: true
  }),
  name: "rbxkeys.sid",
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "strict",
    maxAge: 8 * 60 * 60 * 1000
  }
}));

const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 8, standardHeaders: "draft-7", legacyHeaders: false });
const publicLimiter = rateLimit({ windowMs: 60 * 1000, limit: 30, standardHeaders: "draft-7", legacyHeaders: false });

function sha256(value) {
  return crypto.createHash("sha256").update(String(value)).digest("hex");
}
function makeKey() {
  return "RBX-" + crypto.randomBytes(18).toString("hex").toUpperCase();
}
function safeEqual(a, b) {
  const aa = Buffer.from(String(a));
  const bb = Buffer.from(String(b));
  return aa.length === bb.length && crypto.timingSafeEqual(aa, bb);
}
function signLootLabsPuid(puid) {
  return crypto
    .createHmac("sha256", process.env.SESSION_SECRET)
    .update(`lootlabs:${puid}`)
    .digest("hex");
}

function readLootLabsPuid(req) {
  const cookies = String(req.headers.cookie || "");
  const entry = cookies
    .split(";")
    .map(v => v.trim())
    .find(v => v.startsWith("ll_claim="));

  if (!entry) return null;

  let value;
  try {
    value = decodeURIComponent(entry.slice("ll_claim=".length));
  } catch {
    return null;
  }

  const separator = value.lastIndexOf(".");
  if (separator < 1) return null;

  const puid = value.slice(0, separator);
  const signature = value.slice(separator + 1);

  if (!/^[A-Za-z0-9_-]{40,60}$/.test(puid)) return null;
  if (!safeEqual(signature, signLootLabsPuid(puid))) return null;

  return puid;
}

function setLootLabsCookie(res, puid) {
  const value = `${puid}.${signLootLabsPuid(puid)}`;

  res.cookie("ll_claim", value, {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "lax",
    path: "/",
    maxAge: 4 * 60 * 60 * 1000
  });
}

function clearLootLabsCookie(res) {
  res.clearCookie("ll_claim", {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "lax",
    path: "/"
  });
}
function requireAdmin(req, res, next) {
  if (!req.session || req.session.admin !== true) return res.status(401).json({ error: "Please sign in." });
  next();
}
function cleanDuration(value) {
  const n = Number(value);
  if (!Number.isFinite(n) || n < 1 || n > 8760) return null;
  return Math.floor(n);
}
function keyStatus(row) {
  if (row.revoked_at) return "revoked";
  if (new Date(row.expires_at).getTime() <= Date.now()) return "expired";
  return "active";
}
function publicKeyRow(row) {
  return {
    id: row.id,
    prefix: row.key_prefix,
    status: keyStatus(row),
    createdAt: row.created_at,
    expiresAt: row.expires_at,
    hwidEnabled: row.hwid_enabled,
    lastUsedAt: row.last_used_at,
    useCount: row.use_count,
    source: row.source
  };
}
async function initDb() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS license_keys (
      id BIGSERIAL PRIMARY KEY,
      key_hash TEXT NOT NULL UNIQUE,
      key_prefix TEXT NOT NULL,
      source TEXT NOT NULL DEFAULT 'manual',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      expires_at TIMESTAMPTZ NOT NULL,
      revoked_at TIMESTAMPTZ,
      hwid_enabled BOOLEAN NOT NULL DEFAULT FALSE,
      hwid_hash TEXT,
      last_used_at TIMESTAMPTZ,
      use_count INTEGER NOT NULL DEFAULT 0,
      workink_token_hash TEXT UNIQUE
    );
    CREATE INDEX IF NOT EXISTS license_keys_created_idx ON license_keys(created_at DESC);
    CREATE INDEX IF NOT EXISTS license_keys_expiry_idx ON license_keys(expires_at);
    CREATE TABLE IF NOT EXISTS audit_events (
      id BIGSERIAL PRIMARY KEY,
      event_type TEXT NOT NULL,
      detail TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS lootlabs_claims (
      puid_hash TEXT PRIMARY KEY,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      expires_at TIMESTAMPTZ NOT NULL,
      click_id TEXT UNIQUE,
      ip INET,
      unique_id TEXT UNIQUE,
      license_key_id BIGINT UNIQUE
        REFERENCES license_keys(id) ON DELETE SET NULL,
      issued_key TEXT,
      key_expires_at TIMESTAMPTZ,
      delivered_at TIMESTAMPTZ
    );

    CREATE INDEX IF NOT EXISTS lootlabs_claims_expiry_idx
      ON lootlabs_claims(expires_at);
  `);
}
async function audit(type, detail) {
  await pool.query("INSERT INTO audit_events(event_type, detail) VALUES($1, $2)", [type, detail.slice(0, 500)]);
}

app.get("/health", async (_req, res) => {
  try { await pool.query("SELECT 1"); res.json({ ok: true }); }
  catch { res.status(503).json({ ok: false }); }
});
app.use(express.static(path.join(__dirname, "public"), { extensions: ["html"] }));

app.get("/api/public/config", (_req, res) => {
  res.json({ scriptName: "Roblox Luau Script", defaultHours: DEFAULT_HOURS, workinkConfigured: Boolean(WORKINK_URL), lootlabsConfigured: Boolean(LOOTLABS_URL && LOOTLABS_POSTBACK_SECRET) });
});
app.get("/api/public/workink-link", (_req, res) => res.json({ url: WORKINK_URL }));

app.get("/api/public/lootlabs-start", publicLimiter, async (_req, res) => {
  if (!LOOTLABS_URL || !LOOTLABS_POSTBACK_SECRET) {
    return res.status(503).send("LootLabs is not configured.");
  }

  try {
    const puid = crypto.randomBytes(32).toString("base64url");
    const puidHash = sha256(puid);

    await pool.query(
      `INSERT INTO lootlabs_claims (puid_hash, expires_at)
       VALUES ($1, NOW() + INTERVAL '4 hours')`,
      [puidHash]
    );

    setLootLabsCookie(res, puid);

    // Append puid as a raw query parameter. URL.searchParams would rewrite
    // "?EIDwzLtU" into "?EIDwzLtU=", which breaks the LootLabs link and
    // shows a blank page.
    const separator = LOOTLABS_URL.includes("?") ? "&" : "?";
    const destination = LOOTLABS_URL + separator + "puid=" + encodeURIComponent(puid);

    return res.redirect(302, destination);
  } catch (error) {
    console.error("LootLabs checkout start failed:", error.message);
    return res.status(500).send("Could not start LootLabs checkout.");
  }
});
app.get("/api/auth/status", (req, res) => res.json({ authenticated: req.session?.admin === true }));
app.post("/api/auth/login", authLimiter, async (req, res) => {
  const { username, password } = req.body || {};
  if (typeof username !== "string" || typeof password !== "string" ||
      !safeEqual(username, ADMIN_USERNAME) || !(await bcrypt.compare(password, ADMIN_PASSWORD_HASH))) {
    // Compare against a freshly computed hash to avoid storing a second plaintext credential.
    return res.status(401).json({ error: "Invalid username or password." });
  }
  req.session.regenerate(err => {
    if (err) return res.status(500).json({ error: "Could not start session." });
    req.session.admin = true;
    req.session.save(saveErr => {
      if (saveErr) return res.status(500).json({ error: "Could not save session." });
      res.json({ ok: true });
    });
  });
});
app.post("/api/auth/logout", requireAdmin, (req, res) => {
  req.session.destroy(() => {
    res.clearCookie("rbxkeys.sid", { httpOnly: true, sameSite: "strict", secure: process.env.NODE_ENV === "production" });
    res.json({ ok: true });
  });
});

app.get("/api/admin/overview", requireAdmin, async (_req, res) => {
  const result = await pool.query(`
    SELECT COUNT(*)::int AS total,
      COUNT(*) FILTER (WHERE revoked_at IS NULL AND expires_at > NOW())::int AS active,
      COUNT(*) FILTER (WHERE revoked_at IS NOT NULL)::int AS revoked,
      COUNT(*) FILTER (WHERE revoked_at IS NULL AND expires_at <= NOW())::int AS expired,
      COUNT(*) FILTER (WHERE created_at >= NOW() - INTERVAL '24 hours')::int AS today
    FROM license_keys
  `);
  res.json(result.rows[0]);
});
app.get("/api/admin/keys", requireAdmin, async (req, res) => {
  const search = String(req.query.search || "").trim().slice(0, 80);
  const result = await pool.query(
    `SELECT * FROM license_keys
     WHERE ($1 = '' OR key_prefix ILIKE $2)
     ORDER BY created_at DESC LIMIT 200`,
    [search, `%${search}%`]
  );
  res.json(result.rows.map(publicKeyRow));
});
app.post("/api/admin/keys", requireAdmin, async (req, res) => {
  const hours = cleanDuration(req.body?.hours ?? DEFAULT_HOURS);
  const hwidEnabled = req.body?.hwidEnabled === true;
  if (!hours) return res.status(400).json({ error: "Duration must be between 1 and 8760 hours." });
  const key = makeKey();
  const expiresAt = new Date(Date.now() + hours * 3600000);
  const result = await pool.query(
    `INSERT INTO license_keys(key_hash,key_prefix,source,expires_at,hwid_enabled)
     VALUES($1,$2,'manual',$3,$4) RETURNING *`,
    [sha256(key), key.slice(0, 12), expiresAt, hwidEnabled]
  );
  await audit("key.created", `Manual key ${key.slice(0, 12)} created for ${hours}h`);
  res.status(201).json({ key, record: publicKeyRow(result.rows[0]) });
});
app.patch("/api/admin/keys/:id", requireAdmin, async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isSafeInteger(id)) return res.status(400).json({ error: "Invalid key ID." });
  if (req.body?.action === "revoke") {
    const r = await pool.query("UPDATE license_keys SET revoked_at=NOW() WHERE id=$1 AND revoked_at IS NULL RETURNING id", [id]);
    if (!r.rowCount) return res.status(404).json({ error: "Key not found or already revoked." });
    await audit("key.revoked", `Key record ${id} revoked`);
    return res.json({ ok: true });
  }
  if (req.body?.action === "extend") {
    const hours = cleanDuration(req.body.hours);
    if (!hours) return res.status(400).json({ error: "Duration must be between 1 and 8760 hours." });
    const r = await pool.query(
      "UPDATE license_keys SET expires_at=GREATEST(expires_at,NOW()) + ($2 * INTERVAL '1 hour'), revoked_at=NULL WHERE id=$1 RETURNING id",
      [id, hours]
    );
    if (!r.rowCount) return res.status(404).json({ error: "Key not found." });
    await audit("key.extended", `Key record ${id} extended by ${hours}h`);
    return res.json({ ok: true });
  }
  if (req.body?.action === "hwid") {
    const enabled = req.body.enabled === true;
    const r = await pool.query("UPDATE license_keys SET hwid_enabled=$2, hwid_hash=CASE WHEN $2 THEN hwid_hash ELSE NULL END WHERE id=$1 RETURNING id", [id, enabled]);
    if (!r.rowCount) return res.status(404).json({ error: "Key not found." });
    await audit("key.hwid_changed", `HWID mode for key record ${id}: ${enabled}`);
    return res.json({ ok: true });
  }
  res.status(400).json({ error: "Unknown action." });
});
app.delete("/api/admin/keys/:id", requireAdmin, async (req, res) => {
  const id = Number(req.params.id);
  const r = await pool.query("DELETE FROM license_keys WHERE id=$1 RETURNING id", [id]);
  if (!r.rowCount) return res.status(404).json({ error: "Key not found." });
  await audit("key.deleted", `Key record ${id} deleted`);
  res.json({ ok: true });
});
app.get("/api/admin/events", requireAdmin, async (_req, res) => {
  const r = await pool.query("SELECT id,event_type,detail,created_at FROM audit_events ORDER BY created_at DESC LIMIT 30");
  res.json(r.rows);
});

// Work.ink replaces {TOKEN} in the configured destination URL with its token.
// This endpoint validates that token directly against Work.ink before issuing a key.
app.get("/workink/return", publicLimiter, async (req, res) => {
  const token = String(req.query.token || "").trim();
  if (!/^[a-f0-9-]{20,80}$/i.test(token)) {
    return res.status(400).sendFile(path.join(__dirname, "public", "invalid.html"));
  }
  try {
    // deleteToken=1 makes Work.ink consume the token during verification,
    // preventing the same completion token from being redeemed elsewhere.
    const response = await fetch(`https://work.ink/_api/v2/token/isValid/${encodeURIComponent(token)}?deleteToken=1`, {
      headers: { "Accept": "application/json" },
      signal: AbortSignal.timeout(10000)
    });
    if (!response.ok) throw new Error(`Work.ink returned ${response.status}`);
    const data = await response.json();
    if (data.valid !== true) {
      await audit("workink.rejected", "Invalid or already deleted Work.ink token");
      return res.status(403).sendFile(path.join(__dirname, "public", "invalid.html"));
    }
    const tokenHash = sha256(token);
    const alreadyUsed = await pool.query("SELECT id FROM license_keys WHERE workink_token_hash=$1", [tokenHash]);
    if (alreadyUsed.rowCount) {
      return res.status(409).sendFile(path.join(__dirname, "public", "used.html"));
    }
    const key = makeKey();
    const expiresAt = new Date(Date.now() + DEFAULT_HOURS * 3600000);
    let inserted;
    try {
      inserted = await pool.query(
        `INSERT INTO license_keys(key_hash,key_prefix,source,expires_at,workink_token_hash)
         VALUES($1,$2,'work.ink',$3,$4) RETURNING id,created_at,expires_at`,
        [sha256(key), key.slice(0, 12), expiresAt, tokenHash]
      );
    } catch (e) {
      if (e.code === "23505") return res.status(409).sendFile(path.join(__dirname, "public", "used.html"));
      throw e;
    }
    await audit("workink.key_issued", `Work.ink completion issued ${key.slice(0, 12)}`);
    res.set("Cache-Control", "no-store");
    res.set("Referrer-Policy", "no-referrer");
    res.send(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Your key</title><link rel="stylesheet" href="/style.css"></head><body><main class="center-wrap"><section class="panel result-panel"><img class="brand-mark-img" src="/meitnerium-mark.svg" alt="Meitnerium logo"><span class="eyebrow">WORK.INK VERIFIED</span><h1>Your key is ready</h1><p class="muted">Your 24-hour access key has been generated. Copy it now and keep it private.</p><div class="key-output" id="issued-key" data-key="${key}">${key}</div><button class="button primary full" id="copy-key">Copy key</button><p class="tiny muted">Expires ${inserted.rows[0].expires_at.toISOString()}</p><a class="text-link" href="/">Back to home</a></section></main><script src="/issued.js" defer></script></body></html>`);
  } catch (error) {
    console.error("Work.ink verification failed:", error.message);
    res.status(502).send("Could not verify with Work.ink right now. Please try again in a moment.");
  }
});

app.get("/api/lootlabs/postback", async (req, res) => {
  res.set("Cache-Control", "no-store");
  res.set("Referrer-Policy", "no-referrer");

  if (!LOOTLABS_POSTBACK_SECRET) {
    return res.status(503).send("LootLabs is not configured.");
  }

  const suppliedSecret = String(req.query.secret || "");

  if (!safeEqual(suppliedSecret, LOOTLABS_POSTBACK_SECRET)) {
    return res.status(403).send("Invalid postback secret.");
  }

  const clickId = String(req.query.click_id || "").trim();
  const ip = String(req.query.ip || "").trim();
  const uniqueId = String(req.query.unique_id || "").trim();
  const net = require("net");

  if (
    !clickId ||
    clickId.length > 200 ||
    !uniqueId ||
    uniqueId.length > 200 ||
    !net.isIP(ip)
  ) {
    return res.status(400).send("Invalid postback parameters.");
  }

  const client = await pool.connect();

  try {
    await client.query("BEGIN");

    const claim = await client.query(
      `SELECT *
       FROM lootlabs_claims
       WHERE puid_hash = $1
       FOR UPDATE`,
      [sha256(clickId)]
    );

    if (!claim.rowCount) {
      await client.query("ROLLBACK");
      return res.status(404).send("Unknown checkout.");
    }

    const row = claim.rows[0];

    if (new Date(row.expires_at).getTime() <= Date.now()) {
      await client.query("ROLLBACK");
      return res.status(410).send("Checkout expired.");
    }

    if (row.click_id || row.license_key_id) {
      await client.query("ROLLBACK");

      if (row.click_id === clickId && row.unique_id === uniqueId) {
        return res.status(200).send("Completion already processed.");
      }

      return res.status(409).send("Checkout already redeemed.");
    }

    // A unique_id must never be reused for a different checkout.
    const duplicate = await client.query(
      `SELECT puid_hash
       FROM lootlabs_claims
       WHERE unique_id = $1`,
      [uniqueId]
    );

    if (duplicate.rowCount) {
      await client.query("ROLLBACK");
      return res.status(409).send("Completion ID already used.");
    }

    const key = makeKey();
    const expiresAt = new Date(Date.now() + DEFAULT_HOURS * 3600000);

    const insertedKey = await client.query(
      `INSERT INTO license_keys
         (key_hash, key_prefix, source, expires_at)
       VALUES ($1, $2, 'lootlabs', $3)
       RETURNING id`,
      [sha256(key), key.slice(0, 12), expiresAt]
    );

    await client.query(
      `UPDATE lootlabs_claims
       SET click_id = $2,
           ip = $3::inet,
           unique_id = $4,
           license_key_id = $5,
           issued_key = $6,
           key_expires_at = $7
       WHERE puid_hash = $1`,
      [
        sha256(clickId),
        clickId,
        ip,
        uniqueId,
        insertedKey.rows[0].id,
        key,
        expiresAt
      ]
    );

    await client.query("COMMIT");

    await audit(
      "lootlabs.key_issued",
      `LootLabs completion issued ${key.slice(0, 12)}`
    );

    return res.status(200).send("Completion successfully processed.");
  } catch (error) {
    await client.query("ROLLBACK").catch(() => {});

    if (error.code === "23505") {
      return res.status(409).send("Completion already processed.");
    }

    console.error("LootLabs postback failed:", error.message);
    return res.status(500).send("Postback processing failed.");
  } finally {
    client.release();
  }
});

app.get("/lootlabs/return", publicLimiter, (_req, res) => {
  res.set("Cache-Control", "no-store");
  res.set("Referrer-Policy", "no-referrer");

  res.type("html").send(`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <meta name="robots" content="noindex,nofollow">
  <title>LootLabs verification</title>
  <link rel="stylesheet" href="/style.css">
</head>
<body>
  <main class="center-wrap">
    <section class="panel result-panel">
      <img class="brand-mark-img" src="/meitnerium-mark.svg" alt="Meitnerium logo">
      <span class="eyebrow">LOOTLABS VERIFICATION</span>
      <h1 id="status-title">Checking your completion...</h1>
      <p class="muted" id="status-message">
        Please wait while we verify your completed task.
      </p>
      <div id="key-area" hidden>
        <div class="key-output" id="issued-key"></div>
        <button class="button primary full" id="copy-key">Copy key</button>
        <p class="tiny muted" id="expiry"></p>
      </div>
      <a class="text-link" href="/">Back to home</a>
    </section>
  </main>
  <script src="/lootlabs-return.js" defer></script>
</body>
</html>`);
});

app.get("/api/lootlabs/status", publicLimiter, async (req, res) => {
  res.set("Cache-Control", "no-store");
  res.set("Referrer-Policy", "no-referrer");

  const puid = readLootLabsPuid(req);

  if (!puid) {
    clearLootLabsCookie(res);
    return res.status(401).json({ status: "invalid" });
  }

  const puidHash = sha256(puid);
  const client = await pool.connect();

  try {
    await client.query("BEGIN");

    const claim = await client.query(
      `SELECT *
       FROM lootlabs_claims
       WHERE puid_hash = $1
       FOR UPDATE`,
      [puidHash]
    );

    if (!claim.rowCount) {
      await client.query("ROLLBACK");
      clearLootLabsCookie(res);
      return res.status(404).json({ status: "invalid" });
    }

    const row = claim.rows[0];

    if (new Date(row.expires_at).getTime() <= Date.now()) {
      await client.query("ROLLBACK");
      clearLootLabsCookie(res);
      return res.status(410).json({ status: "expired" });
    }

    if (row.delivered_at) {
      await client.query("ROLLBACK");
      clearLootLabsCookie(res);
      return res.json({ status: "delivered" });
    }

    if (!row.issued_key) {
      await client.query("COMMIT");
      return res.json({ status: "pending" });
    }

    // Deliver the key exactly once, then erase the temporary plaintext copy.
    const delivered = await client.query(
      `UPDATE lootlabs_claims
       SET issued_key = NULL,
           delivered_at = NOW()
       WHERE puid_hash = $1
       RETURNING key_expires_at`,
      [puidHash]
    );

    const key = row.issued_key;
    const expiresAt = delivered.rows[0].key_expires_at;

    await client.query("COMMIT");
    clearLootLabsCookie(res);

    return res.json({
      status: "ready",
      key,
      expiresAt
    });
  } catch (error) {
    await client.query("ROLLBACK").catch(() => {});
    console.error("LootLabs key retrieval failed:", error.message);
    return res.status(500).json({ status: "error" });
  } finally {
    client.release();
  }
});
// Script-side validation endpoint. HWID is optional and is a client-provided device ID,
// not a guaranteed physical hardware fingerprint.
app.post("/api/keys/validate", publicLimiter, async (req, res) => {
  const key = String(req.body?.key || "").trim();
  const deviceId = String(req.body?.deviceId || "").trim();
  if (key.length < 12 || key.length > 100) return res.status(400).json({ valid: false, error: "Invalid key format." });
  const result = await pool.query("SELECT * FROM license_keys WHERE key_hash=$1", [sha256(key)]);
  if (!result.rowCount) return res.status(404).json({ valid: false, error: "Key not found." });
  const row = result.rows[0];
  if (keyStatus(row) !== "active") return res.status(403).json({ valid: false, error: `Key ${keyStatus(row)}.` });
  if (row.hwid_enabled) {
    if (!deviceId || deviceId.length > 200) return res.status(400).json({ valid: false, error: "Device ID required for this key." });
    const deviceHash = sha256(deviceId);
    const lock = await pool.query(
      "UPDATE license_keys SET hwid_hash=COALESCE(hwid_hash,$2) WHERE id=$1 RETURNING hwid_hash",
      [row.id, deviceHash]
    );
    if (!lock.rowCount || lock.rows[0].hwid_hash !== deviceHash) {
      return res.status(403).json({ valid: false, error: "Key is locked to another device." });
    }
  }
  await pool.query("UPDATE license_keys SET last_used_at=NOW(), use_count=use_count+1 WHERE id=$1", [row.id]);
  res.json({ valid: true, expiresAt: row.expires_at, hwidEnabled: row.hwid_enabled });
});

app.get("*", (req, res, next) => {
  if (req.path.startsWith("/api/") || req.path.startsWith("/workink/")) return next();
  res.sendFile(path.join(__dirname, "public", "index.html"));
});

initDb().then(() => {
  app.listen(PORT, () => console.log(`Key system listening on ${PORT}`));
}).catch(err => {
  console.error("Database initialization failed:", err);
  process.exit(1);
});
