require("dotenv").config();

const crypto = require("crypto");
const http = require("http");
const https = require("https");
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

const app = express();
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL.includes("localhost") ? false : { rejectUnauthorized: false }
});
const PORT = Number(process.env.PORT || 3000);
const DEFAULT_HOURS = Math.max(1, Math.min(8760, Number(process.env.DEFAULT_KEY_HOURS || 24)));
const APP_URL = process.env.APP_URL.replace(/\/+$/, "");
const WORKINK_URL = process.env.WORKINK_URL;
const REDSQUARE_API_KEY = String(process.env.REDSQUARE_API_KEY || "").trim();
const LOOTLABS_API_KEY = String(process.env.LOOTLABS_API_KEY || "").trim();
const LOOTLABS_TASKS = Math.max(3, Math.min(5, Math.floor(Number(process.env.LOOTLABS_TASKS || 3))));
const LOOTLABS_TIER = Math.max(1, Math.min(4, Math.floor(Number(process.env.LOOTLABS_TIER || 3))));
const LOOTLABS_ENCRYPTION_KEY = crypto.createHash("sha256")
  .update("meitnerium:lootlabs:key:v1:" + process.env.SESSION_SECRET).digest();
const LOOTLABS_ENABLED = Boolean(REDSQUARE_API_KEY && LOOTLABS_API_KEY);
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

// Large script payloads are accepted only on the admin publish route, after session middleware.
app.use(["/api/admin/loader/publish", "/api/admin/scripts"], express.json({
  type: "application/vnd.meitnerium.loader+json",
  limit: "17mb"
}));

const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 8, standardHeaders: "draft-7", legacyHeaders: false });
const publicLimiter = rateLimit({ windowMs: 60 * 1000, limit: 30, standardHeaders: "draft-7", legacyHeaders: false });


function bearerToken(req) {
  const value = String(req.headers.authorization || "");
  const match = value.match(/^Bearer ([a-f0-9]{64})$/i);
  return match ? match[1].toLowerCase() : null;
}

async function getLoaderSession(req, deviceId) {
  const token = bearerToken(req);
  if (!token || typeof deviceId !== "string" || deviceId.length < 8 || deviceId.length > 256) return null;
  const tokenHash = sha256(token);
  const deviceHash = sha256(deviceId);
  const result = await pool.query(
    `SELECT s.id AS session_id, s.device_hash, s.expires_at AS session_expires_at,
            k.id AS license_id, k.revoked_at, k.expires_at AS key_expires_at,
            k.hwid_enabled, k.hwid_hash
     FROM loader_sessions s
     JOIN license_keys k ON k.id = s.license_key_id
     WHERE s.token_hash = $1 AND s.device_hash = $2 AND s.expires_at > NOW()
       AND k.script_slug IS NULL
     LIMIT 1`,
    [tokenHash, deviceHash]
  );
  if (!result.rowCount) return null;
  const row = result.rows[0];
  if (row.revoked_at || new Date(row.key_expires_at).getTime() <= Date.now()) return null;
  if (row.hwid_enabled && row.hwid_hash !== deviceHash) return null;
  return { ...row, tokenHash, deviceHash };
}

const LOADER_SESSION_SECONDS = 600;
const LOADER_DELIVERY_SECONDS = 45;
const LOADER_MAX_BYTES = 16 * 1024 * 1024;

const LOADER_BOOTSTRAP = String.raw`
-- Meitnerium public loader bootstrap.
-- The base script loads without a key; Auto Play performs its own key validation.
local API = "__API_ORIGIN__"
local SCRIPT_SLUG = "__SCRIPT_SLUG__"
local KEY_REQUIRED = __KEY_REQUIRED__
local HttpService = game:GetService("HttpService")

local requestFn
pcall(function() if type(request) == "function" then requestFn = request end end)
pcall(function() if not requestFn and type(http_request) == "function" then requestFn = http_request end end)
pcall(function() if not requestFn and syn and type(syn.request) == "function" then requestFn = syn.request end end)
pcall(function() if not requestFn and http and type(http.request) == "function" then requestFn = http.request end end)
pcall(function()
  if not requestFn and type(getgenv) == "function" then
    local env = getgenv()
    if env and type(env.request) == "function" then requestFn = env.request end
  end
end)
if not requestFn then warn("[Meitnerium] No supported HTTP request function was found.") return end
if type(loadstring) ~= "function" then warn("[Meitnerium] loadstring is unavailable in this environment.") return end
if KEY_REQUIRED then
-- KEY GATE: a valid key is required before this script loads. The first device
-- to use the key is locked to it by the server.
local KEY_FILE = "Meitnerium_key_" .. SCRIPT_SLUG .. ".txt"
local function deviceId()
	local ok, hwid = pcall(function()
		if type(gethwid) == "function" then return gethwid() end
	end)
	if ok and type(hwid) == "string" and #hwid > 0 then return hwid end
	local ok2, cid = pcall(function()
		return game:GetService("RbxAnalyticsService"):GetClientId()
	end)
	if ok2 and type(cid) == "string" and #cid > 0 then return cid end
	return "unknown-device"
end
local function validate(key)
	if type(key) ~= "string" or #key < 12 then return false, "Enter a valid key." end
	local ok, res = pcall(requestFn, {
		Url = API .. "/api/keys/validate",
		Method = "POST",
		Headers = { ["Content-Type"] = "application/json", ["Accept"] = "application/json" },
		Body = HttpService:JSONEncode({ key = key, deviceId = deviceId(), scriptSlug = SCRIPT_SLUG }),
	})
	if not ok or type(res) ~= "table" then return false, "Could not reach key server." end
	local raw = res.Body or res.body or res.Response or ""
	local okJson, data = pcall(function() return HttpService:JSONDecode(raw) end)
	if not okJson or type(data) ~= "table" then return false, "Invalid key server response." end
	if data.valid == true then return true, nil end
	return false, tostring(data.error or "Key rejected.")
end
local savedKey = ""
if type(isfile) == "function" and type(readfile) == "function" and isfile(KEY_FILE) then
	local ok, raw = pcall(readfile, KEY_FILE)
	if ok and type(raw) == "string" then savedKey = raw:gsub("^%s+", ""):gsub("%s+$", "") end
end
local authorized = false
if #savedKey > 0 then authorized = validate(savedKey) == true end
if not authorized then
	local lp = game:GetService("Players").LocalPlayer
	local pg = lp and lp:FindFirstChildOfClass("PlayerGui")
	if pg then
		local gui = Instance.new("ScreenGui")
		gui.Name = "MeitneriumKeyGate"
		gui.ResetOnSpawn = false
		gui.IgnoreGuiInset = true
		gui.ZIndexBehavior = Enum.ZIndexBehavior.Sibling
		gui.Parent = pg
		local frame = Instance.new("Frame")
		frame.Size = UDim2.fromOffset(460, 210)
		frame.Position = UDim2.new(0.5, -230, 0.5, -105)
		frame.BackgroundColor3 = Color3.fromRGB(16, 10, 16)
		frame.BorderSizePixel = 0
		frame.Parent = gui
		local title = Instance.new("TextLabel")
		title.Size = UDim2.new(1, 0, 0, 36)
		title.Text = "MEITNERIUM  -  " .. string.upper(SCRIPT_SLUG)
		title.TextColor3 = Color3.fromRGB(255, 210, 210)
		title.BackgroundTransparency = 1
		title.Font = Enum.Font.GothamBold
		title.TextSize = 18
		title.Parent = frame
		local msg = Instance.new("TextLabel")
		msg.Size = UDim2.new(1, -24, 0, 34)
		msg.Position = UDim2.fromOffset(12, 42)
		msg.Text = "Key required. First device to use it gets locked."
		msg.TextColor3 = Color3.fromRGB(230, 190, 190)
		msg.BackgroundTransparency = 1
		msg.Font = Enum.Font.Gotham
		msg.TextSize = 12
		msg.TextWrapped = true
		msg.Parent = frame
		local box = Instance.new("TextBox")
		box.Size = UDim2.new(1, -24, 0, 38)
		box.Position = UDim2.fromOffset(12, 86)
		box.PlaceholderText = SCRIPT_SLUG .. " key"
		box.Text = ""
		box.ClearTextOnFocus = false
		box.BackgroundColor3 = Color3.fromRGB(32, 20, 28)
		box.TextColor3 = Color3.fromRGB(255, 240, 240)
		box.BorderSizePixel = 0
		box.Font = Enum.Font.Gotham
		box.TextSize = 13
		box.Parent = frame
		local btn = Instance.new("TextButton")
		btn.Size = UDim2.new(1, -24, 0, 38)
		btn.Position = UDim2.fromOffset(12, 136)
		btn.Text = "UNLOCK"
		btn.BackgroundColor3 = Color3.fromRGB(180, 30, 45)
		btn.TextColor3 = Color3.fromRGB(255, 255, 255)
		btn.BorderSizePixel = 0
		btn.Font = Enum.Font.GothamBold
		btn.TextSize = 14
		btn.Parent = frame
		btn.MouseButton1Click:Connect(function()
			local ok, err = validate(box.Text)
			if ok then
				if type(writefile) == "function" then pcall(writefile, KEY_FILE, box.Text) end
				authorized = true
				gui:Destroy()
			else
				msg.Text = err
			end
		end)
	end
end
while not authorized do task.wait(0.25) end
end

local function send(route)
  local ok, response = pcall(requestFn, {
    Url = API .. route,
    Method = "GET",
    Headers = { ["Accept"] = "application/json" }
  })
  if not ok then return 0, "REQUEST_ERROR: " .. tostring(response) end
  if type(response) ~= "table" then return 0, "REQUEST_ERROR: invalid HTTP response" end
  local status = tonumber(response.StatusCode or response.Status or response.status_code or response.statusCode) or 0
  return status, tostring(response.Body or response.body or response.Response or "")
end

local function decode(raw)
  local ok, value = pcall(function() return HttpService:JSONDecode(raw) end)
  return ok and type(value) == "table" and value or nil
end

local SHA_K = {
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
}
local function pureSha256(msg)
  local band, bxor, bnot = bit32.band, bit32.bxor, bit32.bnot
  local ror, rsh = bit32.rrotate, bit32.rshift
  local len = #msg
  local bitLength = len * 8
  local highBits = math.floor(bitLength / 4294967296)
  local lowBits = bitLength % 4294967296
  local function wordBytes(value)
    return string.char(
      bit32.band(bit32.rshift(value, 24), 255),
      bit32.band(bit32.rshift(value, 16), 255),
      bit32.band(bit32.rshift(value, 8), 255),
      bit32.band(value, 255)
    )
  end
  msg = msg .. "\128" .. string.rep("\0", (55 - len) % 64) .. wordBytes(highBits) .. wordBytes(lowBits)
  local h0, h1, h2, h3 = 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a
  local h4, h5, h6, h7 = 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
  local w = table.create(64, 0)
  for pos = 1, #msg, 64 do
    for i = 1, 16 do
      local offset = pos + (i - 1) * 4
      local a, b, c, d = msg:byte(offset, offset + 3)
      w[i] = ((a * 256 + b) * 256 + c) * 256 + d
    end
    for i = 17, 64 do
      local a, b = w[i - 15], w[i - 2]
      local s0 = bxor(ror(a, 7), ror(a, 18), rsh(a, 3))
      local s1 = bxor(ror(b, 17), ror(b, 19), rsh(b, 10))
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) % 4294967296
    end
    local a, b, c, d, e, f, g, h = h0, h1, h2, h3, h4, h5, h6, h7
    for i = 1, 64 do
      local S1 = bxor(ror(e, 6), ror(e, 11), ror(e, 25))
      local ch = bxor(band(e, f), band(bnot(e), g))
      local t1 = (h + S1 + ch + SHA_K[i] + w[i]) % 4294967296
      local S0 = bxor(ror(a, 2), ror(a, 13), ror(a, 22))
      local maj = bxor(band(a, b), band(a, c), band(b, c))
      h, g, f, e = g, f, e, (d + t1) % 4294967296
      d, c, b, a = c, b, a, (t1 + S0 + maj) % 4294967296
    end
    h0, h1, h2, h3 = (h0 + a) % 4294967296, (h1 + b) % 4294967296, (h2 + c) % 4294967296, (h3 + d) % 4294967296
    h4, h5, h6, h7 = (h4 + e) % 4294967296, (h5 + f) % 4294967296, (h6 + g) % 4294967296, (h7 + h) % 4294967296
    if pos % 16384 == 1 then task.wait() end
  end
  return string.format("%08x%08x%08x%08x%08x%08x%08x%08x", h0, h1, h2, h3, h4, h5, h6, h7)
end
local SHA_VECTOR = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
local function sha256(value)
  local candidate
  pcall(function() if crypt and type(crypt.hash) == "function" then candidate = crypt.hash end end)
  if candidate then
    local ok, test = pcall(candidate, "abc", "sha256")
    if ok and type(test) == "string" and test:lower() == SHA_VECTOR then
      local hashOk, digest = pcall(candidate, value, "sha256")
      if hashOk and type(digest) == "string" and #digest == 64 and digest:match("^[%da-fA-F]+$") then
        return digest:lower()
      end
    end
  end
  return pureSha256(value)
end

local hashOk, hashTest = pcall(sha256, "abc")
if not hashOk or hashTest ~= SHA_VECTOR then
  warn("[Meitnerium] SHA-256 self-test failed: " .. tostring(hashTest))
  return
end

local deliveryCode, deliveryRaw = send("/api/loader/" .. SCRIPT_SLUG .. "/public-delivery")
local deliveryResponse = decode(deliveryRaw)
if deliveryCode ~= 200 or not deliveryResponse or deliveryResponse.success ~= true then
  warn("[Meitnerium] Could not get the published release: " .. tostring(deliveryResponse and deliveryResponse.error or deliveryRaw):sub(1, 180))
  return
end

local d = deliveryResponse.delivery
if type(d) ~= "table" or type(d.url) ~= "string" or type(d.sha256) ~= "string"
  or not d.sha256:match("^[%da-fA-F]+$") or #d.sha256 ~= 64
  or type(d.size) ~= "number" or d.size < 1 or d.size > 16777216
  or type(d.version) ~= "string" then
  warn("[Meitnerium] Invalid release metadata.")
  return
end

local payloadCode, payload = send(d.url)
if payloadCode ~= 200 then
  warn("[Meitnerium] Script download failed: HTTP " .. tostring(payloadCode) .. " " .. tostring(payload):sub(1, 160))
  return
end
if #payload ~= d.size then
  warn("[Meitnerium] Payload size mismatch.")
  return
end
local digestOk, digest = pcall(sha256, payload)
if not digestOk or type(digest) ~= "string" or digest:lower() ~= d.sha256:lower() then
  warn("[Meitnerium] Payload integrity check failed.")
  return
end

local compiled, chunk = pcall(loadstring, payload, "=Meitnerium")
if not compiled or type(chunk) ~= "function" then
  warn("[Meitnerium] Script compile failed: " .. tostring(chunk):sub(1, 180))
  return
end

local runOk, runErr = pcall(chunk)
if not runOk then warn("[Meitnerium] Script runtime error: " .. tostring(runErr):sub(1, 180)) end
`;

function sha256(value) {
  return crypto.createHash("sha256").update(String(value)).digest("hex");
}
function makeKey() {
  return "RBX-" + crypto.randomBytes(18).toString("hex").toUpperCase();
}
function cleanPrefix(value) {
  const p = String(value || "").trim().toUpperCase().replace(/[^A-Z0-9-]/g, "").slice(0, 16);
  return p.length >= 2 ? p : null;
}
function safeEqual(a, b) {
  const aa = Buffer.from(String(a));
  const bb = Buffer.from(String(b));
  return aa.length === bb.length && crypto.timingSafeEqual(aa, bb);
}
function normalizeIp(value) {
  let ip = String(value || "").trim().toLowerCase();
  if (ip.startsWith("::ffff:")) ip = ip.slice(7);
  if (ip.startsWith("[") && ip.endsWith("]")) ip = ip.slice(1, -1);
  return ip;
}
function readCookie(req, name) {
  const prefix = name + "=";
  for (const part of String(req.headers.cookie || "").split(";")) {
    const item = part.trim();
    if (item.startsWith(prefix)) {
      try { return decodeURIComponent(item.slice(prefix.length)); }
      catch { return ""; }
    }
  }
  return "";
}
function encryptLootLabsKey(value) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", LOOTLABS_ENCRYPTION_KEY, iv);
  const encrypted = Buffer.concat([cipher.update(value, "utf8"), cipher.final()]);
  return { key_ciphertext: encrypted.toString("base64"), key_iv: iv.toString("base64"), key_tag: cipher.getAuthTag().toString("base64") };
}
function decryptLootLabsKey(row) {
  const decipher = crypto.createDecipheriv("aes-256-gcm", LOOTLABS_ENCRYPTION_KEY, Buffer.from(row.key_iv, "base64"));
  decipher.setAuthTag(Buffer.from(row.key_tag, "base64"));
  return Buffer.concat([decipher.update(Buffer.from(row.key_ciphertext, "base64")), decipher.final()]).toString("utf8");
}
function validScriptSlug(value) {
  const slug = String(value || "").trim().toLowerCase();
  const reserved = new Set(["admin", "api", "workink", "health", "loader.lua"]);
  if (!/^[a-z0-9](?:[a-z0-9-]{0,38}[a-z0-9])?$/.test(slug) || reserved.has(slug)) return null;
  return slug;
}
function loaderBootstrapFor(slug) {
  return LOADER_BOOTSTRAP
    .replaceAll("__API_ORIGIN__", APP_URL)
    .replaceAll("__SCRIPT_SLUG__", slug)
    .replaceAll("__KEY_REQUIRED__", (slug === "meitnerium" || slug === "testers") ? "false" : "true");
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
    source: row.source,
    scriptSlug: row.script_slug || null
  };
}
async function initDb() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS license_keys (
      id BIGSERIAL PRIMARY KEY,
      key_hash TEXT NOT NULL UNIQUE,
      key_prefix TEXT NOT NULL,
      source TEXT NOT NULL DEFAULT 'manual',
      script_slug TEXT,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      expires_at TIMESTAMPTZ NOT NULL,
      revoked_at TIMESTAMPTZ,
      hwid_enabled BOOLEAN NOT NULL DEFAULT FALSE,
      hwid_hash TEXT,
      last_used_at TIMESTAMPTZ,
      use_count INTEGER NOT NULL DEFAULT 0,
      workink_token_hash TEXT UNIQUE
    );
    CREATE TABLE IF NOT EXISTS lootlabs_checkouts (
      puid_hash TEXT PRIMARY KEY,
      client_ip TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'issued', 'expired')),
      unique_id TEXT UNIQUE,
      postback_ip TEXT,
      license_key_id BIGINT REFERENCES license_keys(id) ON DELETE SET NULL,
      key_ciphertext TEXT,
      key_iv TEXT,
      key_tag TEXT,
      redsquare_link_id TEXT,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      expires_at TIMESTAMPTZ NOT NULL
    );
    ALTER TABLE lootlabs_checkouts ADD COLUMN IF NOT EXISTS redsquare_link_id TEXT;
    CREATE INDEX IF NOT EXISTS lootlabs_checkouts_expiry_idx ON lootlabs_checkouts(expires_at);
    CREATE INDEX IF NOT EXISTS license_keys_created_idx ON license_keys(created_at DESC);
    CREATE INDEX IF NOT EXISTS license_keys_expiry_idx ON license_keys(expires_at);
    CREATE TABLE IF NOT EXISTS audit_events (
      id BIGSERIAL PRIMARY KEY,
      event_type TEXT NOT NULL,
      detail TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS loader_releases (
      id BIGSERIAL PRIMARY KEY,
      version TEXT NOT NULL,
      source TEXT NOT NULL,
      sha256 TEXT NOT NULL,
      size_bytes INTEGER NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS loader_current_release (
      singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton = TRUE),
      release_id BIGINT NOT NULL REFERENCES loader_releases(id)
    );
    CREATE TABLE IF NOT EXISTS loader_sessions (
      id BIGSERIAL PRIMARY KEY,
      token_hash TEXT NOT NULL UNIQUE,
      license_key_id BIGINT NOT NULL REFERENCES license_keys(id) ON DELETE CASCADE,
      device_hash TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      expires_at TIMESTAMPTZ NOT NULL,
      last_seen_at TIMESTAMPTZ
    );
    CREATE INDEX IF NOT EXISTS loader_sessions_license_idx ON loader_sessions(license_key_id);
    CREATE INDEX IF NOT EXISTS loader_sessions_expiry_idx ON loader_sessions(expires_at);
    CREATE TABLE IF NOT EXISTS loader_deliveries (
      token_hash TEXT PRIMARY KEY,
      session_id BIGINT NOT NULL REFERENCES loader_sessions(id) ON DELETE CASCADE,
      release_id BIGINT NOT NULL REFERENCES loader_releases(id) ON DELETE CASCADE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      expires_at TIMESTAMPTZ NOT NULL,
      consumed_at TIMESTAMPTZ
    );
    CREATE INDEX IF NOT EXISTS loader_deliveries_expiry_idx ON loader_deliveries(expires_at);

    CREATE TABLE IF NOT EXISTS loader_apps (
      id BIGSERIAL PRIMARY KEY,
      name TEXT NOT NULL,
      slug TEXT NOT NULL UNIQUE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS loader_app_releases (
      id BIGSERIAL PRIMARY KEY,
      app_id BIGINT NOT NULL REFERENCES loader_apps(id) ON DELETE CASCADE,
      version TEXT NOT NULL,
      source TEXT NOT NULL,
      sha256 TEXT NOT NULL,
      size_bytes INTEGER NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    ALTER TABLE license_keys ADD COLUMN IF NOT EXISTS script_slug TEXT;
    CREATE INDEX IF NOT EXISTS license_keys_script_scope_idx ON license_keys(script_slug);

    CREATE INDEX IF NOT EXISTS loader_app_releases_app_idx
      ON loader_app_releases(app_id, id DESC);
    CREATE TABLE IF NOT EXISTS loader_app_current_releases (
      app_id BIGINT PRIMARY KEY REFERENCES loader_apps(id) ON DELETE CASCADE,
      release_id BIGINT NOT NULL REFERENCES loader_app_releases(id)
    );
    CREATE TABLE IF NOT EXISTS loader_app_deliveries (
      token_hash TEXT PRIMARY KEY,
      session_id BIGINT NOT NULL REFERENCES loader_sessions(id) ON DELETE CASCADE,
      release_id BIGINT NOT NULL REFERENCES loader_app_releases(id) ON DELETE CASCADE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      expires_at TIMESTAMPTZ NOT NULL,
      consumed_at TIMESTAMPTZ
    );
    CREATE INDEX IF NOT EXISTS loader_app_deliveries_expiry_idx
      ON loader_app_deliveries(expires_at);

    CREATE TABLE IF NOT EXISTS loader_app_public_deliveries (
      token_hash TEXT PRIMARY KEY,
      release_id BIGINT NOT NULL REFERENCES loader_app_releases(id) ON DELETE CASCADE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      expires_at TIMESTAMPTZ NOT NULL,
      consumed_at TIMESTAMPTZ
    );
    CREATE INDEX IF NOT EXISTS loader_app_public_deliveries_expiry_idx
      ON loader_app_public_deliveries(expires_at);
    CREATE TABLE IF NOT EXISTS loader_app_usage (
      id BIGSERIAL PRIMARY KEY,
      app_id BIGINT NOT NULL REFERENCES loader_apps(id) ON DELETE CASCADE,
      session_id BIGINT NOT NULL REFERENCES loader_sessions(id) ON DELETE CASCADE,
      started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      UNIQUE(app_id, session_id)
    );
    CREATE INDEX IF NOT EXISTS loader_app_usage_app_seen_idx
      ON loader_app_usage(app_id, last_seen_at DESC);
    CREATE INDEX IF NOT EXISTS loader_app_usage_session_idx
      ON loader_app_usage(session_id);

  `);

  const defaultApp = await pool.query(
    `INSERT INTO loader_apps(name, slug)
     VALUES('Meitnerium', 'meitnerium')
     ON CONFLICT(slug) DO UPDATE SET name = EXCLUDED.name
     RETURNING id`
  );
  const defaultAppId = defaultApp.rows[0].id;
  const legacyRelease = await pool.query(
    `SELECT r.id, r.version, r.source, r.sha256, r.size_bytes
     FROM loader_current_release c
     JOIN loader_releases r ON r.id = c.release_id
     WHERE c.singleton = TRUE
       AND NOT EXISTS (
         SELECT 1 FROM loader_app_current_releases acr WHERE acr.app_id = $1
       )
     LIMIT 1`,
    [defaultAppId]
  );
  if (legacyRelease.rowCount) {
    const old = legacyRelease.rows[0];
    const migrated = await pool.query(
      `INSERT INTO loader_app_releases(app_id, version, source, sha256, size_bytes)
       VALUES($1, $2, $3, $4, $5)
       RETURNING id`,
      [defaultAppId, old.version, old.source, old.sha256, old.size_bytes]
    );
    await pool.query(
      `INSERT INTO loader_app_current_releases(app_id, release_id)
       VALUES($1, $2) ON CONFLICT(app_id) DO NOTHING`,
      [defaultAppId, migrated.rows[0].id]
    );
  }
}
async function audit(type, detail) {
  await pool.query("INSERT INTO audit_events(event_type, detail) VALUES($1, $2)", [type, detail.slice(0, 500)]);
}

app.get("/health", async (_req, res) => {
  try { await pool.query("SELECT 1"); res.json({ ok: true }); }
  catch { res.status(503).json({ ok: false }); }
});
app.get("/admin", (req, res) => {
  res.set("Cache-Control", "no-store");
  return res.sendFile(path.join(__dirname, "public", "admin.html"));
});
app.get("/download", (_req, res) => {
  res.sendFile(path.join(__dirname, "public", "download.html"));
});
// Silent startup update check; never cached by CDN or the client.
app.get("/download/manifest.json", (_req, res) => {
  res.set({ "Cache-Control": "no-store", "Content-Type": "application/json; charset=utf-8" });
  res.sendFile(path.join(__dirname, "public", "download", "manifest.json"));
});
app.use(express.static(path.join(__dirname, "public"), { extensions: ["html"] }));

app.get("/admin/manager", (req, res) => {
  if (!req.session || req.session.admin !== true) return res.redirect("/admin");
  res.set("Cache-Control", "no-store");
  res.sendFile(path.join(__dirname, "public", "manager.html"));
});

app.get("/api/public/config", (_req, res) => {
  res.json({
    scriptName: "Roblox Luau Script",
    defaultHours: DEFAULT_HOURS,
    workinkConfigured: Boolean(WORKINK_URL),
    lootlabsConfigured: LOOTLABS_ENABLED
  });
});
app.get("/api/public/workink-link", (_req, res) => res.json({ url: WORKINK_URL }));

app.get("/loader.lua", (req, res) => {
  // Ordinary browser navigation asks for HTML; return a generic not-found page.
  // This is a convenience guard, not proof of executor identity.
  if (String(req.headers.accept || "").includes("text/html")) {
    return res.status(404).type("text/plain").send("Not found.");
  }
  res.set({
    "Content-Type": "text/plain; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer"
  });
  res.send(loaderBootstrapFor("meitnerium"));
});


/* Multi-script loader routes. Each script has its own immutable releases and active pointer. */
app.get("/:slug/loader.lua", (req, res) => {
  const slug = validScriptSlug(req.params.slug);
  if (!slug) return res.status(404).type("text/plain").send("Not found.");
  if (String(req.headers.accept || "").includes("text/html")) {
    return res.status(404).type("text/plain").send("Not found.");
  }
  pool.query("SELECT id FROM loader_apps WHERE slug = $1 LIMIT 1", [slug])
    .then(result => {
      if (!result.rowCount) return res.status(404).type("text/plain").send("Not found.");
      res.set({
        "Content-Type": "text/plain; charset=utf-8",
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer"
      });
      return res.send(loaderBootstrapFor(slug));
    })
    .catch(error => {
      console.error("Named loader bootstrap failed:", error.message);
      if (!res.headersSent) res.status(500).type("text/plain").send("Loader unavailable.");
    });
});

app.get("/api/admin/scripts", requireAdmin, async (_req, res) => {
  const result = await pool.query(
    `SELECT a.id, a.name, a.slug, a.created_at,
            r.version AS current_version, r.size_bytes AS current_size,
            r.sha256 AS current_sha256,
            COALESCE(u.active_sessions, 0)::int AS active_sessions,
            COALESCE(u.total_runs, 0)::int AS total_runs,
            u.last_used_at
     FROM loader_apps a
     LEFT JOIN loader_app_current_releases c ON c.app_id = a.id
     LEFT JOIN loader_app_releases r ON r.id = c.release_id
     LEFT JOIN (
       SELECT app_id,
              COUNT(*) FILTER (WHERE last_seen_at > NOW() - INTERVAL '120 seconds') AS active_sessions,
              COUNT(*) AS total_runs,
              MAX(last_seen_at) AS last_used_at
       FROM loader_app_usage
       GROUP BY app_id
     ) u ON u.app_id = a.id
     ORDER BY a.created_at ASC, a.id ASC`
  );
  res.json(result.rows);
});


app.get("/api/admin/scripts/stats", requireAdmin, async (_req, res) => {
  const result = await pool.query(
    `SELECT a.id, a.name, a.slug,
            COALESCE(u.active_sessions, 0)::int AS active_sessions,
            COALESCE(u.total_runs, 0)::int AS total_runs,
            u.last_used_at,
            r.version AS current_version
     FROM loader_apps a
     LEFT JOIN loader_app_current_releases c ON c.app_id = a.id
     LEFT JOIN loader_app_releases r ON r.id = c.release_id
     LEFT JOIN (
       SELECT app_id,
              COUNT(*) FILTER (WHERE last_seen_at > NOW() - INTERVAL '120 seconds') AS active_sessions,
              COUNT(*) AS total_runs,
              MAX(last_seen_at) AS last_used_at
       FROM loader_app_usage
       GROUP BY app_id
     ) u ON u.app_id = a.id
     ORDER BY active_sessions DESC, total_runs DESC, a.name ASC`
  );
  const scripts = result.rows;
  const summary = scripts.reduce((out, item) => {
    const active = Number(item.active_sessions) || 0;
    out.total_scripts += 1;
    out.active_sessions += active;
    out.total_runs += Number(item.total_runs) || 0;
    if (active > 0) out.in_use += 1;
    else out.unused += 1;
    return out;
  }, { total_scripts: 0, in_use: 0, unused: 0, active_sessions: 0, total_runs: 0 });
  res.set("Cache-Control", "no-store");
  res.json({ summary, scripts });
});

app.post("/api/admin/scripts", requireAdmin, async (req, res) => {
  const name = String(req.body?.name || "").trim();
  const slug = validScriptSlug(req.body?.slug);
  if (!name || name.length > 60) return res.status(400).json({ error: "Script name must be between 1 and 60 characters." });
  if (!slug) return res.status(400).json({ error: "Use a URL slug with lowercase letters, numbers and hyphens." });
  try {
    const result = await pool.query(
      "INSERT INTO loader_apps(name, slug) VALUES($1, $2) RETURNING id, name, slug, created_at",
      [name, slug]
    );
    await audit("loader.script_created", `Created script ${name} (/${slug}/loader.lua)`);
    return res.status(201).json({ success: true, script: result.rows[0], url: `${APP_URL}/${slug}/loader.lua` });
  } catch (error) {
    if (error.code === "23505") return res.status(409).json({ error: "That script URL is already in use." });
    console.error("Script creation failed:", error.message);
    return res.status(500).json({ error: "Could not create the script." });
  }
});

app.get("/api/admin/scripts/:slug/current", requireAdmin, async (req, res) => {
  const slug = validScriptSlug(req.params.slug);
  if (!slug) return res.status(404).json({ error: "Script not found." });
  const result = await pool.query(
    `SELECT r.id, r.version, r.source, r.sha256, r.size_bytes
     FROM loader_apps a
     LEFT JOIN loader_app_current_releases c ON c.app_id = a.id
     LEFT JOIN loader_app_releases r ON r.id = c.release_id
     WHERE a.slug = $1 LIMIT 1`,
    [slug]
  );
  if (!result.rowCount) return res.status(404).json({ error: "Script not found." });
  res.json(result.rows[0].id ? result.rows[0] : { id: null, version: "", source: "", sha256: "", size_bytes: 0 });
});

app.get("/api/admin/scripts/:slug/releases", requireAdmin, async (req, res) => {
  const slug = validScriptSlug(req.params.slug);
  if (!slug) return res.status(404).json({ error: "Script not found." });
  const result = await pool.query(
    `SELECT r.id, r.version, r.sha256, r.size_bytes, r.created_at,
            (c.release_id = r.id) AS current
     FROM loader_app_releases r
     JOIN loader_apps a ON a.id = r.app_id
     LEFT JOIN loader_app_current_releases c ON c.app_id = a.id
     WHERE a.slug = $1
     ORDER BY r.id DESC LIMIT 30`,
    [slug]
  );
  res.json(result.rows);
});

app.post("/api/admin/scripts/:slug/publish", requireAdmin, async (req, res) => {
  const slug = validScriptSlug(req.params.slug);
  if (!slug) return res.status(404).json({ error: "Script not found." });
  const source = typeof req.body?.source === "string" ? req.body.source : "";
  const version = String(req.body?.version || "").trim();
  const size = Buffer.byteLength(source, "utf8");
  if (!source.trim()) return res.status(400).json({ error: "Paste a Luau script before publishing." });
  if (size > LOADER_MAX_BYTES) return res.status(413).json({ error: "Script exceeds the 16 MB limit." });
  if (!/^[0-9A-Za-z][0-9A-Za-z._+-]{0,31}$/.test(version)) {
    return res.status(400).json({ error: "Use a version label such as 1.0.0." });
  }
  const digest = sha256(source);
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const appResult = await client.query("SELECT id, name FROM loader_apps WHERE slug = $1 FOR UPDATE", [slug]);
    if (!appResult.rowCount) {
      await client.query("ROLLBACK");
      return res.status(404).json({ error: "Script not found." });
    }
    const inserted = await client.query(
      `INSERT INTO loader_app_releases(app_id, version, source, sha256, size_bytes)
       VALUES($1, $2, $3, $4, $5) RETURNING id`,
      [appResult.rows[0].id, version, source, digest, size]
    );
    await client.query(
      `INSERT INTO loader_app_current_releases(app_id, release_id)
       VALUES($1, $2)
       ON CONFLICT(app_id) DO UPDATE SET release_id = EXCLUDED.release_id`,
      [appResult.rows[0].id, inserted.rows[0].id]
    );
    await client.query("COMMIT");
    await audit("loader.script_published", `Published ${appResult.rows[0].name} v${version} (${size} bytes)`);
    return res.status(201).json({ success: true, id: inserted.rows[0].id, slug, version, sha256: digest, size_bytes: size });
  } catch (error) {
    await client.query("ROLLBACK").catch(() => {});
    console.error("Named script publish failed:", error.message);
    return res.status(500).json({ error: "Could not publish the script." });
  } finally {
    client.release();
  }
});

app.post("/api/admin/scripts/:slug/rollback/:id", requireAdmin, async (req, res) => {
  const slug = validScriptSlug(req.params.slug);
  const id = Number(req.params.id);
  if (!slug || !Number.isSafeInteger(id) || id < 1) return res.status(400).json({ error: "Invalid release." });
  const result = await pool.query(
    `SELECT r.id, r.version, a.id AS app_id
     FROM loader_app_releases r
     JOIN loader_apps a ON a.id = r.app_id
     WHERE r.id = $1 AND a.slug = $2`,
    [id, slug]
  );
  if (!result.rowCount) return res.status(404).json({ error: "Release not found for this script." });
  await pool.query(
    `INSERT INTO loader_app_current_releases(app_id, release_id)
     VALUES($1, $2)
     ON CONFLICT(app_id) DO UPDATE SET release_id = EXCLUDED.release_id`,
    [result.rows[0].app_id, id]
  );
  await audit("loader.script_rollback", `Restored ${slug} to v${result.rows[0].version} (#${id})`);
  res.json({ success: true, id, version: result.rows[0].version });
});

app.get("/api/loader/:slug/public-delivery", publicLimiter, async (req, res) => {
  const slug = validScriptSlug(req.params.slug);
  if (!slug) return res.status(404).json({ success: false, error: "SCRIPT_NOT_FOUND" });

  try {
    const current = await pool.query(
      `SELECT r.id, r.version, r.sha256, r.size_bytes
       FROM loader_apps a
       JOIN loader_app_current_releases c ON c.app_id = a.id
       JOIN loader_app_releases r ON r.id = c.release_id
       WHERE a.slug = $1 LIMIT 1`,
      [slug]
    );
    if (!current.rowCount) {
      return res.status(503).json({ success: false, error: "RELEASE_UNAVAILABLE" });
    }

    const release = current.rows[0];
    const deliveryToken = crypto.randomBytes(32).toString("hex");
    await pool.query(
      `INSERT INTO loader_app_public_deliveries(token_hash, release_id, expires_at)
       VALUES($1, $2, NOW() + ($3 * INTERVAL '1 second'))`,
      [sha256(deliveryToken), release.id, LOADER_DELIVERY_SECONDS]
    );

    res.set("Cache-Control", "no-store");
    return res.json({
      success: true,
      delivery: {
        url: `/api/loader/${slug}/public-payload?t=${deliveryToken}`,
        sha256: release.sha256,
        size: release.size_bytes,
        version: release.version
      }
    });
  } catch (error) {
    console.error("Public loader delivery creation failed:", error.message);
    return res.status(500).json({ success: false, error: "DELIVERY_FAILED" });
  }
});

app.get("/api/loader/:slug/public-payload", publicLimiter, async (req, res) => {
  const slug = validScriptSlug(req.params.slug);
  const token = String(req.query.t || "").toLowerCase();
  if (!slug || !/^[a-f0-9]{64}$/.test(token)) return res.status(404).send("Not found.");

  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const result = await client.query(
      `SELECT d.token_hash, r.source
       FROM loader_app_public_deliveries d
       JOIN loader_app_releases r ON r.id = d.release_id
       JOIN loader_apps a ON a.id = r.app_id
       WHERE a.slug = $1 AND d.token_hash = $2
         AND d.consumed_at IS NULL AND d.expires_at > NOW()
       FOR UPDATE OF d`,
      [slug, sha256(token)]
    );

    if (!result.rowCount) {
      await client.query("ROLLBACK");
      return res.status(404).send("Delivery unavailable.");
    }

    await client.query(
      "UPDATE loader_app_public_deliveries SET consumed_at = NOW() WHERE token_hash = $1",
      [sha256(token)]
    );
    await client.query("COMMIT");
    res.set({
      "Content-Type": "text/plain; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "no-referrer"
    });
    return res.send(result.rows[0].source);
  } catch (error) {
    await client.query("ROLLBACK").catch(() => {});
    console.error("Public script payload delivery failed:", error.message);
    return res.status(500).send("Delivery failed.");
  } finally {
    client.release();
  }
});

app.post("/api/loader/:slug/delivery", publicLimiter, async (req, res) => {
  const slug = validScriptSlug(req.params.slug);
  if (!slug) return res.status(404).json({ success: false, error: "SCRIPT_NOT_FOUND" });
  const deviceId = String(req.body?.device_id || "").trim();
  const session = await getLoaderSession(req, deviceId);
  if (!session) return res.status(403).json({ success: false, error: "SESSION_INVALID" });
  const current = await pool.query(
    `SELECT r.id, r.version, r.sha256, r.size_bytes
     FROM loader_apps a
     JOIN loader_app_current_releases c ON c.app_id = a.id
     JOIN loader_app_releases r ON r.id = c.release_id
     WHERE a.slug = $1 LIMIT 1`,
    [slug]
  );
  if (!current.rowCount) return res.status(503).json({ success: false, error: "RELEASE_UNAVAILABLE" });
  const release = current.rows[0];
  const deliveryToken = crypto.randomBytes(32).toString("hex");
  await pool.query(
    `INSERT INTO loader_app_deliveries(token_hash, session_id, release_id, expires_at)
     VALUES($1, $2, $3, NOW() + ($4 * INTERVAL '1 second'))`,
    [sha256(deliveryToken), session.session_id, release.id, LOADER_DELIVERY_SECONDS]
  );
  res.set("Cache-Control", "no-store");
  res.json({
    success: true,
    delivery: {
      url: `/api/loader/${slug}/payload?t=${deliveryToken}`,
      sha256: release.sha256,
      size: release.size_bytes,
      version: release.version
    }
  });
});


app.post("/api/loader/:slug/heartbeat", publicLimiter, async (req, res) => {
  const slug = validScriptSlug(req.params.slug);
  if (!slug) return res.status(404).json({ success: false, error: "SCRIPT_NOT_FOUND" });
  const deviceId = String(req.body?.device_id || "").trim();
  const session = await getLoaderSession(req, deviceId);
  if (!session) return res.status(403).json({ success: false, error: "SESSION_INVALID" });

  const appResult = await pool.query("SELECT id FROM loader_apps WHERE slug = $1 LIMIT 1", [slug]);
  if (!appResult.rowCount) return res.status(404).json({ success: false, error: "SCRIPT_NOT_FOUND" });

  await pool.query(
    "UPDATE loader_sessions SET last_seen_at = NOW(), expires_at = NOW() + ($2 * INTERVAL '1 second') WHERE id = $1",
    [session.session_id, LOADER_SESSION_SECONDS]
  );
  await pool.query(
    `INSERT INTO loader_app_usage(app_id, session_id, started_at, last_seen_at)
     VALUES($1, $2, NOW(), NOW())
     ON CONFLICT(app_id, session_id)
     DO UPDATE SET last_seen_at = EXCLUDED.last_seen_at`,
    [appResult.rows[0].id, session.session_id]
  );
  res.set("Cache-Control", "no-store");
  res.json({ success: true, heartbeat_interval: 45 });
});

app.get("/api/loader/:slug/payload", publicLimiter, async (req, res) => {
  const slug = validScriptSlug(req.params.slug);
  const token = String(req.query.t || "").toLowerCase();
  if (!slug || !/^[a-f0-9]{64}$/.test(token)) return res.status(404).send("Not found.");
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const result = await client.query(
      `SELECT d.token_hash, d.session_id, r.source, s.device_hash,
              k.revoked_at, k.expires_at AS key_expires_at,
              k.hwid_enabled, k.hwid_hash
       FROM loader_app_deliveries d
       JOIN loader_sessions s ON s.id = d.session_id
       JOIN license_keys k ON k.id = s.license_key_id
       JOIN loader_app_releases r ON r.id = d.release_id
       JOIN loader_apps a ON a.id = r.app_id
       WHERE a.slug = $1 AND d.token_hash = $2 AND d.consumed_at IS NULL
         AND d.expires_at > NOW() AND s.expires_at > NOW()
       FOR UPDATE OF d`,
      [slug, sha256(token)]
    );
    if (!result.rowCount) {
      await client.query("ROLLBACK");
      return res.status(404).send("Delivery unavailable.");
    }
    const row = result.rows[0];
    if (row.revoked_at || new Date(row.key_expires_at).getTime() <= Date.now()
      || (row.hwid_enabled && row.hwid_hash !== row.device_hash)) {
      await client.query("ROLLBACK");
      return res.status(403).send("License unavailable.");
    }
    await client.query("UPDATE loader_app_deliveries SET consumed_at = NOW() WHERE token_hash = $1", [sha256(token)]);
    await client.query("COMMIT");
    res.set({
      "Content-Type": "text/plain; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "no-referrer"
    });
    return res.send(row.source);
  } catch (error) {
    await client.query("ROLLBACK").catch(() => {});
    console.error("Named script payload delivery failed:", error.message);
    return res.status(500).send("Delivery failed.");
  } finally {
    client.release();
  }
});

// Admin-only script publishing. Each publish creates an immutable release.
app.get("/api/admin/loader/current", requireAdmin, async (_req, res) => {
  const result = await pool.query(
    `SELECT r.id, r.version, r.source, r.sha256, r.size_bytes
     FROM loader_current_release c
     JOIN loader_releases r ON r.id = c.release_id
     WHERE c.singleton = TRUE`
  );
  res.json(result.rowCount ? result.rows[0] : { id: null, version: "", source: "", sha256: "", size_bytes: 0 });
});

app.get("/api/admin/loader/releases", requireAdmin, async (_req, res) => {
  const result = await pool.query(
    `SELECT r.id, r.version, r.sha256, r.size_bytes, r.created_at,
            (c.release_id = r.id) AS current
     FROM loader_releases r
     LEFT JOIN loader_current_release c ON c.singleton = TRUE
     ORDER BY r.id DESC LIMIT 30`
  );
  res.json(result.rows);
});

app.post("/api/admin/loader/publish", requireAdmin, async (req, res) => {
  const source = typeof req.body?.source === "string" ? req.body.source : "";
  const version = String(req.body?.version || "").trim();
  const size = Buffer.byteLength(source, "utf8");
  if (!source.trim()) return res.status(400).json({ error: "Paste a Luau script before publishing." });
  if (size > LOADER_MAX_BYTES) return res.status(413).json({ error: "Script exceeds the 16 MB limit." });
  if (!/^[0-9A-Za-z][0-9A-Za-z._+-]{0,31}$/.test(version)) {
    return res.status(400).json({ error: "Use a version label such as 1.0.0." });
  }
  const digest = sha256(source);
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const inserted = await client.query(
      `INSERT INTO loader_releases(version, source, sha256, size_bytes)
       VALUES($1, $2, $3, $4) RETURNING id`,
      [version, source, digest, size]
    );
    await client.query(
      `INSERT INTO loader_current_release(singleton, release_id)
       VALUES(TRUE, $1)
       ON CONFLICT(singleton) DO UPDATE SET release_id = EXCLUDED.release_id`,
      [inserted.rows[0].id]
    );
    await client.query("COMMIT");
    await audit("loader.published", `Published Meitnerium v${version} (${size} bytes)`);
    res.status(201).json({ success: true, id: inserted.rows[0].id, version, sha256: digest, size_bytes: size });
  } catch (error) {
    await client.query("ROLLBACK").catch(() => {});
    console.error("Loader publish failed:", error.message);
    res.status(500).json({ error: "Could not publish the script." });
  } finally {
    client.release();
  }
});

app.post("/api/admin/loader/rollback/:id", requireAdmin, async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isSafeInteger(id) || id < 1) return res.status(400).json({ error: "Invalid release." });
  const result = await pool.query("SELECT id, version FROM loader_releases WHERE id = $1", [id]);
  if (!result.rowCount) return res.status(404).json({ error: "Release not found." });
  await pool.query(
    `INSERT INTO loader_current_release(singleton, release_id)
     VALUES(TRUE, $1)
     ON CONFLICT(singleton) DO UPDATE SET release_id = EXCLUDED.release_id`,
    [id]
  );
  await audit("loader.rollback", `Rolled back Meitnerium loader to v${result.rows[0].version} (#${id})`);
  res.json({ success: true, id, version: result.rows[0].version });
});

// Loader key -> short-lived device-bound session. Only a hash of the token is stored.
app.post("/api/loader/session", publicLimiter, async (req, res) => {
  const key = String(req.body?.key || "").trim();
  const deviceId = String(req.body?.device_id || "").trim();
  if (key.length < 12 || key.length > 100 || deviceId.length < 8 || deviceId.length > 256) {
    return res.status(400).json({ success: false, error: "BAD_REQUEST" });
  }
  const found = await pool.query("SELECT * FROM license_keys WHERE key_hash = $1 LIMIT 1", [sha256(key)]);
  if (!found.rowCount || keyStatus(found.rows[0]) !== "active") {
    return res.status(403).json({ success: false, error: "KEY_INVALID" });
  }
  const license = found.rows[0];
  if (license.script_slug) {
    return res.status(403).json({ success: false, error: "SCRIPT_SCOPE_REQUIRED" });
  }
  const deviceHash = sha256(deviceId);
  if (license.hwid_enabled) {
    const locked = await pool.query(
      `UPDATE license_keys
       SET hwid_hash = COALESCE(hwid_hash, $2), last_used_at = NOW(), use_count = use_count + 1
       WHERE id = $1 AND (hwid_hash IS NULL OR hwid_hash = $2)
       RETURNING id`,
      [license.id, deviceHash]
    );
    if (!locked.rowCount) return res.status(403).json({ success: false, error: "DEVICE_MISMATCH" });
  } else {
    await pool.query("UPDATE license_keys SET last_used_at = NOW(), use_count = use_count + 1 WHERE id = $1", [license.id]);
  }
  const token = crypto.randomBytes(32).toString("hex");
  await pool.query(
    `INSERT INTO loader_sessions(token_hash, license_key_id, device_hash, expires_at)
     VALUES($1, $2, $3, NOW() + ($4 * INTERVAL '1 second'))`,
    [sha256(token), license.id, deviceHash, LOADER_SESSION_SECONDS]
  );
  res.set("Cache-Control", "no-store");
  res.json({ success: true, token, expires_in: LOADER_SESSION_SECONDS });
});

app.post("/api/loader/session/renew", publicLimiter, async (req, res) => {
  const deviceId = String(req.body?.device_id || "").trim();
  const oldToken = bearerToken(req);
  if (!oldToken || deviceId.length < 8 || deviceId.length > 256) {
    return res.status(400).json({ success: false, error: "BAD_REQUEST" });
  }
  const oldHash = sha256(oldToken);
  const newToken = crypto.randomBytes(32).toString("hex");
  const newHash = sha256(newToken);
  const result = await pool.query(
    `UPDATE loader_sessions s
     SET token_hash = $3,
         expires_at = NOW() + ($4 * INTERVAL '1 second'),
         last_seen_at = NOW()
     FROM license_keys k
     WHERE s.token_hash = $1 AND s.device_hash = $2
       AND s.expires_at > NOW()
       AND k.id = s.license_key_id
       AND k.revoked_at IS NULL AND k.expires_at > NOW()
       AND k.script_slug IS NULL
       AND (NOT k.hwid_enabled OR k.hwid_hash = s.device_hash)
     RETURNING s.id`,
    [oldHash, sha256(deviceId), newHash, LOADER_SESSION_SECONDS]
  );
  if (!result.rowCount) return res.status(403).json({ success: false, error: "SESSION_INVALID" });
  res.set("Cache-Control", "no-store");
  res.json({ success: true, token: newToken, expires_in: LOADER_SESSION_SECONDS });
});

app.post("/api/loader/delivery", publicLimiter, async (req, res) => {
  const deviceId = String(req.body?.device_id || "").trim();
  const session = await getLoaderSession(req, deviceId);
  if (!session) return res.status(403).json({ success: false, error: "SESSION_INVALID" });
  const current = await pool.query(
    `SELECT r.id, r.version, r.sha256, r.size_bytes
     FROM loader_current_release c
     JOIN loader_releases r ON r.id = c.release_id
     WHERE c.singleton = TRUE`
  );
  if (!current.rowCount) return res.status(503).json({ success: false, error: "RELEASE_UNAVAILABLE" });
  const release = current.rows[0];
  const deliveryToken = crypto.randomBytes(32).toString("hex");
  await pool.query(
    `INSERT INTO loader_deliveries(token_hash, session_id, release_id, expires_at)
     VALUES($1, $2, $3, NOW() + ($4 * INTERVAL '1 second'))`,
    [sha256(deliveryToken), session.session_id, release.id, LOADER_DELIVERY_SECONDS]
  );
  res.set("Cache-Control", "no-store");
  res.json({
    success: true,
    delivery: {
      url: `/api/loader/payload?t=${deliveryToken}`,
      sha256: release.sha256,
      size: release.size_bytes,
      version: release.version
    }
  });
});

app.get("/api/loader/payload", publicLimiter, async (req, res) => {
  const token = String(req.query.t || "").toLowerCase();
  if (!/^[a-f0-9]{64}$/.test(token)) return res.status(404).send("Not found.");
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const result = await client.query(
      `SELECT d.token_hash, d.session_id, r.source, s.device_hash,
              s.expires_at AS session_expires_at, k.revoked_at,
              k.expires_at AS key_expires_at, k.hwid_enabled, k.hwid_hash
       FROM loader_deliveries d
       JOIN loader_sessions s ON s.id = d.session_id
       JOIN license_keys k ON k.id = s.license_key_id
       JOIN loader_releases r ON r.id = d.release_id
       WHERE d.token_hash = $1 AND d.consumed_at IS NULL
         AND d.expires_at > NOW() AND s.expires_at > NOW()
       FOR UPDATE OF d`,
      [sha256(token)]
    );
    if (!result.rowCount) {
      await client.query("ROLLBACK");
      return res.status(404).send("Delivery unavailable.");
    }
    const row = result.rows[0];
    if (row.revoked_at || new Date(row.key_expires_at).getTime() <= Date.now()
      || (row.hwid_enabled && row.hwid_hash !== row.device_hash)) {
      await client.query("ROLLBACK");
      return res.status(403).send("License unavailable.");
    }
    await client.query("UPDATE loader_deliveries SET consumed_at = NOW() WHERE token_hash = $1", [sha256(token)]);
    await client.query("COMMIT");
    res.set({
      "Content-Type": "text/plain; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "no-referrer"
    });
    return res.send(row.source);
  } catch (error) {
    await client.query("ROLLBACK").catch(() => {});
    console.error("Loader payload delivery failed:", error.message);
    return res.status(500).send("Delivery failed.");
  } finally {
    client.release();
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
  const requestedSlug = String(req.body?.scriptSlug || "").trim().toLowerCase();
  const scriptSlug = requestedSlug ? validScriptSlug(requestedSlug) : null;
  if (!hours) return res.status(400).json({ error: "Duration must be between 1 and 8760 hours." });
  if (requestedSlug && !scriptSlug) return res.status(400).json({ error: "Choose a valid script." });
  if (scriptSlug) {
    const script = await pool.query("SELECT slug FROM loader_apps WHERE slug = $1 LIMIT 1", [scriptSlug]);
    if (!script.rowCount) return res.status(404).json({ error: "Selected script was not found." });
  }

  const customPrefix = cleanPrefix(req.body?.prefix);
  const key = customPrefix ? customPrefix + "-" + crypto.randomBytes(18).toString("hex").toUpperCase() : makeKey();
  const expiresAt = new Date(Date.now() + hours * 3600000);
  const result = await pool.query(
    `INSERT INTO license_keys(key_hash,key_prefix,source,script_slug,expires_at,hwid_enabled)
     VALUES($1,$2,'manual',$3,$4,$5) RETURNING *`,
    [sha256(key), key.slice(0, 12), scriptSlug, expiresAt, hwidEnabled]
  );
  await audit("key.created", `Manual key ${key.slice(0, 12)} created for ${hours}h${scriptSlug ? ` / script: ${scriptSlug}` : " / all scripts"}`);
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

// LootLabs uses a fresh RedSquare protected URL for each checkout. The PUID is
// embedded only in the protected destination, not added to the public RedSquare URL.
app.post("/api/lootlabs/checkout", publicLimiter, async (req, res) => {
  if (!LOOTLABS_ENABLED) {
    return res.status(503).json({ error: "LootLabs protection is not configured." });
  }
  const clientIp = normalizeIp(req.ip || req.socket.remoteAddress);
  if (!clientIp) return res.status(400).json({ error: "Could not identify this connection." });

  const puid = crypto.randomBytes(24).toString("hex");
  const puidHash = sha256(puid);
  try {
    await pool.query(
      "INSERT INTO lootlabs_checkouts(puid_hash, client_ip, expires_at) VALUES($1, $2, NOW() + INTERVAL '30 minutes')",
      [puidHash, clientIp]
    );

    const destination = new URL("/lootlabs/return", APP_URL);
    destination.searchParams.set("puid", puid);
    const createResponse = await fetch("https://kys.linkvertise.lol/api/v3/links", {
      method: "POST",
      headers: {
        "c-api-key": REDSQUARE_API_KEY,
        "Content-Type": "application/json",
        "Accept": "application/json"
      },
      body: JSON.stringify({
        destination_url: destination.toString(),
        monetization: {
          provider: "lootlabs",
          provider_key: LOOTLABS_API_KEY,
          settings: { tasks: LOOTLABS_TASKS, tier: LOOTLABS_TIER }
        },
        protection: {
          min_completion_seconds: 1,
          detect_userscripts: true,
          detect_unicode_userscripts: true,
          bypass_presets: ["bypass.city", "trw-api"],
          vm: { enabled: true, level: "medium" }
        },
        on_detection: "block"
      }),
      signal: AbortSignal.timeout(12000)
    });
    const created = await createResponse.json().catch(() => ({}));
    if (!createResponse.ok || created.success !== true || typeof created.link !== "string") {
      const reason = created.error?.message || created.error?.code || `HTTP ${createResponse.status}`;
      console.error("RedSquare link creation failed:", String(reason).slice(0, 240));
      await pool.query(
        "UPDATE lootlabs_checkouts SET status = 'expired' WHERE puid_hash = $1 AND status = 'pending'",
        [puidHash]
      );
      return res.status(502).json({
        error: "RedSquare could not create a protected link. Check the RedSquare and LootLabs API keys."
      });
    }

    let protectedUrl;
    try { protectedUrl = new URL(created.link); }
    catch { throw new Error("RedSquare returned an invalid protected URL."); }
    const allowedHosts = new Set(["kys.linkvertise.lol", "red-square.space", "rs.linkvertise.lol"]);
    if (protectedUrl.protocol !== "https:" || !allowedHosts.has(protectedUrl.hostname.toLowerCase())
      || !/^\/DTOM\/[a-f0-9-]{20,80}$/i.test(protectedUrl.pathname)) {
      throw new Error("RedSquare returned an untrusted protected URL.");
    }

    await pool.query(
      "UPDATE lootlabs_checkouts SET redsquare_link_id = $2 WHERE puid_hash = $1",
      [puidHash, String(created.id || "").slice(0, 80)]
    );
    // Share the one-time checkout cookie across the apex and www hostnames.
    // APP_URL is the canonical return host; stripping www lets the cookie reach both.
    const checkoutCookieDomain = new URL(APP_URL).hostname.toLowerCase().replace(/^www\./, "");
    res.cookie("meitnerium.lootlabs", puid, {
      httpOnly: true,
      secure: process.env.NODE_ENV === "production",
      sameSite: "lax",
      maxAge: 30 * 60 * 1000,
      path: "/",
      domain: checkoutCookieDomain
    });
    res.set("Cache-Control", "no-store");
    return res.json({ url: protectedUrl.toString() });
  } catch (error) {
    await pool.query(
      "UPDATE lootlabs_checkouts SET status = 'expired' WHERE puid_hash = $1 AND status = 'pending'",
      [puidHash]
    ).catch(() => {});
    console.error("LootLabs protected checkout failed:", error.message);
    return res.status(502).json({ error: "Could not create a protected LootLabs checkpoint. Please try again." });
  }
});

// RedSquare only redirects to this destination after its protected LootLabs flow
// completes. The random destination PUID and matching HttpOnly cookie make each
// return single-checkout and single-device; a flagged RedSquare report is rejected.
app.get("/lootlabs/return", publicLimiter, async (req, res) => {
  const puid = String(req.query.puid || "").trim().toLowerCase();
  const cookiePuid = readCookie(req, "meitnerium.lootlabs").toLowerCase();
  const validPuid = /^[a-f0-9]{48}$/.test(puid);
  const matchingCookie = validPuid && safeEqual(puid, cookiePuid);
  const redSquareFlagged = Object.prototype.hasOwnProperty.call(req.query, "RS_EvaluationDT");
  if (!validPuid || !matchingCookie || redSquareFlagged) {
    console.warn("LootLabs return preflight rejected:", {
      validPuid,
      matchingCookie,
      redSquareFlagged,
      host: req.hostname
    });
    return res.status(403).type("text/plain").send("LootLabs checkpoint verification failed. Start a new checkout.");
  }

  const clientIp = normalizeIp(req.ip || req.socket.remoteAddress);
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const found = await client.query(
      "SELECT * FROM lootlabs_checkouts WHERE puid_hash = $1 FOR UPDATE",
      [sha256(puid)]
    );
    if (!found.rowCount) {
      await client.query("ROLLBACK");
      return res.status(404).type("text/plain").send("Checkout not found.");
    }
    const checkout = found.rows[0];
    if (new Date(checkout.expires_at).getTime() <= Date.now()) {
      if (checkout.status === "pending") {
        await client.query("UPDATE lootlabs_checkouts SET status = 'expired' WHERE puid_hash = $1", [sha256(puid)]);
      }
      await client.query("COMMIT");
      return res.status(410).type("text/plain").send("Checkout expired. Start again.");
    }
    if (normalizeIp(checkout.client_ip) !== clientIp) {
      await client.query(
        "INSERT INTO audit_events(event_type, detail) VALUES('lootlabs.rejected', 'Return IP did not match checkout IP')"
      );
      await client.query("COMMIT");
      return res.status(403).type("text/plain").send("Checkout connection changed. Start again.");
    }

    if (checkout.status === "pending") {
      const key = makeKey();
      const expiresAt = new Date(Date.now() + DEFAULT_HOURS * 3600000);
      const keyResult = await client.query(
        "INSERT INTO license_keys(key_hash, key_prefix, source, expires_at) VALUES($1, $2, 'lootlabs', $3) RETURNING id",
        [sha256(key), key.slice(0, 12), expiresAt]
      );
      const encrypted = encryptLootLabsKey(key);
      await client.query(
        `UPDATE lootlabs_checkouts
         SET status = 'issued', license_key_id = $2, key_ciphertext = $3, key_iv = $4, key_tag = $5
         WHERE puid_hash = $1`,
        [sha256(puid), keyResult.rows[0].id,
         encrypted.key_ciphertext, encrypted.key_iv, encrypted.key_tag]
      );
      await client.query(
        "INSERT INTO audit_events(event_type, detail) VALUES('lootlabs.key_issued', $1)",
        [`RedSquare LootLabs completion issued ${key.slice(0, 12)}`]
      );
    } else if (checkout.status !== "issued") {
      await client.query("ROLLBACK");
      return res.status(410).type("text/plain").send("Checkout is no longer valid. Start again.");
    }

    await client.query("COMMIT");
    res.set({
      "Cache-Control": "no-store",
      "Referrer-Policy": "no-referrer",
      "X-Content-Type-Options": "nosniff"
    });
    return res.sendFile(path.join(__dirname, "public", "lootlabs-return.html"));
  } catch (error) {
    await client.query("ROLLBACK").catch(() => {});
    console.error("LootLabs return failed:", error.message);
    return res.status(500).type("text/plain").send("Could not complete LootLabs verification.");
  } finally {
    client.release();
  }
});

app.get("/api/lootlabs/status", publicLimiter, async (req, res) => {
  const puid = readCookie(req, "meitnerium.lootlabs");
  if (!/^[a-f0-9]{48}$/.test(puid)) return res.status(403).json({ status: "invalid" });
  try {
    const result = await pool.query(
      "SELECT status, expires_at, client_ip, key_ciphertext, key_iv, key_tag FROM lootlabs_checkouts WHERE puid_hash = $1 LIMIT 1",
      [sha256(puid)]
    );
    if (!result.rowCount) return res.status(404).json({ status: "invalid" });
    const row = result.rows[0];
    if (normalizeIp(row.client_ip) !== normalizeIp(req.ip || req.socket.remoteAddress)) {
      return res.status(403).json({ status: "invalid" });
    }
    if (new Date(row.expires_at).getTime() <= Date.now() && row.status === "pending") {
      await pool.query(
        "UPDATE lootlabs_checkouts SET status = 'expired' WHERE puid_hash = $1 AND status = 'pending'",
        [sha256(puid)]
      );
      return res.json({ status: "expired" });
    }
    if (row.status === "expired") return res.json({ status: "expired" });
    if (row.status !== "issued" || !row.key_ciphertext || !row.key_iv || !row.key_tag) {
      return res.json({ status: "pending" });
    }
    res.set("Cache-Control", "no-store");
    return res.json({ status: "issued", key: decryptLootLabsKey(row), expiresAt: row.expires_at });
  } catch (error) {
    console.error("LootLabs status failed:", error.message);
    return res.status(500).json({ status: "error" });
  }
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

// Script-side validation endpoint. HWID is optional and is a client-provided device ID,
// not a guaranteed physical hardware fingerprint.
app.post("/api/keys/validate", publicLimiter, async (req, res) => {
  const key = String(req.body?.key || "").trim();
  const deviceId = String(req.body?.deviceId || "").trim();
  const requestedSlug = String(req.body?.scriptSlug || "").trim().toLowerCase();
  const scriptSlug = requestedSlug ? validScriptSlug(requestedSlug) : null;
  if (key.length < 12 || key.length > 100) return res.status(400).json({ valid: false, error: "Invalid key format." });
  if (requestedSlug && !scriptSlug) return res.status(400).json({ valid: false, error: "Invalid script." });
  const result = await pool.query("SELECT * FROM license_keys WHERE key_hash=$1", [sha256(key)]);
  if (!result.rowCount) return res.status(404).json({ valid: false, error: "Key not found." });
  const row = result.rows[0];
  if (row.script_slug && row.script_slug !== scriptSlug) {
    return res.status(403).json({ valid: false, error: "This key is restricted to a different script." });
  }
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
  res.json({ valid: true, expiresAt: row.expires_at, hwidEnabled: row.hwid_enabled, scriptSlug: row.script_slug || null });
});

// Meitnerium secure backend routes (auth, settings, licenses, signed releases).
require("./api/backend").registerBackendRoutes(app, pool);

// Forward unmatched /api/* requests to an optional separate backend.
// BACKEND_URL is a server-side env var (never exposed to clients).
app.use("/api", (req, res) => {
  const target = process.env.BACKEND_URL;
  if (!target) return res.status(503).json({ error: "API backend not configured.", code: "backend_unavailable" });
  let u;
  try { u = new URL(req.originalUrl, target.replace(/\/+$/, "") + "/"); }
  catch { return res.status(502).json({ error: "Bad backend URL.", code: "backend_error" }); }
  const lib = u.protocol === "https:" ? https : http;
  const headers = {
    "Accept": "application/json",
    "X-Forwarded-For": req.ip || req.socket.remoteAddress || "unknown",
    "X-Client-Version": req.headers["x-client-version"] || ""
  };
  if (req.headers.authorization) headers["Authorization"] = req.headers.authorization;
  if (req.headers["content-type"]) headers["Content-Type"] = req.headers["content-type"];
  const upstream = lib.request({
    protocol: u.protocol, hostname: u.hostname, port: u.port || (u.protocol === "https:" ? 443 : 80),
    path: u.pathname + u.search, method: req.method, headers, timeout: 15000
  }, (up) => {
    res.status(up.statusCode || 502);
    const ct = up.headers["content-type"];
    if (ct) res.set("Content-Type", ct);
    res.set("Cache-Control", "no-store");
    up.pipe(res);
  });
  upstream.on("timeout", () => upstream.destroy(new Error("Backend timeout")));
  upstream.on("error", () => {
    if (!res.headersSent) res.status(502).json({ error: "API backend unavailable.", code: "backend_unavailable" });
  });
  req.pipe(upstream);
});

app.get("*", (req, res, next) => {
  if (req.path.startsWith("/api/") || req.path.startsWith("/workink/")) return next();
  res.sendFile(path.join(__dirname, "public", "index.html"));
});

initDb().then(() => {
  app.listen(PORT, "0.0.0.0", () => console.log(`Key system listening on 0.0.0.0:${PORT}`));
}).catch(err => {
  console.error("Database initialization failed:", err);
  process.exit(1);
});
