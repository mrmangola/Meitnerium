require("dotenv").config();

const crypto = require("crypto");
const path = require("path");
const net = require("net");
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
const LOOTLABS_API_TOKEN = process.env.LOOTLABS_API_TOKEN || "";

if (LOOTLABS_API_TOKEN && !/^[a-f0-9]{64}$/i.test(LOOTLABS_API_TOKEN)) {
  console.error("LOOTLABS_API_TOKEN must be the 64-character hexadecimal API token from LootLabs.");
  process.exit(1);
}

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

let lootLabsEncryptedReturnData = null;
let lootLabsEncryptionPromise = null;

async function getLootLabsEncryptedReturnData() {
  if (!LOOTLABS_API_TOKEN) return null;
  if (lootLabsEncryptedReturnData) return lootLabsEncryptedReturnData;
  if (lootLabsEncryptionPromise) return lootLabsEncryptionPromise;

  lootLabsEncryptionPromise = (async () => {
    const destinationUrl = `${APP_URL}/lootlabs/return`;
    const response = await fetch("https://creators.lootlabs.gg/api/public/url_encryptor", {
      method: "POST",
      headers: {
        "Authorization": `Bearer ${LOOTLABS_API_TOKEN}`,
        "Content-Type": "application/json",
        "Accept": "application/json"
      },
      body: JSON.stringify({
        destination_url: destinationUrl,
        api_token: LOOTLABS_API_TOKEN
      }),
      signal: AbortSignal.timeout(10000)
    });

    if (!response.ok) {
      throw new Error(`LootLabs redirect encryption failed (HTTP ${response.status}).`);
    }

    const result = await response.json();
    const encrypted = typeof result.message === "string" ? result.message.trim() : "";
    if (!["created", "fetched"].includes(String(result.type || "").toLowerCase())
      || !encrypted
      || !/^[A-Za-z0-9%+/_=-]+$/.test(encrypted)) {
      throw new Error("LootLabs returned an invalid encrypted destination.");
    }

    lootLabsEncryptedReturnData = encrypted;
    return encrypted;
  })();

  try {
    return await lootLabsEncryptionPromise;
  } finally {
    lootLabsEncryptionPromise = null;
  }
}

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

const LOADER_BOOTSTRAP = String.raw`-- Meitnerium remote loader
-- The bootstrap is public; script source delivery requires a valid Meitnerium key.
local API = "__API_ORIGIN__"
local SCRIPT_SLUG = "__SCRIPT_SLUG__"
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
if not requestFn then warn("[Meitnerium] No supported HTTP request function was found (request/http_request/syn.request/http.request).") return end
if type(loadstring) ~= "function" then warn("[Meitnerium] loadstring is unavailable in this environment.") return end

local function deviceId()
  local ok, value = pcall(function()
    if type(gethwid) == "function" then return gethwid() end
    return game:GetService("RbxAnalyticsService"):GetClientId()
  end)
  if ok and type(value) == "string" and #value >= 8 and #value <= 256 then return value end
  return nil
end

local DEVICE = deviceId()
if not DEVICE then warn("[Meitnerium] Could not identify this device.") return end

local function send(method, route, body, token)
  local headers = { ["Accept"] = "application/json" }
  if body ~= nil then headers["Content-Type"] = "application/json" end
  if token then headers["Authorization"] = "Bearer " .. token end
  local ok, response = pcall(requestFn, {
    Url = API .. route,
    Method = method,
    Headers = headers,
    Body = body ~= nil and HttpService:JSONEncode(body) or nil
  })
  if not ok then return 0, "REQUEST_ERROR: " .. tostring(response) end
  if type(response) ~= "table" then return 0, "REQUEST_ERROR: executor returned a non-table response" end
  local status = tonumber(response.StatusCode or response.Status or response.status_code or response.statusCode) or 0
  local content = response.Body or response.body or response.Response or ""
  return status, tostring(content)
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
-- SHA self-test is performed after the UI is created so failures are visible.


local old
pcall(function()
  local G = (type(getgenv) == "function" and getgenv()) or _G
  old = G.__MEITNERIUM_LOADER_GUI
  if old and old.Destroy then old:Destroy() end
end)

local gui = Instance.new("ScreenGui")
gui.Name = "MeitneriumLoader"
gui.ResetOnSpawn = false
gui.ZIndexBehavior = Enum.ZIndexBehavior.Sibling
local parented = pcall(function()
  if type(gethui) == "function" then gui.Parent = gethui() end
end)
if not parented or not gui.Parent then
  pcall(function() gui.Parent = game:GetService("CoreGui") end)
end
if not gui.Parent then
  pcall(function() gui.Parent = game:GetService("Players").LocalPlayer:WaitForChild("PlayerGui") end)
end
if not gui.Parent then warn("[Meitnerium] Could not create the loader panel.") return end
pcall(function()
  local G = (type(getgenv) == "function" and getgenv()) or _G
  G.__MEITNERIUM_LOADER_GUI = gui
end)

local shade = Instance.new("Frame")
shade.Size = UDim2.fromScale(1, 1)
shade.BackgroundColor3 = Color3.fromRGB(0, 0, 0)
shade.BackgroundTransparency = 0.35
shade.BorderSizePixel = 0
shade.Parent = gui

local panel = Instance.new("Frame")
panel.Size = UDim2.fromOffset(390, 230)
panel.Position = UDim2.fromScale(0.5, 0.5)
panel.AnchorPoint = Vector2.new(0.5, 0.5)
panel.BackgroundColor3 = Color3.fromRGB(16, 16, 16)
panel.BorderSizePixel = 0
panel.Parent = shade
Instance.new("UICorner", panel).CornerRadius = UDim.new(0, 14)
local outline = Instance.new("UIStroke", panel)
outline.Color = Color3.fromRGB(58, 58, 58)

local title = Instance.new("TextLabel")
title.BackgroundTransparency = 1
title.Position = UDim2.fromOffset(22, 18)
title.Size = UDim2.new(1, -44, 0, 30)
title.Font = Enum.Font.GothamBold
title.Text = "MEITNERIUM"
title.TextColor3 = Color3.fromRGB(245, 245, 245)
title.TextSize = 19
title.TextXAlignment = Enum.TextXAlignment.Left
title.Parent = panel

local subtitle = Instance.new("TextLabel")
subtitle.BackgroundTransparency = 1
subtitle.Position = UDim2.fromOffset(22, 49)
subtitle.Size = UDim2.new(1, -44, 0, 20)
subtitle.Font = Enum.Font.Gotham
subtitle.Text = "Enter your 24-hour access key"
subtitle.TextColor3 = Color3.fromRGB(145, 145, 145)
subtitle.TextSize = 12
subtitle.TextXAlignment = Enum.TextXAlignment.Left
subtitle.Parent = panel

local input = Instance.new("TextBox")
input.Position = UDim2.fromOffset(22, 88)
input.Size = UDim2.new(1, -44, 0, 42)
input.BackgroundColor3 = Color3.fromRGB(9, 9, 9)
input.BorderSizePixel = 0
input.ClearTextOnFocus = false
input.Font = Enum.Font.Code
input.PlaceholderText = "RBX-..."
input.PlaceholderColor3 = Color3.fromRGB(100, 100, 100)
input.Text = ""
input.TextColor3 = Color3.fromRGB(240, 240, 240)
input.TextSize = 14
input.Parent = panel
Instance.new("UICorner", input).CornerRadius = UDim.new(0, 8)

local button = Instance.new("TextButton")
button.Position = UDim2.fromOffset(22, 144)
button.Size = UDim2.new(1, -44, 0, 40)
button.BackgroundColor3 = Color3.fromRGB(235, 235, 235)
button.BorderSizePixel = 0
button.Font = Enum.Font.GothamBold
button.Text = "VERIFY AND LOAD"
button.TextColor3 = Color3.fromRGB(12, 12, 12)
button.TextSize = 12
button.Parent = panel
Instance.new("UICorner", button).CornerRadius = UDim.new(0, 8)

local status = Instance.new("TextLabel")
status.BackgroundTransparency = 1
status.Position = UDim2.fromOffset(22, 190)
status.Size = UDim2.new(1, -44, 0, 22)
status.Font = Enum.Font.Gotham
status.Text = "Waiting for key"
status.TextColor3 = Color3.fromRGB(145, 145, 145)
status.TextSize = 11
status.TextXAlignment = Enum.TextXAlignment.Left
status.Parent = panel

local hashSelfTestOk, hashSelfTest = pcall(sha256, "abc")
if not hashSelfTestOk or hashSelfTest ~= SHA_VECTOR then
  status.Text = "Executor SHA-256 check failed: " .. tostring(hashSelfTest):sub(1, 70)
  status.TextColor3 = Color3.fromRGB(230, 125, 125)
  button.Text = "UNSUPPORTED EXECUTOR"
  warn("[Meitnerium] SHA-256 self-test failed: " .. tostring(hashSelfTest))
  return
end

local busy = false
button.MouseButton1Click:Connect(function()
  if busy then return end
  local key = input.Text:gsub("^%s+", ""):gsub("%s+$", "")
  if key == "" then status.Text = "Enter your access key first." return end
  busy = true
  button.Text = "VERIFYING..."
  status.Text = "Checking your license..."
  task.spawn(function()
    local ok, err = pcall(function()
      local code, raw = send("POST", "/api/loader/session", { key = key, device_id = DEVICE })
      local session = decode(raw)
      if code ~= 200 or not session or session.success ~= true or type(session.token) ~= "string" then
        error("SESSION_HTTP_" .. tostring(code) .. ": " .. tostring(session and session.error or raw):sub(1, 180))
      end
      local token = session.token
      local function renew()
        local s, b = send("POST", "/api/loader/session/renew", { device_id = DEVICE }, token)
        local data = decode(b)
        if s == 200 and data and data.success == true and type(data.token) == "string" then token = data.token return true end
        return false
      end
      local dcode, draw = send("POST", "/api/loader/" .. SCRIPT_SLUG .. "/delivery", { device_id = DEVICE }, token)
      local deliveryResponse = decode(draw)
      if dcode ~= 200 or not deliveryResponse or deliveryResponse.success ~= true then
        error("DELIVERY_HTTP_" .. tostring(dcode) .. ": " .. tostring(deliveryResponse and deliveryResponse.error or draw):sub(1, 180))
      end
      local d = deliveryResponse.delivery
      if type(d) ~= "table" or type(d.url) ~= "string" or type(d.sha256) ~= "string" or #d.sha256 ~= 64
        or type(d.size) ~= "number" or d.size < 1 or d.size > 16777216 or type(d.version) ~= "string" then
        error("DELIVERY_INVALID")
      end
      status.Text = "Downloading version " .. d.version .. "..."
      local payloadCode, payload = send("GET", d.url, nil, nil)
      if payloadCode ~= 200 then error("PAYLOAD_HTTP_" .. tostring(payloadCode) .. ": " .. tostring(payload):sub(1, 180)) end
      if #payload ~= d.size then error("PAYLOAD_SIZE_MISMATCH: expected " .. tostring(d.size) .. " bytes, received " .. tostring(#payload)) end
      local hashOk, digest = pcall(sha256, payload)
      if not hashOk or type(digest) ~= "string" or digest:lower() ~= d.sha256:lower() then
        error("PAYLOAD_INTEGRITY_FAILED")
      end
      local compiled, chunk = pcall(loadstring, payload, "=Meitnerium")
      if not compiled or type(chunk) ~= "function" then error("COMPILE_FAILED: " .. tostring(chunk):sub(1, 180)) end
      status.Text = "Verified. Starting Meitnerium..."
      button.Text = "LOADED"
      local heartbeatCount = 0
      local scriptActive = true
      local function heartbeat()
        local heartbeatCode, heartbeatRaw = send(
          "POST",
          "/api/loader/" .. SCRIPT_SLUG .. "/heartbeat",
          { device_id = DEVICE },
          token
        )
        local heartbeatData = decode(heartbeatRaw)
        return heartbeatCode == 200 and heartbeatData and heartbeatData.success == true
      end
      if not heartbeat() then
        warn("[Meitnerium] Initial usage heartbeat failed; script will still run but may show as UNUSED.")
      end
      task.spawn(function()
        while task.wait(45) do
          if not scriptActive then break end
          heartbeatCount += 1
          if not heartbeat() then
            warn("[Meitnerium] Usage heartbeat stopped. The script may show as UNUSED.")
            break
          end
          if heartbeatCount % 9 == 0 and not renew() then
            warn("[Meitnerium] Loader session expired. Run the loader again.")
            break
          end
        end
      end)
      status.Text = "Starting script..."
      task.spawn(function()
        local runOk, runErr = pcall(chunk)
        if runOk then
          if gui and gui.Parent then gui:Destroy() end
        else
          scriptActive = false
          status.Text = "SCRIPT ERROR: " .. tostring(runErr):sub(1, 120)
          status.TextColor3 = Color3.fromRGB(230, 125, 125)
          button.Text = "SCRIPT ERROR"
          warn("[Meitnerium] Script runtime error: " .. tostring(runErr))
        end
      end)
    end)
    if not ok then
      status.Text = "Load failed: " .. tostring(err)
      status.TextColor3 = Color3.fromRGB(230, 125, 125)
      button.Text = "TRY AGAIN"
      warn("[Meitnerium] " .. tostring(err))
    end
    busy = false
  end)
end)
`;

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
function validScriptSlug(value) {
  const slug = String(value || "").trim().toLowerCase();
  const reserved = new Set(["admin", "api", "workink", "lootlabs", "health", "loader.lua"]);
  if (!/^[a-z0-9](?:[a-z0-9-]{0,38}[a-z0-9])?$/.test(slug) || reserved.has(slug)) return null;
  return slug;
}
function loaderBootstrapFor(slug) {
  return LOADER_BOOTSTRAP
    .replaceAll("__API_ORIGIN__", APP_URL)
    .replaceAll("__SCRIPT_SLUG__", slug);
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

    CREATE TABLE IF NOT EXISTS lootlabs_claims (
      puid_hash TEXT PRIMARY KEY,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      expires_at TIMESTAMPTZ NOT NULL,
      click_id TEXT UNIQUE,
      ip INET,
      request_ip INET,
      unique_id TEXT UNIQUE,
      license_key_id BIGINT UNIQUE
        REFERENCES license_keys(id) ON DELETE SET NULL,
      issued_key TEXT,
      key_expires_at TIMESTAMPTZ,
      delivered_at TIMESTAMPTZ
    );

    ALTER TABLE lootlabs_claims
      ADD COLUMN IF NOT EXISTS request_ip INET;

    CREATE INDEX IF NOT EXISTS lootlabs_claims_expiry_idx
      ON lootlabs_claims(expires_at);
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
app.use(express.static(path.join(__dirname, "public"), { extensions: ["html"] }));

app.get("/admin/manager", (req, res) => {
  if (!req.session || req.session.admin !== true) return res.redirect("/admin");
  res.set("Cache-Control", "no-store");
  res.sendFile(path.join(__dirname, "public", "manager.html"));
});

app.get("/api/public/config", (_req, res) => {
  res.json({ scriptName: "Roblox Luau Script", defaultHours: DEFAULT_HOURS, workinkConfigured: Boolean(WORKINK_URL), lootlabsConfigured: Boolean(LOOTLABS_URL && LOOTLABS_POSTBACK_SECRET) });
});
app.get("/api/public/workink-link", (_req, res) => res.json({ url: WORKINK_URL }));

app.get("/api/public/lootlabs-start", publicLimiter, async (_req, res) => {
  if (!LOOTLABS_URL || !LOOTLABS_POSTBACK_SECRET) {
    return res.status(503).send("LootLabs is not configured.");
  }

  try {
    const requestIp = String(req.ip || "").trim();
    if (!net.isIP(requestIp)) {
      return res.status(503).send("Could not identify the checkout IP. Please try again.");
    }

    const puid = crypto.randomBytes(32).toString("base64url");
    const puidHash = sha256(puid);
    const encryptedReturnData = await getLootLabsEncryptedReturnData();

    await pool.query(
      `INSERT INTO lootlabs_claims (puid_hash, expires_at, request_ip)
       VALUES ($1, NOW() + INTERVAL '4 hours', $2::inet)`,
      [puidHash, requestIp]
    );

    setLootLabsCookie(res, puid);

    // LootLabs returns this PUID as click_id in its server-to-server postback.
    // Preserve the raw bare-query format of the pre-created LootLabs URL.
    const separator = LOOTLABS_URL.includes("?") ? "&" : "?";
    let destination = LOOTLABS_URL + separator + "puid=" + encodeURIComponent(puid);
    if (encryptedReturnData) destination += "&data=" + encryptedReturnData;

    return res.redirect(302, destination);
  } catch (error) {
    console.error("LootLabs checkout start failed:", error.message);
    return res.status(500).send("Could not start LootLabs checkout.");
  }
});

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
      `SELECT *, (request_ip = $2::inet) AS ip_matches
       FROM lootlabs_claims
       WHERE puid_hash = $1
       FOR UPDATE`,
      [sha256(clickId), ip]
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

    if (row.ip_matches !== true) {
      await client.query("ROLLBACK");
      return res.status(403).send("Completion IP did not match the checkout IP.");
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
