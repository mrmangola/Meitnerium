# Meitnerium — Roblox Luau Key System

A deployable Node.js + PostgreSQL key system with a dark premium public key page, admin dashboard, Work.ink token verification, 24-hour default licenses, and optional device-ID locking.

## What is included

- Public Get Key page
- Work.ink return-token validation performed by the backend
- One-time Work.ink token redemption (replay protection)
- Automatic 24-hour key issuance after successful Work.ink verification
- Admin login
- Manual key generation with custom durations
- Search, revoke, delete, extend, and optional device lock controls
- Usage counts, expiry status, and audit activity
- Script-facing key validation endpoint
- PostgreSQL storage, so data survives free web-service restarts

## 1. Configure Work.ink

1. Create or open your Work.ink publisher link.
2. Set its destination URL to:

   `https://YOUR-APP-DOMAIN/workink/return?token={TOKEN}`

3. Keep `{TOKEN}` exactly as written. Work.ink replaces it with the generated token.
4. Copy your Work.ink short URL. This is the `WORKINK_URL` environment variable.

The backend validates the returned token using Work.ink's documented endpoint:

`GET https://work.ink/_api/v2/token/isValid/<Token>`

A key is issued only when Work.ink returns `valid: true`. A token can only be redeemed once in this app.


## 2. Configure LootLabs with postback and anti-bypass redirect encryption

1. Set `LOOTLABS_URL` to your existing LootLabs short link.
2. Enable Postback in the LootLabs dashboard's Advanced tab.
3. Set the postback URL to:

   `https://YOUR-APP-DOMAIN/api/lootlabs/postback?secret=YOUR_RANDOM_SECRET&click_id={CLICK_ID}&ip={IP}&unique_id={UNIQUE_ID}`

4. Keep all three placeholders exactly as shown: `{CLICK_ID}`, `{IP}`, and `{UNIQUE_ID}`.
5. Set `LOOTLABS_POSTBACK_SECRET` to the same random secret used in the postback URL. Use at least 32 characters.
6. Copy the 64-character API token from LootLabs Advanced settings and save it as `LOOTLABS_API_TOKEN` in your hosting environment. Do not put it in Luau or public JavaScript. The token must belong to the same LootLabs account that created the short link.

The server appends a unique `puid` to each checkout, checks the provider's secret-protected server-to-server postback, rejects reused completion IDs, and compares LootLabs' completion IP with the IP that started that checkout. When `LOOTLABS_API_TOKEN` is configured, it also requests an encrypted `data` destination from LootLabs' Redirect API and appends it to the short link. If encryption is configured but LootLabs cannot generate the encrypted destination, checkout fails closed instead of silently using an unencrypted redirect.

IP matching is intentionally strict. A visitor whose public IP changes while completing the task may need to restart checkout. It is an anti-fraud signal, not a guarantee that every bypass method will be blocked; keep checking LootLabs' monetizable-session and revenue reports.

## 3. Deploy on free tiers

This project uses a free web-service + free PostgreSQL pattern:

1. Create a free PostgreSQL database at Neon and copy its connection string.
2. Push this folder to a private or public GitHub repository.
3. In Render, create a new Web Service from that repository.
4. Build command: `npm install`
5. Start command: `npm start`
6. Add environment variables from `.env.example`:
   - `DATABASE_URL` — Neon connection string
   - `SESSION_SECRET` — long random secret (32+ characters)
   - `ADMIN_USERNAME` — your admin username
   - `ADMIN_PASSWORD` — a unique strong password
   - `APP_URL` — your Render URL
   - `WORKINK_URL` — your Work.ink short link
   - `LOOTLABS_URL` — your LootLabs short link (when enabled)
   - `LOOTLABS_POSTBACK_SECRET` — the same 32+ character secret used in the LootLabs postback URL
   - `LOOTLABS_API_TOKEN` — your 64-character LootLabs API token (recommended for encrypted redirects)
   - `DEFAULT_KEY_HOURS` — `24`
   - `NODE_ENV` — `production`

Free-tier availability, limits, sleep behavior, and provider terms can change. A free Render instance may sleep when idle. Neon free database quotas also apply. Do not assume free tiers provide production-grade uptime.

## 4. Local development

Requires Node.js 20+ and PostgreSQL.

```bash
cp .env.example .env
# Edit .env with your PostgreSQL URL, credentials, app URL and Work.ink link
npm install
npm start
```

Open `http://localhost:3000` and `http://localhost:3000/admin`.

## 5. Script integration

The validation API is:

`POST https://YOUR-APP-DOMAIN/api/keys/validate`

JSON body:

```json
{
  "key": "RBX-YOUR-KEY-HERE",
  "deviceId": "optional-stable-installation-id"
}
```

Successful response:

```json
{
  "valid": true,
  "expiresAt": "2026-01-01T00:00:00.000Z",
  "hwidEnabled": false
}
```

Example Luau client-side integration (adapt the request function to the executor/runtime you support):

```lua
local HttpService = game:GetService("HttpService")
local API = "https://YOUR-APP-DOMAIN/api/keys/validate"

local function validateKey(key, deviceId)
    local body = HttpService:JSONEncode({
        key = key,
        deviceId = deviceId
    })

    local response = request({
        Url = API,
        Method = "POST",
        Headers = { ["Content-Type"] = "application/json" },
        Body = body
    })

    if response.StatusCode ~= 200 then
        return false
    end

    local result = HttpService:JSONDecode(response.Body)
    return result.valid == true
end

-- Replace with your own secure key input and stable installation ID.
local ok = validateKey("PLAYER_KEY", "PLAYER_INSTALLATION_ID")
if not ok then
    warn("Invalid or expired key")
    return
end

-- Continue loading your script here.
```

**Important Roblox limitation:** `deviceId` is a caller-supplied identifier, not a true hardware fingerprint. A client-controlled script can be modified, so client-side checks can be bypassed by a determined user. For stronger enforcement, validate from a trusted server you control (for example, a Roblox experience server using `HttpService` with HTTP requests enabled) and never embed admin credentials or Work.ink secrets in Luau.

## 6. Admin

Visit `/admin` and sign in using `ADMIN_USERNAME` and `ADMIN_PASSWORD`.

The full key is shown only once immediately after generation. Store it safely before closing that screen. The database stores only a SHA-256 hash of each key.

## Security notes

- Keep `.env` out of Git. Never commit database credentials or session secrets.
- Use HTTPS in production.
- Use a unique admin password and rotate it if exposed.
- Back up your PostgreSQL database.
- Optional device locking binds to the first submitted device ID; it does not prove physical device identity.
- The public Work.ink token is checked server-side; browser redirects alone are not trusted.
- Configure Work.ink to return to your exact deployed domain and keep the `{TOKEN}` placeholder intact.
