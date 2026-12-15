# Meitnerium — Roblox Luau Key System

A deployable Node.js + PostgreSQL key system with a public key page, admin dashboard, Work.ink token verification, 24-hour default licenses, and optional device-ID locking.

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


## 2. Deploy on free tiers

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
   - `DEFAULT_KEY_HOURS` — `24`
   - `NODE_ENV` — `production`

Free-tier availability, limits, sleep behavior, and provider terms can change. A free Render instance may sleep when idle. Neon free database quotas also apply. Do not assume free tiers provide production-grade uptime.

## 3. Local development

Requires Node.js 20+ and PostgreSQL.

```bash
cp .env.example .env
# Edit .env with your PostgreSQL URL, credentials, app URL and Work.ink link
npm install
npm start
```

Open `http://localhost:3000` and `http://localhost:3000/admin`.

## 4. Script integration

The validation API is:

`POST https://YOUR-APP-DOMAIN/api/keys/validate`

**Feature-level access:** The remote loader starts the base script without a global key prompt. Call this validation API only when the user enables or uses Auto Play, and keep unrelated script features available without a key. Because the base loader is public, anyone who has its loader URL can retrieve the published script; this design gates Auto Play, not the script source itself.

JSON body for a general key:

```json
{
  "key": "RBX-YOUR-KEY-HERE",
  "deviceId": "optional-stable-installation-id"
}
```

For a script-restricted key, also send the exact script slug shown in Script Manager:

```json
{
  "key": "RBX-YOUR-KEY-HERE",
  "deviceId": "optional-stable-installation-id",
  "scriptSlug": "meitnerium"
}
```

A key created for one script is rejected for every other script, or when scriptSlug is omitted. Existing general keys and Work.ink keys remain valid across scripts.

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
        deviceId = deviceId,
        scriptSlug = "meitnerium" -- replace with the script's exact Script Manager slug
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

## 5. Admin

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
