# LootLabs + RED-SQUARE integration

The website now creates a fresh RED-SQUARE protected URL for each LootLabs checkout. The unique PUID is placed in the protected destination URL and is matched against an HttpOnly browser cookie and the original visitor IP when RED-SQUARE returns the visitor.

The existing Work.ink routes and WORKINK_URL setting are unchanged.

## EthioDeploy environment variables

Add these two secrets:

- REDSQUARE_API_KEY: the publisher API key from the RED-SQUARE dashboard (API Docs → Authentication).
- LOOTLABS_API_KEY: the LootLabs API key from LootLabs Dashboard → Developers / API Access.

Optional settings:

- LOOTLABS_TASKS: integer 3–5 (default 3). Values below 3 are raised to 3 automatically.
- LOOTLABS_TIER: integer 1–4 (default 3).

Remove the old LOOTLABS_URL and LOOTLABS_POSTBACK_SECRET variables; this integration no longer sends users to a raw LootLabs URL or receives LootLabs postbacks directly.

## LootLabs postback

In LootLabs → Advanced Dashboard → Postback, enable postback and use the RED-SQUARE v3 endpoint:

`https://kys.linkvertise.lol/api/backend-ll/postback?click_id={CLICK_ID}&ip={IP}&unique_id={UNIQUE_ID}`

Keep the three placeholders exactly as shown. LootLabs sends its completion report to RED-SQUARE, not to Meitnerium.

## How it works

1. The Meitnerium homepage creates a random 192-bit PUID for a visitor.
2. The server calls RED-SQUARE `POST /api/v3/links` with the LootLabs API key and a unique destination URL containing that PUID.
3. The browser is sent to the new protected `/DTOM/<id>` URL. API-generated RED-SQUARE links last 30 minutes, matching the checkout lifetime.
4. RED-SQUARE runs the LootLabs task and its configured protections. Detected bypass attempts are blocked (`on_detection: "block"`).
5. Only a redirect to the one-time destination, with the matching PUID cookie and original visitor IP, issues the key.
6. The key is stored as a hash in `license_keys`; the temporary copy shown on the return page is AES-256-GCM encrypted in the checkout row.

Do not use a manually generated static dashboard link as `LOOTLABS_URL`. The backend creates per-visitor protected links through the RED-SQUARE API.

Existing Work.ink checkout and token verification are not changed.
