# LootLabs integration

LootLabs is an optional second key checkpoint. Existing Work.ink routes and WORKINK_URL remain unchanged.

## EthioDeploy environment variables

Set two additional variables:

- LOOTLABS_URL: existing LootLabs short link, e.g. https://loot-link.com/s?EIDwzLtU
- LOOTLABS_POSTBACK_SECRET: a new random secret of at least 32 characters. Generate locally; do not commit or share it.

LootLabs is shown on the homepage only when both variables are valid.

## LootLabs panel

1. Edit the existing monetized link's Destination URL to https://www.meitnerium.site/lootlabs/return (use your APP_URL if different).
2. Open LootLabs → Advanced → Postback and enable postback.
3. Set the postback URL to:

   https://www.meitnerium.site/api/lootlabs/postback?secret=YOUR_SECRET&click_id={CLICK_ID}&ip={IP}&unique_id={UNIQUE_ID}

4. Replace YOUR_SECRET with exactly the same value as LOOTLABS_POSTBACK_SECRET.
5. Save the link and postback settings.

LootLabs returns the per-checkout puid as click_id. The server verifies the shared secret, PUID, originating IP, checkout expiry, and provider unique_id before issuing a key.

## Flow

The homepage creates a random PUID per checkout, records the browser IP, and sets a short-lived HttpOnly cookie. The browser goes to the configured LootLabs link with puid attached. LootLabs postback confirms completion; the return page polls the server and displays the key. License keys remain hashed in license_keys; the temporary return copy is AES-256-GCM encrypted in the checkout row.

Existing Work.ink checkout and token verification are not changed.
