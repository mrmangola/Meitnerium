# Meitnerium backend module

API-compatible Node/Express implementation of the Meitnerium secure backend,
mounted at `/api/*` on the existing EthioDeploy project. Uses the project's
PostgreSQL pool (`DATABASE_URL`) and creates `meitnerium_*` tables on startup.

Endpoints: `/api/auth/register`, `/api/auth/login`, `/api/auth/refresh`,
`/api/auth/revoke`, `/api/auth/me`, `/api/settings`, `/api/licenses/me`,
`/api/admin/licenses`, `/api/releases/manifest`, `/api/health`.

Server-side environment variables (set encrypted in EthioDeploy):
`JWT_SECRET`, `IP_PEPPER`, `RELEASE_VERSION`, `RELEASE_SHA256`,
`RELEASE_PACKAGE_URL`, `RELEASE_PRIVATE_KEY_PEM` (escaped `\n` PEM, server only).

Run tests: `npm test`. The separate ASP.NET Core backend with the same API
contract lives in `mrmangola/Meitnerium-API`.

Current release: v3.0.4 (SHA-256 c693d29176aa74a2c43b5ae34e46ef6cd11dc31518425c44acc4dfcef91c0e87).

Current release: v3.0.5 (SHA-256 e5611f49f7ee29951c1412cf8362d2a683e864377e28cdef223410ca3024988e).

Current release: v3.0.6 (SHA-256 18aceb3dbbc06f74db689bed27f250d6d5e53b2008914bd2b196d56092a2f2fc).

Current release: v3.0.8 (SHA-256 18e6b490926e979bcfde8529baaad450c5c078adcfab65739b5ef2cce89cf260).
