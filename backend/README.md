# APKMASTER backend — foundation

This folder is the first backend foundation. It is deliberately not wired into the live website yet.

## Components
- `schema.sql`: D1 tables for app metadata, expiring admin sessions and login rate limits.
- `worker.js`: Worker API with public published-app listing, PBKDF2 password verification, signed HttpOnly session cookies, same-origin checks and login throttling.

## Not enabled yet
APK binary uploads, app create/edit/delete, malware scanning, and the Android admin client are not enabled. Do not advertise these features as available.

## Required Cloudflare resources
1. Create a D1 database named `apkmaster-db`.
2. Bind it to a Worker as `DB`.
3. Add Worker secrets/variables: `ADMIN_USERNAME`, `ADMIN_PASSWORD_HASH`, `SESSION_SECRET`, and `SITE_ORIGIN`.
4. Apply `schema.sql` to the D1 database.
5. Configure the Worker route/API origin and test it before connecting the public site.

## Password hash format
`pbkdf2-sha256$iterations$saltHex$hashHex`, with at least 100,000 PBKDF2-SHA256 iterations and a random salt. Never put the original password or secrets in GitHub.

## Security notes
The Worker intentionally returns 501 for admin write operations until a safe APK storage and validation flow has been selected. Session cookies are Secure, HttpOnly and SameSite=Strict. This is a starter foundation and still requires deployment configuration, security testing and integration review before production use.
