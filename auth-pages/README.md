# SERMAKE authorization relay

The deployed Cloudflare Pages project is `sermake-auth.pages.dev`. This small relay implements the HTTPS callback and one-time code pickup for the official Cloudflare OAuth PKCE flow in `servermaker.py`.

## Deployment

- Use Cloudflare Pages advanced mode (`_worker.js` in the upload root, together with `index.html`).
- Create a dedicated D1 database and execute `schema.sql`.
- Bind it as `AUTH_DB` in the production Pages environment and deploy again.
- Register an OAuth public client with authorization code + PKCE (no client secret) and exact callback `https://sermake-auth.pages.dev/callback`. Use a verified publisher domain and the scopes in the CLI source.
- Never put a client secret, API token, account ID, private key or user data into the Pages build. The OAuth client identifier in the CLI is public, not a credential.

## Security model

The VPS creates a random state, separate polling secret and PKCE verifier. Only the state's digest and polling digest are stored by the relay. The browser visits the official Cloudflare consent page directly. The callback stores the short-lived code, which is tied to the VPS's PKCE verifier; pickup with the correct state and secret deletes the session atomically. Sessions expire after 600 seconds, with expired rows removed on later session registration. Cloudflare's own backup/retention policies may still apply to deleted D1 rows. Access and refresh tokens and the persistent zone token are never sent to the relay. It does not collect credentials or request OAuth consent itself.

The relay applies no-store and no-referrer headers, stores no raw IP, has bounded session storage and a per-time-bucket hashed-IP registration limit. It does not modify Cloudflare DNS/SSL settings. Source is available for inspection; do not authorize an untrusted installer.
