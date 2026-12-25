# Voop Hold

Password-protected file drop with a shared text box. Page: https://varun-emm.github.io/hold/

- `index.html`, `app.js`: the page, served by GitHub Pages
- `worker/`: the backend, a Cloudflare Worker at `voop-hold.voop-apps.workers.dev`
  - D1 `voop-hold`: file list, shared text, password hash, sessions
  - KV `voop-hold-files`: file contents in 10 MiB pieces

Limits are at the top of `worker/index.js`: 200 MB per file, 950 MB in total, 500 MB held. The usage circle shows 100% at 500 MB. A job every 15 minutes removes expired files.

GitHub Pages updates the page on each push. The backend does not update on push; deploy it with `npx wrangler deploy` inside `worker/`.

## Forgotten password

Put the SHA-256 hash of a random code in D1 as `settings.setup`, then open the page with `#setup=<code>` to choose a new password.
