# Deploying hasr.alshehri.dev

Nothing here has been run. Needs a Workers Paid plan (Containers), Docker running locally, and `npx wrangler whoami` showing the right account.

```sh
cd web
npm ci

# 1. D1: create, paste the printed database_id into wrangler.jsonc, load the schema
npx wrangler d1 create hasr
npx wrangler d1 execute hasr --remote --file schema.sql

# 2. R2: bucket plus a 30-day expiry on reports
npx wrangler r2 bucket create hasr-reports
npx wrangler r2 bucket lifecycle add hasr-reports expire-reports jobs/ --expire-days 30

# 3. Turnstile: in the dashboard (Turnstile > Add widget), hostname hasr.alshehri.dev, mode Managed.
#    Put the sitekey in wrangler.jsonc vars.TURNSTILE_SITEKEY (it holds the always-pass test key now),
#    then store the secret:
npx wrangler secret put TURNSTILE_SECRET

# 4. Deploy: builds ../Dockerfile for linux/amd64, pushes it to Cloudflare's registry,
#    and attaches the custom domain (alshehri.dev must be a zone in the same account)
npx wrangler deploy

# 5. Check
curl -s https://hasr.alshehri.dev/api/config
npx wrangler tail hasr
```

The first container start after a deploy takes a minute or two while the image rolls out.

Limits live in `vars`: `LIMIT_PER_IP_HOUR` (5) and `LIMIT_GLOBAL_DAY` (100). `max_instances` (5) caps concurrent scans.

The public image for `docker run ghcr.io/mohaxad/hasr` is separate:

```sh
docker buildx build --platform linux/amd64,linux/arm64 -t ghcr.io/mohaxad/hasr:latest --push ..
```
