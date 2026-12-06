// hasr hosted service (plan §4.2, §8). Thin by design: it never parses TLS
// or classifies anything; the container runs the engine.
import { Container, getContainer } from "@cloudflare/containers";
import { getDomain } from "tldts";
export { ContainerProxy } from "@cloudflare/containers";

const HOUR = 3600_000;
const DAY = 24 * HOUR;
const CACHE_MS = DAY; // same domain within 24 h → same report
const KEEP_MS = 30 * DAY; // reports expire (R2 lifecycle matches)
const STALE_MS = 12 * 60_000; // a running job with no "done" after this is failed
const CB_HOST = "hasr.internal"; // container → Worker callbacks, intercepted below
const MAX_FILE = 25 * 1024 * 1024;
const DOMAIN_PER_DAY = 3; // fresh scans of one domain per day (failed ones included); cached reuse is free

// One container per scan. Outbound requests to CB_HOST never leave Cloudflare:
// they are handed to handleCallback with the Worker's env. Everything else
// (the scan itself) goes to the Internet.
export class Scanner extends Container<Env> {
  defaultPort = 8080;
  sleepAfter = "10m"; // > the 5-minute budget plus writing and upload
  enableInternet = true;
}
// Assigned, not declared as a static field: a class field would define an own
// property and bypass the package's static setter, so nothing is intercepted.
Scanner.outboundByHost = { [CB_HOST]: (req: Request, env: Env) => handleCallback(req, env) };

export default {
  async fetch(req, env, ctx): Promise<Response> {
    const url = new URL(req.url);
    const p = url.pathname;
    let m: RegExpMatchArray | null;
    try {
      if (p === "/api/scan" && req.method === "POST") return await startScan(req, env, ctx);
      if ((m = p.match(/^\/api\/scan\/([\w-]{22})$/)) && req.method === "GET") return await scanStatus(m[1], env);
      if (p === "/api/config") return json({ sitekey: env.TURNSTILE_SITEKEY });
      if (p === "/api/opt-out" && req.method === "POST") return await optOut(req, env);
      if ((m = p.match(/^\/r\/([\w-]{22})$/)) && req.method === "GET") {
        if (!(await liveJob(m[1], env))) return notFound();
        const page = await env.ASSETS.fetch(new URL("/scan", url));
        return withHeaders(new Response(page.body, page), { "X-Robots-Tag": "noindex", "Cache-Control": "no-store", "Referrer-Policy": "no-referrer" });
      }
      if ((m = p.match(/^\/r\/([\w-]{22})\/([a-z0-9._-]{1,64})$/)) && req.method === "GET") return await download(m[1], m[2], env);
    } catch (e) {
      console.error(e);
      return json({ error: "internal" }, 500);
    }
    return notFound();
  },

  // Daily: drop expired jobs and old counters (R2 objects expire by lifecycle rule).
  async scheduled(_c, env) {
    const now = Date.now();
    await env.DB.batch([
      env.DB.prepare("DELETE FROM jobs WHERE created < ?").bind(now - KEEP_MS),
      env.DB.prepare("DELETE FROM rate WHERE reset < ?").bind(now),
    ]);
  },
} satisfies ExportedHandler<Env>;

// ---- POST /api/scan ------------------------------------------------------

async function startScan(req: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
  const body = await readJSON(req);
  const domain = normaliseDomain(body?.domain);
  if (!domain) return json({ error: "bad-domain" }, 400);
  if (!(await turnstileOK(body?.turnstile, req, env))) return json({ error: "turnstile" }, 403);
  if (await optedOut(domain, env)) return json({ error: "opted-out" }, 403);

  const now = Date.now();
  // 24-hour cache: a recent good (or still running) job for the same domain is reused.
  const cached = await env.DB.prepare(
    "SELECT id FROM jobs WHERE domain = ? AND created > ? AND status != 'failed' ORDER BY created DESC LIMIT 1",
  ).bind(domain, now - CACHE_MS).first<{ id: string }>();
  if (cached) return json({ id: cached.id, cached: true });

  const ip = req.headers.get("CF-Connecting-IP") ?? "unknown";
  const ipKey = "ip:" + (await sha256(ip + "|hasr"));
  if ((await hit(env, ipKey, HOUR, now)) > Number(env.LIMIT_PER_IP_HOUR)) return json({ error: "rate-ip" }, 429);
  if ((await hit(env, "domain:" + domain, DAY, now)) > DOMAIN_PER_DAY) return json({ error: "rate-domain" }, 429);
  if ((await hit(env, "global", DAY, now)) > Number(env.LIMIT_GLOBAL_DAY)) return json({ error: "rate-global" }, 429);

  const id = randomId(16);
  const token = randomId(32);
  // At most one running job per domain (unique index jobs_one_running): a
  // concurrent request that lost the race gets the winner's job. Stale
  // running rows are failed first so a dead container cannot block the domain.
  await env.DB.prepare("UPDATE jobs SET status = 'failed', error = 'the scanner stopped answering', updated = ? WHERE domain = ? AND status = 'running' AND updated < ?")
    .bind(now, domain, now - STALE_MS).run();
  const ins = await env.DB.prepare("INSERT OR IGNORE INTO jobs (id, domain, status, token_hash, created, updated) VALUES (?, ?, 'running', ?, ?, ?)")
    .bind(id, domain, await sha256(token), now, now).run();
  if (!ins.meta.changes) {
    const running = await env.DB.prepare("SELECT id FROM jobs WHERE domain = ? AND status = 'running'").bind(domain).first<{ id: string }>();
    if (running) return json({ id: running.id, cached: true });
    return json({ error: "internal" }, 500);
  }
  // ponytail: whole opt-out list per scan; send only parents/likely matches if it grows past ~10k rows.
  const optOut = (await env.DB.prepare("SELECT domain FROM optout").all<{ domain: string }>()).results.map((r) => r.domain);

  ctx.waitUntil(
    (async () => {
      try {
        const res = await getContainer(env.SCANNER, id).fetch(
          new Request("http://container/scan", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ job_id: id, seeds: [domain], callback: `http://${CB_HOST}/cb/${id}`, token, opt_out: optOut }),
          }),
        );
        if (res.status !== 202) throw new Error(`container answered ${res.status}: ${await res.text()}`);
      } catch (e) {
        console.error("start", id, e);
        await finish(env, id, "failed", null, "could not start the scanner");
      }
    })(),
  );
  return json({ id, cached: false }, 202);
}

// ---- container callbacks ---------------------------------------------------

export async function handleCallback(req: Request, env: Env): Promise<Response> {
  const m = new URL(req.url).pathname.match(/^\/cb\/([\w-]{22})\/(progress|done|files\/([a-z0-9._-]{1,64}))$/);
  if (!m || req.method !== "POST") return new Response("not found", { status: 404 });
  const [, id, kind, file] = m;
  const job = await env.DB.prepare("SELECT token_hash, status FROM jobs WHERE id = ?").bind(id).first<{ token_hash: string; status: string }>();
  const token = (req.headers.get("Authorization") ?? "").replace(/^Bearer /, "");
  if (!job || job.status !== "running" || !token || (await sha256(token)) !== job.token_hash) return new Response("forbidden", { status: 403 });

  if (file) {
    const len = Number(req.headers.get("Content-Length") ?? 0);
    if (len > MAX_FILE) return new Response("too large", { status: 413 });
    await env.FILES.put(`jobs/${id}/${file}`, req.body, { httpMetadata: { contentType: contentType(file) } });
    return new Response(null, { status: 204 });
  }
  const text = await req.text();
  if (text.length > 512 * 1024) return new Response("too large", { status: 413 });
  const msg = JSON.parse(text);
  if (kind === "progress") {
    await env.DB.prepare("UPDATE jobs SET progress = ?, updated = ? WHERE id = ? AND status = 'running'").bind(text, Date.now(), id).run();
  } else {
    const files = Array.isArray(msg.files) ? msg.files.filter((f: unknown) => typeof f === "string") : [];
    await finish(env, id, msg.ok ? "done" : "failed", files, msg.ok ? null : String(msg.error ?? "scan failed").slice(0, 300));
  }
  return new Response(null, { status: 204 });
}

function finish(env: Env, id: string, status: string, files: string[] | null, error: string | null) {
  return env.DB.prepare("UPDATE jobs SET status = ?, files = ?, error = ?, updated = ? WHERE id = ? AND status = 'running'")
    .bind(status, files ? JSON.stringify(files) : null, error, Date.now(), id).run();
}

// ---- GET /api/scan/:id, /r/:id/:file ---------------------------------------

type JobRow = { id: string; domain: string; status: string; created: number; updated: number; progress: string | null; files: string | null; error: string | null };

async function liveJob(id: string, env: Env): Promise<JobRow | null> {
  const job = await env.DB.prepare("SELECT id, domain, status, created, updated, progress, files, error FROM jobs WHERE id = ?").bind(id).first<JobRow>();
  if (!job || job.created < Date.now() - KEEP_MS) return null;
  if (job.status === "running" && Date.now() - job.updated > STALE_MS) {
    await finish(env, id, "failed", null, "the scanner stopped answering");
    return { ...job, status: "failed", error: "the scanner stopped answering" };
  }
  return job;
}

async function scanStatus(id: string, env: Env): Promise<Response> {
  const job = await liveJob(id, env);
  if (!job) return json({ error: "not-found" }, 404);
  return json({
    id: job.id,
    domain: job.domain,
    status: job.status,
    created: job.created,
    updated: job.updated,
    progress: job.progress ? JSON.parse(job.progress) : null,
    files: job.files ? JSON.parse(job.files) : [],
    error: job.error,
  });
}

async function download(id: string, file: string, env: Env): Promise<Response> {
  if (!(await liveJob(id, env))) return notFound();
  const obj = await env.FILES.get(`jobs/${id}/${file}`);
  if (!obj) return notFound();
  const h: Record<string, string> = {
    "Content-Type": contentType(file),
    "X-Robots-Tag": "noindex",
    "Cache-Control": "private, max-age=3600",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
  };
  if (file.endsWith(".html")) {
    // Our own generated report; it may carry inline CSS/JS but must not load or send anything.
    h["Content-Security-Policy"] = "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:; font-src data:; base-uri 'none'; form-action 'none'";
  } else {
    h["Content-Disposition"] = `attachment; filename="hasr-${file}"`;
  }
  return new Response(obj.body, { headers: h });
}

// ---- POST /api/opt-out -----------------------------------------------------

async function optOut(req: Request, env: Env): Promise<Response> {
  const body = await readJSON(req);
  const domain = normaliseDomain(body?.domain);
  if (!domain) return json({ error: "bad-domain" }, 400);
  if (!(await turnstileOK(body?.turnstile, req, env))) return json({ error: "turnstile" }, 403);
  // ponytail: anyone can opt a domain out; the only effect is that we do not scan it.
  await env.DB.prepare("INSERT OR IGNORE INTO optout (domain, created) VALUES (?, ?)").bind(domain, Date.now()).run();
  return json({ ok: true, domain });
}

// The domain and every parent (www.bank.com.sa → bank.com.sa → com.sa).
async function optedOut(domain: string, env: Env): Promise<boolean> {
  const parts = domain.split(".");
  const names = parts.slice(0, -1).map((_, i) => parts.slice(i).join("."));
  const q = `SELECT 1 FROM optout WHERE domain IN (${names.map(() => "?").join(",")}) LIMIT 1`;
  return !!(await env.DB.prepare(q).bind(...names).first());
}

// ---- helpers ---------------------------------------------------------------

// Accepts "bank.com.sa", "https://www.bank.com.sa/path", IDNs (→ punycode).
// Rejects IPs, ports, single labels and public suffixes (com.sa, github.io):
// scanning or opting out one of those would cover everyone under it.
// Mirrors scanRequest.validate in cmd/hasr/serve.go.
export function normaliseDomain(input: unknown): string | null {
  if (typeof input !== "string" || input.length > 300) return null;
  let s = input.trim().toLowerCase();
  if (!s) return null;
  if (!/^[a-z][a-z0-9+.-]*:\/\//.test(s)) s = "http://" + s;
  let u: URL;
  try {
    u = new URL(s);
  } catch {
    return null;
  }
  if (u.port || u.username || u.password) return null;
  const h = u.hostname.replace(/\.$/, "");
  if (h.length > 253 || !/^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+([a-z]{2,63}|xn--[a-z0-9-]{1,59})$/.test(h)) return null;
  if (!getDomain(h, { allowPrivateDomains: true })) return null; // h must be eTLD+1 or below it
  return h;
}

async function turnstileOK(token: unknown, req: Request, env: Env): Promise<boolean> {
  if (typeof token !== "string" || !token || token.length > 2048) return false;
  const form = new FormData();
  form.append("secret", env.TURNSTILE_SECRET);
  form.append("response", token);
  const ip = req.headers.get("CF-Connecting-IP");
  if (ip) form.append("remoteip", ip);
  const res = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", { method: "POST", body: form });
  const out = await res.json<{ success: boolean }>();
  return out.success === true;
}

// Fixed-window counter; returns the count including this hit.
async function hit(env: Env, key: string, window: number, now: number): Promise<number> {
  const row = await env.DB.prepare(
    `INSERT INTO rate (key, count, reset) VALUES (?1, 1, ?2)
     ON CONFLICT(key) DO UPDATE SET
       count = CASE WHEN reset < ?3 THEN 1 ELSE count + 1 END,
       reset = CASE WHEN reset < ?3 THEN ?2 ELSE reset END
     RETURNING count`,
  ).bind(key, now + window, now).first<{ count: number }>();
  return row?.count ?? 1;
}

function contentType(file: string): string {
  if (file.endsWith(".html")) return "text/html; charset=utf-8";
  if (file.endsWith(".json")) return "application/json";
  if (file.endsWith(".xlsx")) return "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet";
  if (file.endsWith(".csv")) return "text/csv; charset=utf-8";
  return "application/octet-stream";
}

async function readJSON(req: Request): Promise<Record<string, unknown> | null> {
  try {
    const t = await req.text();
    return t.length > 8192 ? null : JSON.parse(t);
  } catch {
    return null;
  }
}

function randomId(bytes: number): string {
  const b = crypto.getRandomValues(new Uint8Array(bytes));
  return btoa(String.fromCharCode(...b)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function sha256(s: string): Promise<string> {
  const d = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s));
  return [...new Uint8Array(d)].map((x) => x.toString(16).padStart(2, "0")).join("");
}

function json(v: unknown, status = 200): Response {
  return new Response(JSON.stringify(v), {
    status,
    headers: { "Content-Type": "application/json", "Cache-Control": "no-store", "X-Robots-Tag": "noindex" },
  });
}

function notFound(): Response {
  return new Response("Not found", { status: 404, headers: { "X-Robots-Tag": "noindex" } });
}

function withHeaders(r: Response, h: Record<string, string>): Response {
  for (const [k, v] of Object.entries(h)) r.headers.set(k, v);
  return r;
}
