// hasr.alshehri.dev: language toggle, Turnstile, the scan and opt-out forms,
// and the status page that polls /api/scan/:id. No framework, no tracking.
const T = {
  ar: {
    "bad-domain": "اكتب نطاقًا مثل bank.com.sa، دون منفذ أو عنوان IP.",
    turnstile: "لم يكتمل التحقق. انتظر ظهور علامة الصح ثم أعد المحاولة.",
    "opted-out": "طلب مالك هذا النطاق عدم فحصه.",
    "rate-ip": "بلغت حد الفحوص لهذه الساعة. أعد المحاولة لاحقًا.",
    "rate-global": "بلغ الموقع حده اليومي من الفحوص. أعد المحاولة غدًا، أو شغّل حصر بنفسك.",
    "rate-domain": "فُحص هذا النطاق عدة مرات اليوم. أعد المحاولة غدًا.",
    network: "تعذّر الوصول إلى الخادم. أعد المحاولة بعد دقيقة.",
    starting: "جارٍ البدء…",
    optedOut: (d) => `سُجّل ${d}. لن نفحصه أو أي نطاق فرعي له.`,
    "s-start": "جارٍ تشغيل الفاحص",
    "s-find": "جارٍ البحث عن المضيفات",
    "s-probe": "جارٍ فحص TLS",
    "s-write": "جارٍ كتابة التقرير",
    "s-done": "اكتمل الفحص",
    failed: "توقف الفحص",
    "d-start": "قد يستغرق التشغيل الأول دقيقة إلى دقيقتين",
    "d-find": "من سجلات الشهادات وDNS",
    "d-probe": (n, live) => (live ? `المضيفات حتى الآن: ${n}` : `المضيفات: ${n}`),
    stopped: "توقف هنا",
    "d-write": "التقرير والجدول وملف CBOM",
    "k-pq": "محمي",
    "k-classical": "مكشوف",
    "k-unknown": "غير مسمّى",
    "k-none": "لا يجيب",
    took: (c) => `استغرق ${c}`,
    "e-stale": "توقف الفاحص عن الرد قبل أن ينتهي. تبقى الصفوف التي وصلت أدناه.",
    "e-start": "لم يبدأ الفاحص. الخلل من جهتنا، لا من نطاقك.",
    "e-other": "توقف الفحص بخطأ:",
    retry: "أعد الفحص",
    open: "افتح التقرير",
    cached: (a) => `نتيجة محفوظة من ${a}. يُفحص النطاق مرة واحدة كل 24 ساعة.`,
    offline: "انقطع الاتصال. نعيد المحاولة تلقائيًا.",
    notFound: "لا يوجد تقرير بهذا الرابط، أو انتهت صلاحيته بعد 30 يومًا.",
  },
  en: {
    "bad-domain": "Type a domain such as bank.com.sa, with no port or IP address.",
    turnstile: "The check did not finish. Wait for the tick, then try again.",
    "opted-out": "The owner of this domain asked us not to scan it.",
    "rate-ip": "You have reached this hour's scan limit. Try again later.",
    "rate-global": "The site has reached today's scan limit. Try tomorrow, or run Hasr yourself.",
    "rate-domain": "This domain has been scanned several times today. Try again tomorrow.",
    network: "Could not reach the server. Try again in a minute.",
    starting: "Starting…",
    optedOut: (d) => `${d} is on the list. We will not scan it or any name under it.`,
    "s-start": "Starting the scanner",
    "s-find": "Finding host names",
    "s-probe": "Probing TLS",
    "s-write": "Writing the report",
    "s-done": "Scan complete",
    failed: "The scan stopped",
    "d-start": "The first run can take 1 to 2 minutes",
    "d-find": "From certificate logs and DNS",
    "d-probe": (n, live) => `${n} ${n === 1 ? "host" : "hosts"}${live ? " so far" : ""}`,
    stopped: "Stopped here",
    "d-write": "Report, spreadsheet and CBOM",
    "k-pq": "Protected",
    "k-classical": "Exposed",
    "k-unknown": "Not named",
    "k-none": "No answer",
    took: (c) => `took ${c}`,
    "e-stale": "The scanner stopped answering before it finished. The rows that arrived stay below.",
    "e-start": "The scanner did not start. The fault is ours, not your domain's.",
    "e-other": "The scan stopped with an error:",
    retry: "Scan again",
    open: "Open the report",
    cached: (a) => `Saved result from ${a}. A domain is scanned once every 24 hours.`,
    offline: "Lost the connection. Retrying on its own.",
    notFound: "No report at this address, or it expired after 30 days.",
  },
};
const lang = () => (document.documentElement.lang === "ar" ? "ar" : "en");
const t = (k, ...a) => { const v = T[lang()][k]; return typeof v === "function" ? v(...a) : v ?? k; };
const listeners = [];

document.querySelectorAll("[data-lang-toggle]").forEach((b) =>
  b.addEventListener("click", () => {
    const l = lang() === "ar" ? "en" : "ar";
    document.documentElement.lang = l;
    document.documentElement.dir = l === "ar" ? "rtl" : "ltr";
    try { localStorage.setItem("hasr-lang", l); } catch {}
    listeners.forEach((f) => f());
  }),
);

// ---- Turnstile --------------------------------------------------------------
const tsSlots = [...document.querySelectorAll("[data-turnstile]")];
const tsWidgets = new Map();
if (tsSlots.length) {
  fetch("/api/config").then((r) => r.json()).then(({ sitekey }) => {
    window.onTurnstileLoad = () => tsSlots.forEach((el) => tsWidgets.set(el, window.turnstile.render(el, { sitekey, theme: "dark", language: "auto" })));
    const s = document.createElement("script");
    s.src = "https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit&onload=onTurnstileLoad";
    s.async = true;
    document.head.append(s);
  }).catch(() => {});
}
const tsToken = (form) => {
  const el = form.querySelector("[data-turnstile]");
  return el && tsWidgets.has(el) ? window.turnstile.getResponse(tsWidgets.get(el)) : "";
};
const tsReset = (form) => {
  const el = form.querySelector("[data-turnstile]");
  if (el && tsWidgets.has(el)) window.turnstile.reset(tsWidgets.get(el));
};

// ---- forms ------------------------------------------------------------------
function wire(form, endpoint, onOK) {
  const input = form.querySelector("input"), help = form.querySelector("[aria-live]"), btn = form.querySelector("button[type=submit]");
  const initial = help.innerHTML;
  const say = (msg, tone) => { help.textContent = msg; help.dataset.tone = tone || ""; };
  input.addEventListener("input", () => { input.removeAttribute("aria-invalid"); if (help.dataset.tone === "error") { help.innerHTML = initial; help.dataset.tone = ""; } });
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const domain = input.value.trim();
    if (!/^[^\s:/]+\.[^\s:/]+/.test(domain.replace(/^https?:\/\//i, ""))) {
      input.setAttribute("aria-invalid", "true");
      say(t("bad-domain"), "error");
      input.focus();
      return;
    }
    btn.disabled = true;
    btn.setAttribute("aria-busy", "true");
    say(t("starting"));
    try {
      const r = await fetch(endpoint, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ domain, turnstile: tsToken(form) }) });
      const out = await r.json().catch(() => ({}));
      if (!r.ok) {
        if (out.error === "bad-domain") input.setAttribute("aria-invalid", "true");
        say(t(out.error || "network"), "error");
        tsReset(form);
        return;
      }
      onOK(out, say);
    } catch {
      say(t("network"), "error");
    } finally {
      btn.disabled = false;
      btn.removeAttribute("aria-busy");
    }
  });
}
const scanForm = document.getElementById("scan");
if (scanForm) {
  wire(scanForm, "/api/scan", (out) => { location.href = "/r/" + out.id; });
  const d = new URLSearchParams(location.search).get("d"); // "Scan again" from a failed report
  if (d) scanForm.querySelector("input").value = d;
}
const optForm = document.getElementById("optout");
if (optForm) wire(optForm, "/api/opt-out", (out, say) => say(t("optedOut", out.domain)));

// ---- status page ------------------------------------------------------------
// Steps: start (no progress yet) → find (progress, no rows) → probe (rows) → write → done | failed.
// Rows are keyed by host:port and only ever appended, so a poll animates only what is new.
const report = document.getElementById("report");
if (report) {
  const id = location.pathname.split("/")[2];
  const $ = (s) => report.querySelector(s);
  const reduce = matchMedia("(prefers-reduced-motion: reduce)");
  const STEPS = ["start", "find", "probe", "write"];
  const opened = Date.now();
  const seen = new Map(); // host:port → <tr>
  let last = null, inv = null, first = true, offline = false;

  const tlsName = (v) => (v || "").replace(/^tls1(\d)$/, "1.$1");
  const kind = (r) => (r.error || !r.tls ? "none" : /MLKEM|KYBER/i.test(r.key_exchange || "") ? "pq" : r.tls === "tls13" && !r.key_exchange ? "unknown" : "classical");
  const clock = (ms) => { const s = Math.max(0, Math.round(ms / 1000)); return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`; };
  const step = (d) => {
    if (d.status === "done") return "done";
    const p = d.progress;
    return !p ? "start" : p.phase === "writing" ? "write" : p.endpoints?.length ? "probe" : "find";
  };
  const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };

  function fill(tr, r) {
    const k = kind(r);
    const host = el("td"), st = el("td");
    const h = el("span", "host");
    r.host.split(".").forEach((part, i) => { if (i) h.append(".", el("wbr")); h.append(part); }); // wrap long names at the dots
    host.append(h);
    st.append(el("span", "chip chip--" + k, t("k-" + k)));
    const kex = r.key_exchange || (k === "classical" ? "TLS " + tlsName(r.tls) : "");
    if (kex) st.append(el("code", "kex", kex));
    tr.replaceChildren(host, st, el("td", "m", r.tls ? tlsName(r.tls) : ""), el("td", null, r.cdn ? r.cdn[0].toUpperCase() + r.cdn.slice(1) : ""),
      el("td", "m", inv?.get(r.host + ":" + r.port) || ""));
  }

  // Counts tick up from what was shown to the new value; instant with reduced motion.
  function count(node, to) {
    const from = Number(node.dataset.v || 0);
    node.dataset.v = to;
    if (from === to || reduce.matches) { node.textContent = to; return; }
    const t0 = performance.now(), dur = 300;
    const tick = (now) => {
      const p = Math.min(1, (now - t0) / dur);
      node.textContent = Math.round(from + (to - from) * (1 - (1 - p) ** 3));
      if (p < 1) requestAnimationFrame(tick);
    };
    requestAnimationFrame(tick);
  }

  function render() {
    const d = last;
    if (!d) return;
    const cur = step(d), failed = d.status === "failed", running = d.status === "running";
    const rows = d.progress?.endpoints ?? [];
    $("[data-domain]").textContent = d.domain;
    report.dataset.phase = failed ? "failed" : cur;

    const state = $("[data-state]"), msg = failed ? t("failed") : t("s-" + cur);
    if (state.textContent !== msg) state.textContent = msg;
    tickClock();

    // The step list: done, now (spinner), todo, or stop where a failed scan ended.
    const at = cur === "done" ? STEPS.length : STEPS.indexOf(cur);
    report.querySelectorAll("[data-step]").forEach((li, i) => {
      const s = i < at ? "done" : i > at ? "todo" : failed ? "stop" : "now";
      li.dataset.s = s;
      if (s === "now") li.setAttribute("aria-current", "step"); else li.removeAttribute("aria-current");
      const name = li.dataset.step;
      li.querySelector("[data-detail]").textContent =
        name === "probe" && s !== "todo" && (s !== "stop" || rows.length) ? t("d-probe", rows.length, s === "now") : s === "now" ? t("d-" + name) : s === "stop" ? t("stopped") : "";
    });

    // Note: failed reason and retry, a cached copy, or the way to the report.
    const note = $("[data-note]");
    note.replaceChildren();
    const add = (node) => note.append(node);
    if (failed) {
      const known = { "the scanner stopped answering": "e-stale", "could not start the scanner": "e-start" }[d.error];
      add(el("p", null, known ? t(known) : t("e-other")));
      if (!known && d.error) add(el("code", "why", d.error));
      const a = el("a", "btn", t("retry"));
      a.href = "/?d=" + encodeURIComponent(d.domain);
      add(a);
    } else if (d.status === "done") {
      if (d.created < opened - 2 * 60_000) add(el("p", null, t("cached", ago(d.created))));
      if (d.files.includes("report.html")) {
        const a = el("a", "btn", t("open"));
        a.href = `/r/${id}/report.html`;
        add(a);
      }
    } else if (offline) add(el("p", null, t("offline")));
    note.hidden = !note.childNodes.length;

    // Tally and rows.
    const n = { all: rows.length, pq: 0, classical: 0, none: 0 };
    for (const r of rows) { const k = kind(r); if (k in n) n[k]++; }
    $("[data-tally]").hidden = rows.length === 0;
    report.querySelectorAll("[data-count]").forEach((dd) => count(dd, n[dd.dataset.count]));

    const body = $("tbody");
    const animate = !(first && !running) && !reduce.matches;
    let fresh = 0;
    for (const r of rows) {
      const key = r.host + ":" + r.port;
      let tr = seen.get(key);
      if (!tr) {
        tr = el("tr");
        seen.set(key, tr);
        if (animate) {
          tr.className = "enter";
          tr.style.setProperty("--i", Math.min(fresh++, 8));
          tr.addEventListener("animationend", () => tr.classList.remove("enter"), { once: true });
        }
        body.append(tr);
      }
      fill(tr, r);
    }
    $(".reg-wrap").hidden = rows.length === 0;
    first = false;

    const files = $("[data-files]");
    files.replaceChildren();
    for (const f of d.files) {
      const li = el("li"), a = el("a", null, f);
      a.href = `/r/${id}/${f}`;
      li.append(a);
      files.append(li);
    }
    $("[data-files-head]").hidden = d.files.length === 0;
  }
  listeners.push(render);

  const ago = (ms) => {
    const m = Math.round((Date.now() - ms) / 60_000);
    const rtf = new Intl.RelativeTimeFormat(lang(), { numeric: "auto" });
    return m < 60 ? rtf.format(-m, "minute") : rtf.format(-Math.round(m / 60), "hour");
  };

  // The clock: live while running, the scan's length once it has ended.
  function tickClock() {
    if (!last) return;
    const c = $("[data-clock]");
    c.textContent = last.status === "running" ? clock(Date.now() - last.created) : last.updated ? t("took", clock(last.updated - last.created)) : "";
  }
  setInterval(() => { if (last?.status === "running") tickClock(); }, 1000);

  async function poll() {
    let r;
    try { r = await fetch(`/api/scan/${id}`); } catch { offline = true; render(); setTimeout(poll, 5000); return; }
    offline = false;
    if (r.status === 404) {
      $("[data-state]").textContent = t("notFound");
      $("[data-steps]").hidden = true;
      return;
    }
    if (!r.ok) { setTimeout(poll, 5000); return; }
    last = await r.json();
    if (last.status === "done" && last.files.includes("inventory.json") && !inv) {
      const j = await fetch(`/r/${id}/inventory.json`).then((x) => x.json()).catch(() => null);
      inv = new Map((j?.endpoints ?? []).map((e) => [e.host + ":" + e.port, e.assessment?.priority ?? ""]));
    }
    render();
    if (last.status === "running") setTimeout(poll, 3000);
  }
  poll();
}
