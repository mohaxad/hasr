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
    running: "جارٍ الفحص",
    writing: "جارٍ كتابة الملفات",
    done: "اكتمل",
    failed: "تعذّر الفحص",
    notFound: "لا يوجد تقرير بهذا الرابط، أو انتهت صلاحيته بعد 30 يومًا.",
    elapsed: (s, n) => `${s} ث، ${n} نقطة نهاية حتى الآن`,
    waiting: "لم يُفحص أي مضيف بعد. تبدأ الصفوف بالظهور عادة خلال دقيقة.",
    none: "لم يُعثر على مضيف يجيب على المنفذ 443.",
    unreachable: "لا يجيب",
    files: "الملفات",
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
    running: "Scanning",
    writing: "Writing files",
    done: "Done",
    failed: "The scan failed",
    notFound: "No report at this address, or it expired after 30 days.",
    elapsed: (s, n) => `${s} s, ${n} endpoints so far`,
    waiting: "No host probed yet. Rows usually start within a minute.",
    none: "No host answered on port 443.",
    unreachable: "no answer",
    files: "Files",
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
if (scanForm) wire(scanForm, "/api/scan", (out) => { location.href = "/r/" + out.id; });
const optForm = document.getElementById("optout");
if (optForm) wire(optForm, "/api/opt-out", (out, say) => say(t("optedOut", out.domain)));

// ---- status page ------------------------------------------------------------
const report = document.getElementById("report");
if (report) {
  const id = location.pathname.split("/")[2];
  const $ = (s) => report.querySelector(s);
  let last = null, inv = null;
  const tlsName = (v) => (v || "").replace(/^tls1(\d)$/, "1.$1");
  const cell = (text, cls) => { const td = document.createElement("td"); td.textContent = text ?? ""; if (cls) td.className = cls; return td; };

  function render() {
    const d = last;
    if (!d) return;
    $("[data-domain]").textContent = d.domain;
    const phase = d.status === "running" && d.progress?.phase === "writing" ? "writing" : d.status === "running" ? "running" : d.status;
    $("[data-state]").textContent = t(phase);
    const rows = d.progress?.endpoints ?? [];
    $("[data-elapsed]").textContent = d.status === "running" ? t("elapsed", d.progress?.elapsed_s ?? 0, rows.length) : "";
    const err = $("[data-error]");
    err.hidden = d.status !== "failed";
    err.textContent = d.error || "";

    // After the scan, read priorities from inventory.json; until then, the live rows.
    const prio = new Map((inv?.endpoints ?? []).map((e) => [e.host + ":" + e.port, e.assessment?.priority ?? ""]));
    const body = $("tbody");
    body.replaceChildren();
    for (const r of rows) {
      const tr = document.createElement("tr");
      tr.append(cell(r.host, "m"), cell(r.error ? t("unreachable") : tlsName(r.tls), "m"), cell(r.key_exchange, "m"), cell(r.cdn ? r.cdn[0].toUpperCase() + r.cdn.slice(1) : ""), cell(prio.get(r.host + ":" + r.port) || "", "m"));
      body.append(tr);
    }
    const empty = $("[data-empty]");
    empty.hidden = rows.length > 0;
    empty.textContent = d.status === "running" ? t("waiting") : t("none");
    report.querySelector(".reg-wrap").hidden = rows.length === 0;

    const files = $("[data-files]");
    files.replaceChildren();
    for (const f of d.files) {
      const li = document.createElement("li"), a = document.createElement("a");
      a.href = `/r/${id}/${f}`;
      a.textContent = f;
      li.append(a);
      files.append(li);
    }
    $("[data-files-head]").hidden = d.files.length === 0;
  }
  listeners.push(render);

  async function poll() {
    let r;
    try { r = await fetch(`/api/scan/${id}`); } catch { setTimeout(poll, 5000); return; }
    if (r.status === 404) {
      report.querySelector("[data-skel]")?.remove();
      $("[data-state]").textContent = t("notFound");
      return;
    }
    last = await r.json();
    report.querySelector("[data-skel]")?.remove();
    if (last.status === "done" && last.files.includes("inventory.json") && !inv) {
      inv = await fetch(`/r/${id}/inventory.json`).then((x) => x.json()).catch(() => null);
    }
    render();
    if (last.status === "running") setTimeout(poll, 3000);
  }
  poll();
}
