"use strict";
/* Printable report for one saved analysis: report.html?id=N&lang=en|te|hi. Everything is fetched from this server. */
const $ = (id) => document.getElementById(id);
const LANGS = ["en", "te", "hi"], LANG_KEY = "phishguard.lang";
const LAYER_LABEL = { url: "URL", email_header: "Email sender", link: "Links in the email", message_content: "Message wording", impersonation: "Impersonation", ml: "ML model" };
const LAYERS = ["url", "email_header", "link", "message_content", "impersonation", "ml"];
const params = new URLSearchParams(location.search);
const id = params.get("id");
let lang = "en", I18N = null, entry = null;
try { const v = localStorage.getItem(LANG_KEY); if (LANGS.includes(v)) lang = v; } catch (_) {}
if (LANGS.includes(params.get("lang"))) lang = params.get("lang");
const T = (k, fb = "") => { const m = I18N && I18N.messages[k]; return (m && (m[lang] || m.en)) || fb; };

function el(tag, attrs = {}, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) { if (k === "class") e.className = v; else if (k === "text") e.textContent = v; else e.setAttribute(k, v); }
  for (const k of kids) if (k != null) e.append(k);
  return e;
}
/* highlighted_text is server-escaped HTML with only <mark title>; rebuild it through an inert DOM. */
function highlight(target, html) {
  const doc = new DOMParser().parseFromString(html || "", "text/html");
  (function walk(src, dst) {
    for (const n of src.childNodes) {
      if (n.nodeType === 3) dst.append(document.createTextNode(n.textContent));
      else if (n.nodeName === "MARK") { const m = el("mark", { title: n.getAttribute("title") || "" }); walk(n, m); dst.append(m); }
      else walk(n, dst);
    }
  })(doc.body, target);
}
async function get(path) { const r = await fetch(path); if (!r.ok) throw new Error(r.status + " " + r.statusText); return r.json(); }

const HEADLINE = { safe: "Looks safe", suspicious: "Be careful", malicious: "Scam \u2014 don\u2019t trust this" };

function render() {
  const e = entry, r = e.result, page = $("page");
  const when = new Date(e.created_at);
  const whenText = isNaN(when) ? e.created_at : when.toLocaleString();
  document.title = `PhishGuard analysis report #${e.id}`;
  const groups = new Map();
  for (const f of r.findings) { if (!groups.has(f.layer)) groups.set(f.layer, []); groups.get(f.layer).push(f); }
  const order = [...LAYERS.filter((l) => groups.has(l)), ...[...groups.keys()].filter((l) => !LAYERS.includes(l))];
  const findings = el("div");
  if (!order.length) findings.append(el("p", { class: "none", text: "No findings. Nothing suspicious was detected." }));
  for (const layer of order) {
    const rows = groups.get(layer).sort((a, b) => b.weight - a.weight).map((f) =>
      el("tr", {}, el("td", { class: "ind", text: f.indicator }), el("td", { text: f.evidence }), el("td", { class: "w", text: String(f.weight) })));
    findings.append(el("div", { class: "layer" }, el("h3", { text: LAYER_LABEL[layer] || layer.replace("_", " ") }),
      el("table", {}, el("thead", {}, el("tr", {}, el("th", { text: "Indicator" }), el("th", { text: "Evidence" }), el("th", { text: "Weight" }))), el("tbody", {}, ...rows))));
  }
  const pre = el("pre", { class: "text " + r.verdict }); highlight(pre, r.highlighted_text);
  const tips = I18N && r.advice_ids && r.advice_ids.length ? r.advice_ids.map((k, i) => T(k, r.advice[i])) : (r.advice || []);
  const tipLang = I18N && r.advice_ids && r.advice_ids.length ? lang : "en";
  page.replaceChildren(
    el("h1", { text: "PhishGuard analysis report" }),
    el("dl", { class: "meta" },
      el("dt", { text: "Date / time" }), el("dd", { text: whenText }), el("dt", { text: "Input type" }), el("dd", { text: r.input_type }),
      el("dt", { text: "Report" }), el("dd", { text: "#" + e.id }), el("dt", { text: "Risk score" }), el("dd", { text: r.risk_score + " / 100" })),
    el("div", { class: "verdict " + r.verdict },
      el("span", { class: "label", text: r.verdict }),
      el("span", { class: "tech", text: `score ${r.risk_score}/100` }),
      el("span", { class: "headline", text: HEADLINE[r.verdict] || r.verdict }),
      el("span", { class: "sentence", lang, text: T("verdict_" + r.verdict) })),
    el("h2", { text: "Analysed text" }), pre,
    el("h2", { text: `Findings (${r.findings.length})` }), findings,
    el("h2", { lang, text: T("what_to_do", "What should I do?") }),
    el("ul", { class: "advice" }, ...tips.map((t) => el("li", { lang: tipLang, text: t }))),
    el("p", { class: "foot", text: "Generated offline by PhishGuard — no data left this device" }));
}

function setLang(l) {
  lang = l;
  try { localStorage.setItem(LANG_KEY, l); } catch (_) {}
  document.documentElement.lang = l;
  document.querySelectorAll(".lang button").forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.lang === l)));
  if (entry) render();
}
document.querySelectorAll(".lang button").forEach((b) => { b.onclick = () => setLang(b.dataset.lang); });
$("print").onclick = () => window.print();

(async () => {
  document.querySelectorAll(".lang button").forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.lang === lang)));
  if (!/^\d+$/.test(id || "")) { $("status").textContent = "No report id given."; $("status").className = "err"; return; }
  try {
    try { I18N = await get("/advice/i18n"); } catch (_) {} // English still works without it
    entry = await get("/history/" + id);
    render();
  } catch (err) {
    $("status").textContent = "Could not load report #" + id + ": " + err.message + " (it may have been cleared from history).";
    $("status").className = "err";
  }
})();
