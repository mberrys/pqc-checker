const $ = (id) => document.getElementById(id);

// Where the Go API lives. When the page is served by the Go server itself (or
// locally), calls stay on the same origin. On a static host such as GitHub
// Pages they go to the URL in <meta name="pqc-api">.
const API = (() => {
  const m = document.querySelector('meta[name="pqc-api"]');
  const url = m && m.content ? m.content.replace(/\/+$/, "") : "";
  if (!url || ["localhost", "127.0.0.1"].includes(location.hostname)) return "";
  return new URL(url).origin === location.origin ? "" : url;
})();

// Hosts on a free plan sleep when idle; start waking the API as the page loads.
if (API) fetch(API + "/healthz", { mode: "cors" }).catch(() => {});
let last = null;
let fixes = [];
let notes = [];
let current = -1;
let opener = null;

function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text != null) e.textContent = text;
  return e;
}

function status(msg, err) {
  const s = $("status");
  s.textContent = msg || "";
  s.classList.toggle("err", !!err);
}

const rank = { fail: 0, warn: 1, pass: 2, info: 3 };

function render(r) {
  last = r;
  $("result").hidden = false;
  const g = $("grade");
  g.textContent = r.grade;
  g.className = "grade " + r.grade;
  $("r-host").textContent = r.port === 443 ? r.host : `${r.host}:${r.port}`;
  $("r-summary").textContent = r.summary;
  $("r-score").textContent = `Score ${r.score}/100`;
  $("r-time").textContent = "Checked " + new Date(r.checked_at).toLocaleString();

  const t = r.tls;
  const v = t.versions_supported || [];
  const s = r.ssh;
  const leaf = (t.certificates || []).find((c) => c.is_leaf);
  const answer = (id, text, good) => {
    $(id).textContent = text;
    $(id).className = good === true ? "ok" : good === false ? "bad" : "";
  };
  answer("k-tls13", !t.reachable ? "Unreachable" : v.includes("TLS 1.3") ? "Yes" : "No", t.reachable ? v.includes("TLS 1.3") : null);
  answer("k-pqc", !t.reachable ? "-" : t.hybrid_pqc ? "Yes" : "No", t.reachable ? !!t.hybrid_pqc : null);
  answer("k-cert", leaf ? leaf.key_algorithm : "-", null);
  answer("k-ssh", !s.checked ? "Not checked" : !s.reachable ? "Unreachable" : (s.pq_kex || []).length ? "Yes" : "No",
    s.checked && s.reachable ? (s.pq_kex || []).length > 0 : null);

  fixes = r.findings.filter((f) => f.severity === "fail" || f.severity === "warn")
    .sort((a, b) => rank[a.severity] - rank[b.severity]);
  notes = r.findings.filter((f) => f.severity === "info");
  const pass = r.findings.filter((f) => f.severity === "pass");

  const ol = $("tiles");
  ol.replaceChildren();
  fixes.forEach((f, i) => {
    const li = el("li");
    li.style.setProperty("--i", i);
    const btn = el("button", "tile " + f.severity);
    btn.type = "button";
    btn.setAttribute("aria-haspopup", "dialog");
    const top = el("span", "tile-top");
    top.append(el("span", "tag " + f.severity, f.severity === "fail" ? "Fix" : "Review"), el("span", "area", f.area.toUpperCase()));
    btn.append(top, el("span", "tile-title", f.title), el("span", "tile-open", "Open"));
    btn.addEventListener("click", () => openFix(i, btn));
    li.append(btn);
    ol.append(li);
  });
  $("n-fix").textContent = fixes.length;
  $("no-fix").hidden = fixes.length > 0;
  ol.hidden = fixes.length === 0;

  $("passing").replaceChildren(...pass.map((f) => el("li", null, f.title)));
  $("n-info").textContent = notes.length;
  $("open-notes").hidden = notes.length === 0;

  const q = new URLSearchParams({ host: `${r.host}:${r.port}`, format: "cbom" });
  if (s.checked) q.set("ssh", "22");
  $("cbom").href = API + "/api/check?" + q;
}

$("f").addEventListener("submit", async (e) => {
  e.preventDefault();
  const host = $("host").value.trim();
  if (!host) { status("Enter a domain name, such as example.com.", true); $("host").focus(); return; }
  $("go").disabled = true;
  $("result").hidden = true;
  $("skeleton").hidden = false;
  status(API
    ? "Checking. This runs about 30 handshakes. The first check after a quiet spell can take up to a minute while the server wakes."
    : "Checking. This runs about 30 handshakes and can take up to 30 seconds.");
  const q = new URLSearchParams({ host });
  if ($("ssh").checked) q.set("ssh", "22");
  history.replaceState(null, "", "?" + q + location.hash);
  try {
    const res = await fetch(API + "/api/check?" + q);
    const body = await res.json();
    if (!res.ok) throw new Error(body.error || "Check failed.");
    status("");
    render(body);
    $("result").scrollIntoView({ behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth", block: "start" });
    const m = location.hash.match(/^#fix-(.+)$/);
    if (m) { const i = fixes.findIndex((f) => (f.id || "") === m[1]); if (i >= 0) openFix(i); }
  } catch (err) {
    status(err.message, true);
  } finally {
    $("skeleton").hidden = true;
    $("go").disabled = false;
  }
});

$("copy").addEventListener("click", async () => {
  if (!last) return;
  try {
    await navigator.clipboard.writeText(JSON.stringify(last, null, 2));
    $("copy").textContent = "Copied";
    setTimeout(() => ($("copy").textContent = "Copy JSON"), 1500);
  } catch { /* clipboard blocked */ }
});

$("wl").addEventListener("submit", async (e) => {
  e.preventDefault();
  const msg = $("wl-msg");
  try {
    const res = await fetch(API + "/api/waitlist", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: $("wl-email").value, company: $("wl-company").value, host: last ? last.host : "" }),
    });
    const body = await res.json();
    if (!res.ok) throw new Error(body.error || "Could not save.");
    msg.textContent = "Thanks, you're on the list.";
    $("wl").reset();
  } catch (err) {
    msg.textContent = err.message;
  }
});

// Support shareable links: ?host=example.com&ssh=22
const params = new URLSearchParams(location.search);
if (params.get("host")) {
  $("host").value = params.get("host");
  $("ssh").checked = params.get("ssh") === "22";
  $("f").requestSubmit();
}

// Detail view: a large dialog for one fix, or for the "good to know" notes.
const dlg = $("detail");

function section(title, node) {
  const sec = el("section", "d-sec");
  sec.append(el("h3", null, title), node);
  return sec;
}

function showFix(i) {
  current = i;
  const f = fixes[i];
  $("d-tag").className = "tag " + f.severity;
  $("d-tag").textContent = f.severity === "fail" ? "Fix" : "Review";
  $("d-area").textContent = f.area.toUpperCase();
  $("d-pos").textContent = `${i + 1} of ${fixes.length}`;
  $("d-title").textContent = f.title;
  const body = $("d-body");
  body.replaceChildren();
  if (f.why) body.append(section("Why it matters", el("p", null, f.why)));
  if (f.steps && f.steps.length) {
    const ol = el("ol", "steps");
    f.steps.forEach((x) => ol.append(el("li", null, x)));
    body.append(section("How to fix it", ol));
  } else if (f.fix) {
    body.append(section("How to fix it", el("p", null, f.fix)));
  }
  if (f.detail) body.append(section("What we saw", el("p", "mono", f.detail)));
  if (f.advisory) body.append(section("NSA advisory", el("p", null, f.advisory)));
  $("d-prev").hidden = false; $("d-next").hidden = false;
  $("d-prev").disabled = i === 0;
  $("d-next").disabled = i === fixes.length - 1;
  history.replaceState(null, "", location.search + "#fix-" + (f.id || i));
}

function openDialog() {
  if (!dlg.open) dlg.showModal();
  $("d-close").focus();
}

function openFix(i, from) {
  opener = from || null;
  showFix(i);
  openDialog();
}

$("open-notes").addEventListener("click", (e) => {
  opener = e.currentTarget;
  current = -1;
  $("d-tag").className = "tag info";
  $("d-tag").textContent = "Info";
  $("d-area").textContent = "";
  $("d-pos").textContent = "";
  $("d-title").textContent = "Good to know";
  const body = $("d-body");
  body.replaceChildren(...notes.map((n) => section(n.title, el("p", null, n.detail || ""))));
  $("d-prev").hidden = true; $("d-next").hidden = true;
  openDialog();
});

$("d-prev").addEventListener("click", () => current > 0 && showFix(current - 1));
$("d-next").addEventListener("click", () => current < fixes.length - 1 && showFix(current + 1));
$("d-close").addEventListener("click", () => dlg.close());
dlg.addEventListener("click", (e) => { if (e.target === dlg) dlg.close(); }); // click on backdrop
dlg.addEventListener("keydown", (e) => {
  if (current < 0) return;
  if (e.key === "ArrowRight") $("d-next").click();
  if (e.key === "ArrowLeft") $("d-prev").click();
});
dlg.addEventListener("close", () => {
  history.replaceState(null, "", location.search);
  if (opener) opener.focus();
});
