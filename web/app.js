const $ = (id) => document.getElementById(id);
let last = null;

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
  $("r-time").textContent = new Date(r.checked_at).toLocaleString();

  const t = r.tls;
  const v = t.versions_supported || [];
  $("k-tls13").textContent = !t.reachable ? "Unreachable" : v.includes("TLS 1.3") ? "Yes" : "No";
  $("k-pqc").textContent = !t.reachable ? "-" : t.hybrid_pqc ? "Yes (X25519MLKEM768)" : "No";
  const leaf = (t.certificates || []).find((c) => c.is_leaf);
  $("k-cert").textContent = leaf ? leaf.key_algorithm : "-";
  const s = r.ssh;
  $("k-ssh").textContent = !s.checked ? "Not checked" : !s.reachable ? "Unreachable" : (s.pq_kex || []).length ? "Yes" : "No";

  const fix = r.findings.filter((f) => f.severity === "fail" || f.severity === "warn")
    .sort((a, b) => rank[a.severity] - rank[b.severity]);
  const pass = r.findings.filter((f) => f.severity === "pass");
  const info = r.findings.filter((f) => f.severity === "info");

  const ol = $("findings");
  ol.replaceChildren();
  fix.forEach((f, i) => {
    const li = el("li", f.severity);
    li.style.setProperty("--i", i);
    const head = el("div", "t");
    head.append(el("span", "tag " + f.severity, f.severity === "fail" ? "Fix" : "Review"), el("span", null, f.title));
    li.append(head);
    if (f.fix) li.append(el("p", "fix", f.fix));
    if (f.detail) li.append(el("p", "d", f.detail));
    ol.append(li);
  });
  $("g-fix").hidden = fix.length === 0;
  $("n-fix").textContent = fix.length;

  const pl = $("passing");
  pl.replaceChildren(...pass.map((f) => el("li", null, f.title)));
  $("g-pass").hidden = pass.length === 0;
  $("n-pass").textContent = pass.length;

  const nl = $("notes");
  nl.replaceChildren(...info.map((f) => {
    const li = el("li");
    li.append(el("b", null, f.title), el("span", null, f.detail || ""));
    return li;
  }));
  $("g-info").hidden = info.length === 0;
  $("n-info").textContent = info.length;

  // Color the four key answers so they scan at a glance.
  const mark = (id, good) => { $(id).className = good === true ? "ok" : good === false ? "bad" : ""; };
  mark("k-tls13", t.reachable ? v.includes("TLS 1.3") : null);
  mark("k-pqc", t.reachable ? !!t.hybrid_pqc : null);
  mark("k-ssh", s.checked && s.reachable ? (s.pq_kex || []).length > 0 : null);
  mark("k-cert", null);

  const q = new URLSearchParams({ host: `${r.host}:${r.port}`, format: "cbom" });
  if (s.checked) q.set("ssh", "22");
  $("cbom").href = "/api/check?" + q;
}

$("f").addEventListener("submit", async (e) => {
  e.preventDefault();
  const host = $("host").value.trim();
  if (!host) { status("Enter a domain name, such as example.com.", true); $("host").focus(); return; }
  $("go").disabled = true;
  $("result").hidden = true;
  $("skeleton").hidden = false;
  status("Checking. This runs about 30 handshakes and can take up to 30 seconds.");
  const q = new URLSearchParams({ host });
  if ($("ssh").checked) q.set("ssh", "22");
  history.replaceState(null, "", "?" + q);
  try {
    const res = await fetch("/api/check?" + q);
    const body = await res.json();
    if (!res.ok) throw new Error(body.error || "Check failed.");
    status("");
    render(body);
    $("result").scrollIntoView({ behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth", block: "start" });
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
    const res = await fetch("/api/waitlist", {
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
