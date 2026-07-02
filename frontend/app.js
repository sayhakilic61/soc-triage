/* SOC Alarm Triyaj Konsolu — © 2026 Sayha Kılıç. Tüm hakları saklıdır.
   İzinsiz kopyalanamaz, değiştirilemez veya dağıtılamaz. Ayrıntı: LICENSE. */
/* =========================================================================
   SOC Triyaj Konsolu — istemci
   ========================================================================= */
(() => {
  "use strict";
  const $ = (id) => document.getElementById(id);
  const el = {
    ws: $("ws"), wsLabel: $("wsLabel"), runBtn: $("runBtn"), resetBtn: $("resetBtn"), scenario: $("scenario"),
    kTotal: $("kTotal"), kP1: $("kP1"), kP2: $("kP2"), kP3: $("kP3"), kP4: $("kP4"), kInc: $("kInc"),
    lastP: $("lastP"), lastPL: $("lastPL"), lastMitre: $("lastMitre"),
    gArc: $("gArc"), gScore: $("gScore"), gPrio: $("gPrio"), gMeta: $("gMeta"), gTag: $("gTag"),
    mitreBox: $("mitreBox"), factors: $("factors"), feed: $("feed"), empty: $("empty"), counts: $("counts"),
  };
  const ARC_LEN = Math.PI * 80;
  let total = 0, p1 = 0, p2 = 0, p3 = 0, p4 = 0, incidents = 0;
  const PL = { P1: "Kritik", P2: "Yüksek", P3: "Orta", P4: "Düşük" };
  const pc = (p) => p.toLowerCase(); // p1..p4
  const escapeHtml = (s) => String(s).replace(/[&<>]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" }[c]));

  function paintGauge(score, priority) {
    const c = pc(priority);
    const color = c === "p1" ? "var(--bad)" : c === "p2" ? "var(--warn)" : c === "p3" ? "var(--info)" : "var(--muted)";
    el.gArc.style.stroke = color;
    el.gArc.style.strokeDashoffset = ARC_LEN * (1 - Math.min(score, 100) / 100);
    el.gScore.textContent = score; el.gScore.style.fill = color;
    el.gPrio.textContent = `${priority} · ${PL[priority] || ""}`;
    el.gPrio.className = "decision " + c;
  }

  function renderMitre(m) {
    el.mitreBox.innerHTML =
      `<div class="mitre-tech">${escapeHtml(m.techniqueLabel || m.technique)}</div>` +
      `<div class="mitre-chain">` +
        `<span class="mitre-tac">${escapeHtml(m.tactic || "—")}</span>` +
        `<span class="mitre-sev">kaynak: ${escapeHtml(m.source || "—")} · güven %${m.confidence}` +
        (m.tiHit ? ` · <b style="color:var(--bad)">IOC eşleşmesi</b>` : "") +
        (m.correlated > 1 ? ` · ${m.correlated} ilişkili alarm` : "") + `</span>` +
      `</div>`;
  }

  function renderFactors(factors) {
    el.factors.innerHTML = "";
    (factors || []).forEach((f) => {
      const pts = f.points || 0;
      let sev = "sev-lo"; if (pts >= 25) sev = "sev-hi"; else if (pts >= 15) sev = "sev-md";
      const w = Math.max(4, Math.min(pts * 1.4, 100));
      const div = document.createElement("div");
      div.className = "factor " + sev;
      div.innerHTML = `<span class="factor-label">${escapeHtml(f.label)}</span>` +
        `<span class="factor-pts">+${pts}</span>` +
        `<span class="factor-bar"><span style="width:${w}%"></span></span>`;
      el.factors.appendChild(div);
    });
  }

  function addFeedRow(m) {
    if (el.empty) { el.empty.remove(); el.empty = null; }
    const c = pc(m.priority);
    const t = new Date(m.ts || Date.now());
    const hh = [t.getHours(), t.getMinutes(), t.getSeconds()].map((x) => String(x).padStart(2, "0")).join(":");
    const tier = m.tier === "crown" ? "crown" : "";
    const tierLabel = m.tier === "crown" ? "Kritik" : m.tier === "server" ? "Sunucu" : "İş İst.";
    const tr = document.createElement("tr");
    tr.className = c === "p1" ? "p-p1" : c === "p2" ? "p-p2" : "";
    tr.innerHTML =
      `<td class="m">${hh}</td>` +
      `<td><span class="pbadge ${c}">${m.priority}</span></td>` +
      `<td>${escapeHtml(m.source || "—")}</td>` +
      `<td class="sig">${escapeHtml(m.signature || "—")}</td>` +
      `<td class="m">${escapeHtml(m.host || "—")}</td>` +
      `<td><span class="tier-chip ${tier}">${tierLabel}</span></td>` +
      `<td class="m">${escapeHtml(m.technique || "—")}</td>` +
      `<td class="num m">${m.score}</td>`;
    el.feed.prepend(tr);
    while (el.feed.children.length > 15) el.feed.removeChild(el.feed.lastChild);
  }

  function onScored(m) {
    paintGauge(m.score, m.priority);
    el.gTag.textContent = `${m.host || "—"} · ${m.source}`;
    el.gMeta.textContent = m.signature || "";
    renderMitre(m); renderFactors(m.factors);

    total++;
    if (m.priority === "P1") p1++; else if (m.priority === "P2") p2++; else if (m.priority === "P3") p3++; else p4++;
    if (m.incident) incidents++;
    el.kTotal.textContent = total;
    el.kP1.textContent = p1; el.kP2.textContent = p2; el.kP3.textContent = p3; el.kP4.textContent = p4;
    el.kInc.textContent = incidents;
    el.lastP.textContent = m.priority; el.lastP.style.color = m.priority === "P1" ? "var(--bad)" : m.priority === "P2" ? "var(--warn)" : m.priority === "P3" ? "var(--info)" : "var(--muted)";
    el.lastPL.textContent = PL[m.priority] || "";
    el.lastMitre.textContent = `${m.technique} · ${m.tactic}`;
    el.counts.textContent = `${total} alarm · ${p1} P1 · ${p2} P2 · ${p3} P3 · ${p4} P4`;
    addFeedRow(m);
  }

  function resetUI() {
    total = p1 = p2 = p3 = p4 = incidents = 0;
    ["kTotal", "kP1", "kP2", "kP3", "kP4", "kInc"].forEach((k) => (el[k].textContent = "0"));
    el.lastP.textContent = "—"; el.lastP.style.color = ""; el.lastPL.textContent = "alarm bekleniyor"; el.lastMitre.textContent = "—";
    el.gArc.style.strokeDashoffset = ARC_LEN; el.gScore.textContent = "--"; el.gScore.style.fill = "var(--ink)";
    el.gPrio.textContent = "—"; el.gPrio.className = "decision"; el.gTag.textContent = "—"; el.gMeta.textContent = "Alarm bekleniyor";
    el.mitreBox.innerHTML = `<div class="mitre-empty">Bir senaryo seçip “Alarm Üret”e basın.</div>`;
    el.factors.innerHTML = ""; el.counts.textContent = "—";
    el.feed.innerHTML = `<tr id="empty"><td colspan="8" class="empty">Henüz alarm yok.</td></tr>`;
    el.empty = $("empty");
  }

  function handle(m) { if (m.type === "scored") onScored(m); else if (m.type === "reset") resetUI(); }

  function connect() {
    const proto = location.protocol === "https:" ? "wss" : "ws";
    const ws = new WebSocket(`${proto}://${location.host}/ws`);
    ws.onopen = () => { el.ws.className = "wsdot on"; el.wsLabel.textContent = "Canlı bağlantı"; };
    ws.onclose = () => { el.ws.className = "wsdot off"; el.wsLabel.textContent = "Bağlantı koptu — yeniden deneniyor"; setTimeout(connect, 1500); };
    ws.onerror = () => ws.close();
    ws.onmessage = (e) => { let m; try { m = JSON.parse(e.data); } catch { return; } handle(m); };
  }

  async function loadScenarios() {
    try {
      const list = await (await fetch("/api/scenarios")).json();
      el.scenario.innerHTML = `<option value="">Rastgele senaryo</option>` +
        list.map((s) => `<option value="${s.key}">${s.name}</option>`).join("");
    } catch { el.scenario.innerHTML = `<option value="">Rastgele senaryo</option>`; }
  }

  async function run() {
    el.runBtn.disabled = true;
    const v = el.scenario.value;
    try {
      await fetch("/api/simulate", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(v ? { scenario: v } : {}) });
    } catch (e) { el.gMeta.textContent = "İstek hatası: " + e.message; }
    finally { setTimeout(() => { el.runBtn.disabled = false; }, 900); }
  }

  async function reset() { try { await fetch("/api/reset", { method: "POST" }); } catch {} resetUI(); }

  el.gArc.style.strokeDashoffset = ARC_LEN;
  el.runBtn.addEventListener("click", run);
  el.resetBtn.addEventListener("click", reset);
  loadScenarios();
  connect();
})();
