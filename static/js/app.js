// HARMATTAN-PT frontend
const S = {
  engagementId: null,
  engagement: null,
  targets: [],
  currentJob: null,
  jobPoll: null,
};

const TOKEN = window.HPT_TOKEN || "";

function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c])
  );
}

function toast(msg, type = "ok") {
  const root = document.getElementById("toast-root");
  const el = document.createElement("div");
  el.className = `toast ${type}`;
  el.textContent = msg;
  root.appendChild(el);
  setTimeout(() => el.remove(), 4000);
}

function log(msg) {
  const box = document.getElementById("activity-log");
  const line = document.createElement("div");
  line.className = "log-line";
  line.innerHTML = `<span class="t">[${esc(new Date().toLocaleTimeString())}]</span>${msg}`;
  box.prepend(line);
  while (box.children.length > 60) box.removeChild(box.lastChild);
}

async function api(path, opts = {}) {
  const headers = { "Content-Type": "application/json", ...(opts.headers || {}) };
  if (TOKEN) headers["X-HPT-Token"] = TOKEN;
  const res = await fetch(path, { ...opts, headers });
  const ct = res.headers.get("content-type") || "";
  if (ct.includes("application/json")) return res.json();
  return res;
}

function tokenUrl(path) {
  if (!TOKEN) return path;
  return path + (path.includes("?") ? "&" : "?") + "token=" + encodeURIComponent(TOKEN);
}

function requireEng() {
  if (!S.engagementId) {
    toast("Sélectionne un engagement d'abord", "warn");
    showView("home");
    return false;
  }
  return true;
}

// Navigation
function showView(name) {
  document.querySelectorAll(".view").forEach((v) => v.classList.remove("active"));
  document.querySelectorAll(".nav-item").forEach((n) => n.classList.remove("active"));
  document.getElementById("view-" + name)?.classList.add("active");
  document.querySelector(`.nav-item[data-view="${name}"]`)?.classList.add("active");
  if (name === "findings") loadFindings();
  if (name === "checklist") loadChecklist();
  if (name === "results") loadResults();
  if (name === "scope") loadScope();
  if (name === "ops") loadOps();
  if (name === "methodo") loadMethodoView();
  if (name === "evidence") loadEvidence();
}

document.querySelectorAll(".nav-item").forEach((n) =>
  n.addEventListener("click", () => showView(n.dataset.view))
);

// Jobs
function showJob(kind, msg, pct) {
  document.getElementById("job-bar").classList.remove("hidden");
  document.getElementById("job-kind").textContent = kind;
  document.getElementById("job-msg").textContent = msg || "";
  document.getElementById("job-fill").style.width = `${pct || 0}%`;
}
function hideJob() {
  document.getElementById("job-bar").classList.add("hidden");
  S.currentJob = null;
  if (S.jobPoll) {
    clearInterval(S.jobPoll);
    S.jobPoll = null;
  }
}

async function pollJob(jobId, onDone) {
  S.currentJob = jobId;
  showJob("…", "Démarrage", 2);
  const tick = async () => {
    const j = await api(`/api/jobs/${jobId}`);
    if (!j || j.error === "not_found") {
      hideJob();
      toast("Job introuvable", "err");
      return true;
    }
    showJob(j.kind, j.message || j.status, j.progress || 0);
    if (j.status === "done") {
      hideJob();
      await onDone?.(j.result);
      toast("Job terminé", "ok");
      if (S.engagementId) refreshEng();
      return true;
    }
    if (j.status === "error") {
      hideJob();
      toast(j.error || "Erreur", "err");
      log(`⚠ ${esc(j.error)}`);
      return true;
    }
    if (j.status === "cancelled") {
      hideJob();
      toast("Annulé", "warn");
      return true;
    }
    return false;
  };
  if (await tick()) return;
  S.jobPoll = setInterval(async () => {
    if (await tick()) {
      clearInterval(S.jobPoll);
      S.jobPoll = null;
    }
  }, 700);
}

document.getElementById("btn-job-cancel")?.addEventListener("click", async () => {
  if (S.currentJob) await api(`/api/jobs/${S.currentJob}/cancel`, { method: "POST" });
});

// System
async function systemCheck() {
  const d = await api("/api/system");
  const nmapOk = !!(d.tools?.nmap || d.nmap);
  document.getElementById("st-nmap")?.classList.toggle("ok", nmapOk);
  document.getElementById("st-nmap")?.classList.toggle("bad", !nmapOk);
  document.getElementById("st-auth")?.classList.toggle("ok", !!d.auth_enabled);
  const legal = document.getElementById("legal-text");
  if (legal) legal.textContent = window.HPT_LEGAL || d.legal_ack || "";
  const sel = document.getElementById("nmap-profile");
  if (sel) {
    const profiles = (await api("/api/nmap-profiles")).profiles || [];
    sel.innerHTML = profiles
      .map((p) => `<option value="${esc(p.id)}">${esc(p.label)} · ${esc(p.eta || "")}</option>`)
      .join("");
  }
  const grid = document.getElementById("tools-grid");
  const summary = document.getElementById("tools-summary");
  if (grid && d.tools) {
    const detail = d.tools_detail || {};
    const cats = d.tools_by_category || {};
    const order = ["scan", "recon", "enum", "web", "vuln", "creds"];
    let html = "";
    if (Object.keys(cats).length) {
      for (const cat of order) {
        const list = cats[cat] || [];
        if (!list.length) continue;
        const okN = list.filter((t) => t.ok).length;
        html += `<div style="grid-column:1/-1;margin:8px 0 4px;font-size:11px;color:var(--cyan);text-transform:uppercase;letter-spacing:.06em">${esc(
          cat
        )} · ${okN}/${list.length}</div>`;
        html += list
          .sort((a, b) => a.name.localeCompare(b.name))
          .map(
            (t) =>
              `<div class="stat-card" title="${esc(t.desc || "")}${
                t.path ? " · " + esc(t.path) : ""
              }"><div class="v" style="font-size:14px;color:${
                t.ok ? "var(--ok,#12a150)" : "var(--danger,#ef4444)"
              }">${t.ok ? "✓" : "✗"}</div><div class="l">${esc(t.name)}</div></div>`
          )
          .join("");
      }
    } else {
      const entries = Object.entries(d.tools).sort((a, b) => a[0].localeCompare(b[0]));
      html = entries
        .map(
          ([name, ok]) =>
            `<div class="stat-card"><div class="v" style="font-size:14px">${
              ok ? "✓" : "✗"
            }</div><div class="l">${esc(name)}</div></div>`
        )
        .join("");
    }
    grid.innerHTML = html;
    const ready = d.tools_ready || 0;
    const total = d.tools_total || Object.keys(d.tools).length;
    const miss = d.tools_missing || [];
    if (summary) {
      summary.innerHTML = `<span class="badge ${ready === total ? "ok" : "warn"}">${ready}/${total} prêts</span>
        ${d.seclists ? '<span class="badge ok">SecLists ✓</span>' : '<span class="badge">SecLists partiel</span>'}
        ${d.wordlist ? `<span class="meta">wordlist: ${esc(d.wordlist.split("/").slice(-2).join("/"))}</span>` : ""}
        ${miss.length ? `<span class="meta" style="color:var(--orange)">manquants: ${esc(miss.join(", "))}</span>` : ""}
        <button type="button" class="secondary btn-sm" id="btn-tools-refresh" style="margin-left:8px">↻ Rafraîchir</button>`;
      document.getElementById("btn-tools-refresh")?.addEventListener("click", () => systemCheck());
    }
    log(
      `Outils: ${ready}/${total} · ${d.status || "ok"}${
        d.wordlist ? " · wl " + d.wordlist.split("/").pop() : ""
      }`
    );
  }
  loadGuides();
}

async function loadGuides() {
  const post = await api("/api/guides/post");
  const priv = await api("/api/guides/privesc");
  const lat = await api("/api/guides/lateral");
  const meth = await api("/api/guides/methodology");
  const se = await api("/api/guides/social");
  const kc = await api("/api/guides/killchain");

  const el = document.getElementById("post-guide");
  if (!el) return;
  el.innerHTML = `
    <h3 style="color:var(--cyan);font-size:12px;">Kill Chain</h3>
    <ul class="rec-list">${(kc.stages || []).map((s) => `<li><b>${esc(s.name)}</b> — ${esc(s.pt)} <span class="meta">${esc(s.mitre || "")}</span></li>`).join("")}</ul>
    <h3 style="color:var(--cyan);font-size:12px;margin-top:14px;">Post-exploit</h3>
    <ul class="rec-list">${(post.items || []).map((i) => `<li><b>${esc(i.title)}</b> — ${esc(i.detail)}</li>`).join("")}</ul>
    <h3 style="color:var(--cyan);font-size:12px;margin-top:14px;">Privesc</h3>
    ${(priv.guides || []).map((g) => `<p class="meta">${esc(g.os)}</p><ul class="rec-list">${(g.checks || []).slice(0, 6).map((c) => `<li><code>${esc(c.cmd)}</code> — ${esc(c.why)}</li>`).join("")}</ul>`).join("")}
    <h3 style="color:var(--cyan);font-size:12px;margin-top:14px;">Latéral</h3>
    <ul class="rec-list">${(lat.techniques || []).map((t) => `<li><b>${esc(t.name)}</b> (${esc(t.tools)}) — ${esc(t.note)}</li>`).join("")}</ul>
    <h3 style="color:var(--cyan);font-size:12px;margin-top:14px;">Social Engineering</h3>
    <p class="meta">${esc(se.warning || "")}</p>
    <ul class="rec-list">${(se.types || []).map((t) => `<li><b>${esc(t.name)}</b> — ${esc(t.detail)}</li>`).join("")}</ul>
    <h3 style="color:var(--cyan);font-size:12px;margin-top:14px;">Frameworks</h3>
    <p class="meta">${esc((meth.frameworks || []).join(" · "))}</p>
    <p class="meta">OWASP: ${esc((meth.owasp_top10 || []).join(" · "))}</p>
  `;
}

// Engagements
async function loadEngagements() {
  const d = await api("/api/engagements");
  const box = document.getElementById("eng-list");
  const list = d.engagements || [];
  if (!list.length) {
    box.innerHTML = `<div class="empty-state"><div class="icon">◌</div>Aucun engagement — crée le premier.</div>`;
    return;
  }
  box.innerHTML = list
    .map(
      (e) => `
    <div class="eng-row ${e.id === S.engagementId ? "active-eng" : ""}" data-id="${e.id}">
      <div>
        <h3>${esc(e.name)}</h3>
        <div class="meta">${esc(e.client || "—")} · ${esc(e.status)} ·
          ${e.authorized ? '<span class="badge ok">autorisé</span>' : '<span class="badge high">non autorisé</span>'}
        </div>
      </div>
      <button class="secondary mini" data-select="${e.id}">Ouvrir</button>
    </div>`
    )
    .join("");
  box.querySelectorAll("[data-select]").forEach((b) =>
    b.addEventListener("click", (ev) => {
      ev.stopPropagation();
      selectEng(+b.dataset.select);
    })
  );
  box.querySelectorAll(".eng-row").forEach((r) =>
    r.addEventListener("click", () => selectEng(+r.dataset.id))
  );
}

async function selectEng(id) {
  S.engagementId = id;
  await refreshEng();
  toast(`Engagement #${id}`, "ok");
  log(`Engagement actif #${id}`);
  loadEngagements();
  showView("scope");
}

async function refreshEng() {
  if (!S.engagementId) return;
  const d = await api(`/api/engagements/${S.engagementId}`);
  S.engagement = d.engagement;
  S.targets = d.targets || [];
  document.getElementById("eng-chip").textContent = S.engagement?.name || `#${S.engagementId}`;
  document.getElementById("op-findings").textContent = d.findings_summary?.total ?? 0;
  document.getElementById("op-targets").textContent = S.targets.length;
  document.getElementById("op-check").textContent = (d.checklist?.pct ?? 0) + "%";
  document.getElementById("op-auth").textContent = S.engagement?.authorized ? "OUI" : "NON";
  document.getElementById("auth-status").innerHTML = S.engagement?.authorized
    ? `<span class="badge ok">Autorisé par ${esc(S.engagement.authorized_by)} le ${esc(
        S.engagement.authorized_at
      )}</span>`
    : `<span class="badge high">Non autorisé — scans bloqués</span>`;
  // Rapport preview
  const by = d.findings_summary?.by_severity || {};
  const elF = document.getElementById("rp-findings");
  if (elF) {
    elF.textContent = d.findings_summary?.total ?? 0;
    document.getElementById("rp-crit").textContent =
      (by.critical || 0) + (by.high || 0) + (by.critique || 0) + (by.haute || 0);
    document.getElementById("rp-targets").textContent = S.targets.length;
    document.getElementById("rp-check").textContent = (d.checklist?.pct ?? 0) + "%";
  }
  populateTargets();
}

function populateTargets() {
  const sel = document.getElementById("op-target");
  sel.innerHTML =
    `<option value="">— scope —</option>` +
    S.targets.map((t) => `<option value="${esc(t.value)}">${esc(t.value)} (${esc(t.kind)})</option>`).join("");
}

// Modal engagement
document.getElementById("btn-new-eng").addEventListener("click", () => {
  document.getElementById("modal").classList.remove("hidden");
});
document.getElementById("m-cancel").addEventListener("click", () => {
  document.getElementById("modal").classList.add("hidden");
});
document.getElementById("m-create").addEventListener("click", async () => {
  const name = document.getElementById("m-name").value.trim();
  if (!name) return toast("Nom requis", "warn");
  const r = await api("/api/engagements", {
    method: "POST",
    body: JSON.stringify({
      name,
      client: document.getElementById("m-client").value.trim(),
      description: document.getElementById("m-desc").value.trim(),
    }),
  });
  document.getElementById("modal").classList.add("hidden");
  if (r.ok && r.data) {
    toast("Engagement créé", "ok");
    await selectEng(r.data.id);
  } else toast(r.message || "Erreur", "err");
});

// Scope
async function loadScope() {
  if (!S.engagementId) return;
  await refreshEng();
  const box = document.getElementById("tgt-list");
  if (!S.targets.length) {
    box.innerHTML = `<div class="empty-state"><div class="icon">◌</div>Ajoute des cibles in-scope.</div>`;
    return;
  }
  box.innerHTML = `<table><thead><tr><th>Cible</th><th>Type</th><th>Notes</th><th></th></tr></thead><tbody>
    ${S.targets
      .map(
        (t) => `<tr>
      <td><b>${esc(t.value)}</b></td>
      <td>${esc(t.kind)}</td>
      <td>${esc(t.notes || "—")}</td>
      <td><button class="mini danger" data-del="${t.id}">✕</button></td>
    </tr>`
      )
      .join("")}
  </tbody></table>`;
  box.querySelectorAll("[data-del]").forEach((b) =>
    b.addEventListener("click", async () => {
      await api(`/api/targets/${b.dataset.del}`, { method: "DELETE" });
      loadScope();
    })
  );
}

document.getElementById("btn-authorize").addEventListener("click", async () => {
  if (!requireEng()) return;
  if (!document.getElementById("auth-ack").checked) return toast("Coche l'acceptation légale", "warn");
  const r = await api(`/api/engagements/${S.engagementId}/authorize`, {
    method: "POST",
    body: JSON.stringify({
      ack: true,
      authorized_by: document.getElementById("auth-by").value.trim() || "operator",
    }),
  });
  if (r.ok) {
    toast("Autorisation validée", "ok");
    refreshEng();
  } else toast(r.message || "Erreur", "err");
});

document.getElementById("btn-add-tgt").addEventListener("click", async () => {
  if (!requireEng()) return;
  const value = document.getElementById("tgt-value").value.trim();
  if (!value) return;
  const r = await api(`/api/engagements/${S.engagementId}/targets`, {
    method: "POST",
    body: JSON.stringify({
      value,
      kind: document.getElementById("tgt-kind").value,
      notes: document.getElementById("tgt-notes").value.trim(),
    }),
  });
  if (r.ok) {
    document.getElementById("tgt-value").value = "";
    toast("Cible ajoutée", "ok");
    loadScope();
  } else toast(r.message || "Erreur", "err");
});

// Ops
function opTarget() {
  return (
    document.getElementById("op-target-manual").value.trim() ||
    document.getElementById("op-target").value ||
    ""
  );
}

async function loadOps() {
  if (S.engagementId) await refreshEng();
}

async function runModule(mod) {
  if (!requireEng()) return;
  if (!S.engagement?.authorized) {
    toast("Valide l'autorisation d'abord", "warn");
    showView("scope");
    return;
  }
  const target = opTarget();
  const body = { target };
  if (mod === "nmap") body.profile = document.getElementById("nmap-profile").value;
  const webMods = ["web", "dirbust", "nikto", "whatweb", "nuclei"];
  if (webMods.includes(mod)) {
    body.url = target.startsWith("http") ? target : target ? `https://${target}` : "";
    body.target = body.url || target;
  }
  if (mod === "discover") body.cidr = target;
  if (mod === "exploit-search") {
    body.query = document.getElementById("exploit-query")?.value.trim() || target;
    if (!body.query) return toast("Requête exploit requise", "warn");
  }
  if (mod === "full") {
    body.nmap_profile = document.getElementById("nmap-profile").value || "service";
    body.profile = document.getElementById("scan-profile")?.value || "standard";
    if (target.includes(".") && !target.includes("/")) {
      try {
        body.url = target.startsWith("http") ? target : `https://${target}`;
      } catch (_) {}
    }
  }

  const path =
    mod === "full"
      ? `/api/engagements/${S.engagementId}/run/full`
      : mod === "full-scope"
        ? `/api/engagements/${S.engagementId}/run/full-scope`
        : `/api/engagements/${S.engagementId}/run/${mod}`;

  log(`▶ ${esc(mod)} → ${esc(body.query || target || "auto")}`);
  const r = await api(path, { method: "POST", body: JSON.stringify(body) });
  if (r.job_id) {
    pollJob(r.job_id, async (result) => {
      log(`✓ ${esc(mod)} terminé`);
      if (result?.error) toast(result.message || result.error, "err");
    });
  } else {
    toast(r.message || r.error || "Erreur", "err");
  }
}

async function loadMethodoView() {
  const box = document.getElementById("methodo-box");
  if (!box) return;
  const m = await api("/api/guides/methodology");
  const kc = await api("/api/guides/killchain");
  const se = await api("/api/guides/social");
  const ad = await api("/api/guides/ad");
  const pw = await api("/api/guides/password");
  const ex = await api("/api/guides/exploit");
  const owasp = await api("/api/guides/owasp");
  const privesc = await api("/api/guides/privesc?os=all");
  const lat = await api("/api/guides/lateral");
  box.innerHTML = `
    <h2>Frameworks</h2>
    <p class="meta">${esc((m.frameworks || []).join(" · "))}</p>
    <h2 style="margin-top:16px;">Phases PTES</h2>
    ${(m.phases || []).map((p) => `<div class="check-phase">${esc(p.name)}</div><ul class="rec-list">${(p.tasks || []).map((t) => `<li>${esc(t)}</li>`).join("")}</ul>`).join("")}
    <h2 style="margin-top:16px;">OWASP Top 10</h2>
    <ul class="rec-list">${(m.owasp_top10 || []).map((t) => `<li>${esc(t)}</li>`).join("")}</ul>
    <h2 style="margin-top:16px;">OWASP WSTG (tests manuels)</h2>
    <p class="meta">${esc(owasp.warning || "")} · ${esc(String(owasp.total_tests || 0))} tests</p>
    ${(owasp.categories || []).map((c) => `<div class="check-phase">${esc(c.name)}</div><ul class="rec-list">${(c.tests || []).map((t) => `<li>${esc(t)}</li>`).join("")}</ul>`).join("")}
    <h2 style="margin-top:16px;">Kill Chain</h2>
    <ul class="rec-list">${(kc.stages || []).map((s) => `<li><b>${esc(s.name)}</b> — ${esc(s.pt)}</li>`).join("")}</ul>
    <h2 style="margin-top:16px;">Active Directory abuse paths</h2>
    ${(ad.phases || []).map((p) => `<div class="check-phase">${esc(p.title)}</div><ul class="rec-list">${(p.items || []).map((i) => `<li>${esc(i)}</li>`).join("")}</ul>`).join("")}
    <h2 style="margin-top:16px;">Privesc</h2>
    ${(privesc.guides || []).map((g) => `<div class="check-phase">${esc(g.os)}</div><ul class="rec-list">${(g.checks || []).slice(0, 8).map((c) => `<li><code>${esc(c.cmd)}</code> — ${esc(c.why)}</li>`).join("")}</ul>`).join("")}
    <h2 style="margin-top:16px;">Latéral / Pivot</h2>
    <ul class="rec-list">${(lat.techniques || []).map((t) => `<li><b>${esc(t.name)}</b> (${esc(t.tools)}) — ${esc(t.note)}</li>`).join("")}</ul>
    <h2 style="margin-top:16px;">Passwords</h2>
    <ul class="rec-list">${(pw.offline || []).map((i) => `<li>${esc(i)}</li>`).join("")}</ul>
    <h2 style="margin-top:16px;">Exploitation rules</h2>
    <ul class="rec-list">${(ex.rules || []).map((i) => `<li>${esc(i)}</li>`).join("")}</ul>
    <h2 style="margin-top:16px;">Social Engineering</h2>
    <p class="meta">${esc(se.warning || "")}</p>
    <ul class="rec-list">${(se.checklist || []).map((i) => `<li>${esc(i)}</li>`).join("")}</ul>
  `;
}

async function loadEvidence() {
  if (!requireEng()) return;
  const d = await api(`/api/engagements/${S.engagementId}/evidence`);
  const box = document.getElementById("evidence-box");
  const list = d.evidence || [];
  if (!list.length) {
    box.innerHTML = `<div class="empty-state"><div class="icon">◌</div>Aucune preuve — documente captures & loot.</div>`;
    return;
  }
  box.innerHTML = list
    .map(
      (e) => `<div style="border-bottom:1px solid var(--border);padding:10px 0;">
      <b>${esc(e.title)}</b> <span class="badge info">${esc(e.kind)}</span>
      <span class="meta">${esc(e.created)}</span>
      <pre class="code-out" style="margin-top:8px;">${esc(e.content || "")}</pre>
    </div>`
    )
    .join("");
}

document.getElementById("btn-hashid")?.addEventListener("click", async () => {
  const sample = document.getElementById("hash-sample").value.trim();
  const r = await api("/api/tools/hashid", { method: "POST", body: JSON.stringify({ hash: sample }) });
  document.getElementById("hash-out").textContent = JSON.stringify(r, null, 2);
});

document.getElementById("btn-add-evidence")?.addEventListener("click", async () => {
  if (!requireEng()) return;
  const title = prompt("Titre de la preuve ?");
  if (!title) return;
  const content = prompt("Contenu / notes / commande ?") || "";
  const r = await api(`/api/engagements/${S.engagementId}/evidence`, {
    method: "POST",
    body: JSON.stringify({ title, content, kind: "note" }),
  });
  if (r.ok) {
    toast("Preuve enregistrée", "ok");
    loadEvidence();
  } else toast(r.message || "Erreur", "err");
});

document.querySelectorAll("[data-mod]").forEach((b) =>
  b.addEventListener("click", () => runModule(b.dataset.mod))
);
document.getElementById("btn-full-run").addEventListener("click", () => runModule("full"));

document.getElementById("btn-wizard")?.addEventListener("click", async () => {
  if (!requireEng()) return;
  const mission = document.getElementById("wiz-mission")?.value || "mixte";
  const target = document.getElementById("wiz-target")?.value?.trim();
  const profile = document.getElementById("scan-profile")?.value || "standard";
  const body = { mission, profile };
  if (target) {
    let kind = "host";
    if (target.startsWith("http")) kind = "url";
    else if (target.includes("/") && target.includes(".")) kind = "cidr";
    else if (target.split(".").length >= 2 && !/^\d/.test(target)) kind = "domain";
    body.targets = [{ value: target, kind }];
  }
  const r = await api(`/api/engagements/${S.engagementId}/wizard`, {
    method: "POST",
    body: JSON.stringify(body),
  });
  document.getElementById("wiz-out").textContent = JSON.stringify(r, null, 2);
  if (r.ok) {
    toast(`Wizard ${mission} appliqué`, "ok");
    refreshEng();
    loadChecklist();
  } else toast(r.message || "Erreur wizard", "err");
});

document.getElementById("btn-snap")?.addEventListener("click", async () => {
  if (!requireEng()) return;
  const label = prompt("Label snapshot (ex: baseline-retest)", "baseline") || "baseline";
  const r = await api(`/api/engagements/${S.engagementId}/snapshots`, {
    method: "POST",
    body: JSON.stringify({ label }),
  });
  document.getElementById("wiz-out").textContent = JSON.stringify(r, null, 2);
  toast(r.ok ? `Snapshot #${r.snapshot?.id}` : r.message || "Erreur", r.ok ? "ok" : "err");
});

document.getElementById("btn-delta")?.addEventListener("click", async () => {
  if (!requireEng()) return;
  const r = await api(`/api/engagements/${S.engagementId}/delta`);
  document.getElementById("wiz-out").textContent = JSON.stringify(r, null, 2);
  if (r.summary) toast(`Δ fixed ${r.summary.fixed} · open ${r.summary.still_open} · new ${r.summary.new}`, "ok");
  else toast(r.message || "Pas de snapshot", "warn");
});

document.getElementById("btn-backup")?.addEventListener("click", () => {
  if (!requireEng()) return;
  window.location = tokenUrl(`/api/engagements/${S.engagementId}/backup.zip`);
  toast("Export ZIP engagement", "ok");
});

document.getElementById("btn-ev-upload")?.addEventListener("click", async () => {
  if (!requireEng()) return;
  const file = document.getElementById("ev-image")?.files?.[0];
  if (!file) return toast("Choisis une image", "warn");
  const fd = new FormData();
  fd.append("file", file);
  fd.append("title", document.getElementById("ev-title")?.value || file.name);
  const fid = document.getElementById("ev-finding")?.value;
  if (fid) fd.append("finding_id", fid);
  const headers = {};
  if (window.HPT_TOKEN) headers["X-HPT-Token"] = window.HPT_TOKEN;
  const res = await fetch(`/api/engagements/${S.engagementId}/evidence/upload`, {
    method: "POST",
    headers,
    body: fd,
  });
  const r = await res.json();
  if (r.ok) {
    toast("Preuve image OK", "ok");
    loadEvidence();
  } else toast(r.message || "Upload échoué", "err");
});

document.getElementById("btn-import-nmap")?.addEventListener("click", async () => {
  if (!requireEng()) return;
  if (!S.engagement?.authorized) return toast("Autorise l'engagement d'abord", "warn");
  const xml = document.getElementById("nmap-xml")?.value || "";
  if (!xml.trim()) return toast("Colle un XML nmap", "warn");
  const r = await api(`/api/engagements/${S.engagementId}/import/nmap`, {
    method: "POST",
    body: JSON.stringify({ xml }),
  });
  if (r.ok || r.data) {
    toast(`Import OK — ${r.data?.count ?? r.count ?? "?"} hôte(s)`, "ok");
    loadResults();
    loadFindings();
  } else toast(r.message || r.error || "Erreur import", "err");
});

document.getElementById("btn-import-bh")?.addEventListener("click", async () => {
  if (!requireEng()) return;
  if (!S.engagement?.authorized) return toast("Autorise l'engagement d'abord", "warn");
  const raw = document.getElementById("bh-json")?.value || "";
  if (!raw.trim()) return toast("Colle un JSON BloodHound", "warn");
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (e) {
    return toast("JSON invalide: " + e.message, "err");
  }
  const r = await api(`/api/engagements/${S.engagementId}/import/bloodhound`, {
    method: "POST",
    body: JSON.stringify(parsed),
  });
  if (r.ok) {
    toast(`BloodHound: ${r.findings_added || 0} findings`, "ok");
    loadFindings();
    loadResults();
  } else toast(r.message || r.error || "Import BH échoué", "err");
});

document.getElementById("btn-coverage")?.addEventListener("click", async () => {
  if (!requireEng()) return;
  const r = await api(`/api/engagements/${S.engagementId}/coverage`);
  const el = document.getElementById("coverage-out");
  if (el) el.textContent = JSON.stringify(r, null, 2);
  if (r.grade) toast(`Couverture ${r.overall_score}% · grade ${r.grade}`, "ok");
});

document.getElementById("btn-seed-owasp")?.addEventListener("click", async () => {
  if (!requireEng()) return;
  if (!S.engagement?.authorized) return toast("Autorise l'engagement d'abord", "warn");
  const r = await api(`/api/engagements/${S.engagementId}/seed/manual-web`, {
    method: "POST",
    body: JSON.stringify({ target: opTarget() }),
  });
  if (r.ok) {
    toast(`${r.added} templates OWASP créés`, "ok");
    loadFindings();
  } else toast(r.message || "Erreur", "err");
});

document.getElementById("btn-retest-plan")?.addEventListener("click", async () => {
  if (!requireEng()) return;
  const r = await api(`/api/engagements/${S.engagementId}/retest-plan`);
  const el = document.getElementById("coverage-out");
  if (el) el.textContent = JSON.stringify(r, null, 2);
  toast(`Retest: ${r.total_open || 0} finding(s)`, "ok");
});

// Findings
S.findingsCache = [];
async function loadFindings() {
  if (!requireEng()) return;
  const d = await api(`/api/engagements/${S.engagementId}/findings`);
  const counts = d.by_severity || {};
  document.getElementById("sev-stats").innerHTML = ["critical", "high", "medium", "low", "info"]
    .map(
      (s) =>
        `<div class="stat-card" data-sev-filter="${s}" style="cursor:pointer"><div class="v">${counts[s] || 0}</div><div class="l">${s}</div></div>`
    )
    .join("");
  document.querySelectorAll("[data-sev-filter]").forEach((el) =>
    el.addEventListener("click", () => {
      const sel = document.getElementById("findings-filter-sev");
      if (sel) {
        sel.value = el.dataset.sevFilter;
        renderFindingsTable();
      }
    })
  );
  S.findingsCache = d.findings || [];
  // report preview stats
  const critHigh = (counts.critical || 0) + (counts.high || 0);
  const rpF = document.getElementById("rp-findings");
  if (rpF) {
    rpF.textContent = S.findingsCache.length;
    document.getElementById("rp-crit").textContent = critHigh;
  }
  renderFindingsTable();
}

function renderFindingsTable() {
  const box = document.getElementById("findings-box");
  if (!box) return;
  const sev = (document.getElementById("findings-filter-sev")?.value || "").toLowerCase();
  const q = (document.getElementById("findings-search")?.value || "").toLowerCase().trim();
  let list = S.findingsCache || [];
  if (sev) {
    list = list.filter((f) => {
      const s = (f.severity || "").toLowerCase();
      const map = { critique: "critical", haute: "high", moyenne: "medium", faible: "low" };
      return s === sev || map[s] === sev;
    });
  }
  if (q) {
    list = list.filter((f) =>
      `${f.title || ""} ${f.target || ""} ${f.description || ""} ${f.phase || ""}`
        .toLowerCase()
        .includes(q)
    );
  }
  if (!list.length) {
    box.innerHTML = `<div class="empty-state"><div class="icon">◌</div>${
      (S.findingsCache || []).length ? "Aucun finding pour ce filtre." : "Aucun finding — lance des modules."
    }</div>`;
    return;
  }
  box.innerHTML = `<table><thead><tr><th>Sev</th><th>Titre</th><th>Cible</th><th>Phase</th><th>Description</th></tr></thead><tbody>
    ${list
      .map(
        (f) => `<tr>
      <td><span class="badge ${esc(f.severity)}">${esc(f.severity)}</span></td>
      <td><b>${esc(f.title)}</b></td>
      <td>${esc(f.target || "—")}</td>
      <td>${esc(f.phase || "—")}</td>
      <td>${esc((f.description || "").slice(0, 180))}</td>
    </tr>`
      )
      .join("")}
  </tbody></table>
  <p class="meta" style="margin-top:8px;">${list.length} finding(s) affiché(s)</p>`;
}
document.getElementById("findings-filter-sev")?.addEventListener("change", renderFindingsTable);
document.getElementById("findings-search")?.addEventListener("input", () => {
  clearTimeout(window._findTimer);
  window._findTimer = setTimeout(renderFindingsTable, 180);
});

document.getElementById("btn-add-finding").addEventListener("click", () => {
  if (!requireEng()) return;
  document.getElementById("modal-finding").classList.remove("hidden");
});
document.getElementById("f-cancel").addEventListener("click", () => {
  document.getElementById("modal-finding").classList.add("hidden");
});
document.getElementById("f-save").addEventListener("click", async () => {
  const title = document.getElementById("f-title").value.trim();
  if (!title) return;
  const r = await api(`/api/engagements/${S.engagementId}/findings`, {
    method: "POST",
    body: JSON.stringify({
      title,
      severity: document.getElementById("f-sev").value,
      target: document.getElementById("f-target").value.trim(),
      description: document.getElementById("f-desc").value.trim(),
      remediation: document.getElementById("f-rem").value.trim(),
      phase: "manual",
    }),
  });
  document.getElementById("modal-finding").classList.add("hidden");
  if (r.ok) {
    toast("Finding ajouté", "ok");
    loadFindings();
  } else toast(r.message || "Erreur", "err");
});

// Checklist
async function loadChecklist() {
  if (!requireEng()) return;
  const d = await api(`/api/engagements/${S.engagementId}/checklist`);
  const pct = d.progress?.pct || 0;
  document.getElementById("check-bar").style.width = pct + "%";
  document.getElementById("check-label").textContent = `${pct}% · ${d.progress?.done || 0}/${
    d.progress?.total || 0
  }`;
  const byPhase = {};
  for (const i of d.items || []) {
    (byPhase[i.phase] = byPhase[i.phase] || []).push(i);
  }
  const box = document.getElementById("check-list");
  box.innerHTML = Object.keys(byPhase)
    .map((phase) => {
      return `<div class="check-phase">${esc(phase)}</div>${byPhase[phase]
        .map(
          (i) => `
        <div class="check-item">
          <input type="checkbox" data-key="${esc(i.item_key)}" ${i.done ? "checked" : ""}>
          <div><b>${esc(i.label)}</b></div>
        </div>`
        )
        .join("")}`;
    })
    .join("");
  box.querySelectorAll("input[data-key]").forEach((cb) =>
    cb.addEventListener("change", async () => {
      await api(`/api/engagements/${S.engagementId}/checklist`, {
        method: "POST",
        body: JSON.stringify({ item_key: cb.dataset.key, done: cb.checked }),
      });
      loadChecklist();
      refreshEng();
    })
  );
}

// Results
async function loadResults() {
  if (!requireEng()) return;
  const d = await api(`/api/engagements/${S.engagementId}/results`);
  const box = document.getElementById("results-box");
  const list = d.results || [];
  if (!list.length) {
    box.innerHTML = `<div class="panel empty-state"><div class="icon">◌</div>Aucun résultat.</div>`;
    return;
  }
  box.innerHTML = list
    .map(
      (r) => `
    <div class="panel">
      <h2>${esc(r.module)} · ${esc(r.target || "—")} · ${esc(r.created)}</h2>
      <pre class="code-out">${esc(JSON.stringify(r.payload, null, 2).slice(0, 8000))}</pre>
    </div>`
    )
    .join("");
}
document.getElementById("btn-refresh-results").addEventListener("click", loadResults);

// Report
function reportQuery() {
  const theme = document.getElementById("rep-theme")?.value || "cabinet";
  const qs = new URLSearchParams();
  qs.set("theme", theme);
  const company = document.getElementById("rep-company")?.value?.trim();
  if (company) qs.set("company", company);
  const cl = document.getElementById("rep-classif")?.value?.trim();
  if (cl) qs.set("classification", cl);
  const dv = document.getElementById("rep-docver")?.value?.trim();
  if (dv) qs.set("doc_version", dv);
  const sigs = document.getElementById("rep-sigs")?.checked;
  qs.set("include_signatures", sigs ? "1" : "0");
  return qs.toString();
}

async function loadReportSettings() {
  if (!S.engagementId) return;
  try {
    const r = await api(`/api/engagements/${S.engagementId}/report/settings`);
    const s = r.settings || {};
    if (document.getElementById("rep-theme") && s.theme) document.getElementById("rep-theme").value = s.theme;
    if (document.getElementById("rep-company") && s.company) document.getElementById("rep-company").value = s.company;
    if (document.getElementById("rep-classif") && s.classification) document.getElementById("rep-classif").value = s.classification;
    if (document.getElementById("rep-docver") && s.doc_version) document.getElementById("rep-docver").value = s.doc_version;
    if (document.getElementById("rep-sigs")) document.getElementById("rep-sigs").checked = s.include_signatures !== false;
    if (document.getElementById("rep-logo-status")) {
      document.getElementById("rep-logo-status").textContent = s.has_logo ? "Logo client configuré ✓" : "Pas de logo";
    }
    if (document.getElementById("rep-sigs-json") && s.signatures?.length) {
      document.getElementById("rep-sigs-json").value = JSON.stringify(s.signatures, null, 2);
    }
  } catch (_) {}
}

document.getElementById("btn-rep-save")?.addEventListener("click", async () => {
  if (!requireEng()) return;
  let signatures = undefined;
  const raw = document.getElementById("rep-sigs-json")?.value?.trim();
  if (raw) {
    try {
      signatures = JSON.parse(raw);
    } catch (e) {
      return toast("JSON signataires invalide", "err");
    }
  }
  const body = {
    theme: document.getElementById("rep-theme")?.value || "cabinet",
    company: document.getElementById("rep-company")?.value?.trim() || "NACF · HARMATTAN-PT",
    classification: document.getElementById("rep-classif")?.value?.trim() || "TLP:AMBER — Confidentiel client",
    doc_version: document.getElementById("rep-docver")?.value?.trim() || "1.0",
    include_signatures: !!document.getElementById("rep-sigs")?.checked,
  };
  if (signatures) body.signatures = signatures;
  const r = await api(`/api/engagements/${S.engagementId}/report/settings`, {
    method: "POST",
    body: JSON.stringify(body),
  });
  if (r.ok !== false) {
    toast("Branding rapport enregistré", "ok");
    loadReportSettings();
  } else toast(r.message || "Erreur", "err");
});

document.getElementById("btn-rep-clear-logo")?.addEventListener("click", async () => {
  if (!requireEng()) return;
  const r = await api(`/api/engagements/${S.engagementId}/report/settings`, {
    method: "POST",
    body: JSON.stringify({ clear_logo: true }),
  });
  if (r.ok !== false) {
    toast("Logo retiré", "ok");
    loadReportSettings();
  }
});

document.getElementById("rep-logo-file")?.addEventListener("change", async (ev) => {
  if (!requireEng()) return;
  const file = ev.target.files?.[0];
  if (!file) return;
  if (file.size > 1_500_000) return toast("Logo max 1.5 Mo", "err");
  const fd = new FormData();
  fd.append("logo", file);
  const headers = {};
  if (window.HPT_TOKEN) headers["X-HPT-Token"] = window.HPT_TOKEN;
  const res = await fetch(`/api/engagements/${S.engagementId}/report/logo`, {
    method: "POST",
    headers,
    body: fd,
  });
  const r = await res.json();
  if (r.ok) {
    toast("Logo client enregistré", "ok");
    loadReportSettings();
  } else toast(r.message || "Upload logo échoué", "err");
});

// load branding when opening report view
const _showViewOrig = typeof showView === "function" ? showView : null;
document.querySelectorAll(".nav-item").forEach((item) => {
  item.addEventListener("click", () => {
    if (item.dataset.view === "report") setTimeout(loadReportSettings, 50);
  });
});

document.getElementById("btn-rep-html").addEventListener("click", () => {
  if (!requireEng()) return;
  window.open(tokenUrl(`/api/engagements/${S.engagementId}/report.html?${reportQuery()}`), "_blank");
  toast("Rapport HTML cabinet", "ok");
});
document.getElementById("btn-rep-pdf")?.addEventListener("click", () => {
  if (!requireEng()) return;
  window.location = tokenUrl(`/api/engagements/${S.engagementId}/report.pdf?${reportQuery()}`);
  toast("Rapport PDF cabinet", "ok");
});
document.getElementById("btn-rep-docx")?.addEventListener("click", () => {
  if (!requireEng()) return;
  window.location = tokenUrl(`/api/engagements/${S.engagementId}/report.docx?${reportQuery()}`);
  toast("Rapport Word DOCX", "ok");
});
document.getElementById("btn-rep-json").addEventListener("click", () => {
  if (!requireEng()) return;
  window.location = tokenUrl(`/api/engagements/${S.engagementId}/report.json?${reportQuery()}`);
});

// Init
systemCheck();
loadEngagements();
log(`HARMATTAN-PT v${window.HPT_VERSION || "1"} prêt — autorisation obligatoire.`);
toast("HARMATTAN-PT prêt", "ok");
