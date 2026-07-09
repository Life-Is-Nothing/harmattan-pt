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
  document.getElementById("st-nmap").classList.toggle("ok", !!d.tools?.nmap);
  document.getElementById("st-nmap").classList.toggle("bad", !d.tools?.nmap);
  document.getElementById("st-auth").classList.toggle("ok", !!d.auth_enabled);
  document.getElementById("legal-text").textContent = window.HPT_LEGAL || d.legal_ack || "";
  const sel = document.getElementById("nmap-profile");
  const profiles = (await api("/api/nmap-profiles")).profiles || [];
  sel.innerHTML = profiles
    .map((p) => `<option value="${esc(p.id)}">${esc(p.label)} · ${esc(p.eta || "")}</option>`)
    .join("");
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
  if (mod === "web") body.url = target.startsWith("http") ? target : target ? `https://${target}` : "";
  if (mod === "discover") body.cidr = target;
  if (mod === "exploit-search") {
    body.query = document.getElementById("exploit-query")?.value.trim() || target;
    if (!body.query) return toast("Requête exploit requise", "warn");
  }
  if (mod === "full") {
    body.nmap_profile = document.getElementById("nmap-profile").value || "service";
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
  box.innerHTML = `
    <h2>Frameworks</h2>
    <p class="meta">${esc((m.frameworks || []).join(" · "))}</p>
    <h2 style="margin-top:16px;">Phases PTES</h2>
    ${(m.phases || []).map((p) => `<div class="check-phase">${esc(p.name)}</div><ul class="rec-list">${(p.tasks || []).map((t) => `<li>${esc(t)}</li>`).join("")}</ul>`).join("")}
    <h2 style="margin-top:16px;">OWASP Top 10</h2>
    <ul class="rec-list">${(m.owasp_top10 || []).map((t) => `<li>${esc(t)}</li>`).join("")}</ul>
    <h2 style="margin-top:16px;">Kill Chain</h2>
    <ul class="rec-list">${(kc.stages || []).map((s) => `<li><b>${esc(s.name)}</b> — ${esc(s.pt)}</li>`).join("")}</ul>
    <h2 style="margin-top:16px;">Active Directory abuse paths</h2>
    ${(ad.phases || []).map((p) => `<div class="check-phase">${esc(p.title)}</div><ul class="rec-list">${(p.items || []).map((i) => `<li>${esc(i)}</li>`).join("")}</ul>`).join("")}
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

// Findings
async function loadFindings() {
  if (!requireEng()) return;
  const d = await api(`/api/engagements/${S.engagementId}/findings`);
  const counts = d.by_severity || {};
  document.getElementById("sev-stats").innerHTML = ["critical", "high", "medium", "low", "info"]
    .map(
      (s) =>
        `<div class="stat-card"><div class="v">${counts[s] || 0}</div><div class="l">${s}</div></div>`
    )
    .join("");
  const box = document.getElementById("findings-box");
  const list = d.findings || [];
  if (!list.length) {
    box.innerHTML = `<div class="empty-state"><div class="icon">◌</div>Aucun finding — lance des modules.</div>`;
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
  </tbody></table>`;
}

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
document.getElementById("btn-rep-html").addEventListener("click", () => {
  if (!requireEng()) return;
  window.location = tokenUrl(`/api/engagements/${S.engagementId}/report.html`);
  toast("Rapport HTML pro", "ok");
});
document.getElementById("btn-rep-pdf")?.addEventListener("click", () => {
  if (!requireEng()) return;
  window.location = tokenUrl(`/api/engagements/${S.engagementId}/report.pdf`);
  toast("Rapport PDF pro", "ok");
});
document.getElementById("btn-rep-docx")?.addEventListener("click", () => {
  if (!requireEng()) return;
  window.location = tokenUrl(`/api/engagements/${S.engagementId}/report.docx`);
  toast("Rapport Word DOCX", "ok");
});
document.getElementById("btn-rep-json").addEventListener("click", () => {
  if (!requireEng()) return;
  window.location = tokenUrl(`/api/engagements/${S.engagementId}/report.json`);
});

// Init
systemCheck();
loadEngagements();
log(`HARMATTAN-PT v${window.HPT_VERSION || "1"} prêt — autorisation obligatoire.`);
toast("HARMATTAN-PT prêt", "ok");
