// ByteScan GUI: conversa com o servidor local por Server-Sent Events (SSE).
// Regra de ouro: tudo que vem do ALVO (banner, versão, certificado) é
// colocado na página com textContent, NUNCA innerHTML, para que um servidor
// malicioso não consiga injetar HTML/JavaScript aqui (XSS).
"use strict";

const $ = (id) => document.getElementById(id);
const token = new URLSearchParams(location.search).get("token") || "";
const STATE_ORDER = { open: 0, closed: 1, filtered: 2 };

let source = null;      // a conexão SSE ativa
let lastReport = null;  // para o botão de exportar JSON
let state = null;

function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined && text !== null) e.textContent = text;
  return e;
}

function setStatus(msg, isError = false) {
  $("status").textContent = msg;
  $("status").classList.toggle("error", isError);
}

function resetView(hosts, total, version) {
  state = { total, done: 0, counts: { open: 0, closed: 0, filtered: 0 }, rows: {}, hosts: {}, version };
  $("results").replaceChildren();
  for (const h of hosts) {
    const node = $("host-tpl").content.firstElementChild.cloneNode(true);
    node.querySelector(".host-name").textContent = h;
    $("results").append(node);
    state.hosts[h] = node;
  }
  updateCounters();
}

function updateCounters() {
  const c = state.counts;
  $("n-open").textContent = `${c.open} abertas`;
  $("n-closed").textContent = `${c.closed} fechadas`;
  $("n-filtered").textContent = `${c.filtered} filtradas`;
  $("bar").style.width = state.total ? `${(100 * state.done) / state.total}%` : "0";
}

function serviceCell(r) {
  const td = el("td", "mono");
  const guess = state.version && r.state === "open" && r.method === "port";
  td.append(el("span", guess ? "guess" : "", guess ? `${r.service}?` : r.service));
  return td;
}

function bannerCell(r) {
  const td = el("td");
  if (r.banner) td.append(el("div", "banner", r.banner));
  if (r.tls) {
    const t = r.tls;
    const parts = [t.version, t.subject && `CN=${t.subject}`, t.not_after && `até ${t.not_after.slice(0, 10)}`]
      .filter(Boolean);
    for (const w of r.tls_warnings) parts.push(`⚠ ${w}`);
    td.append(el("div", r.tls_warnings.length ? "tls bad" : "tls", `🔒 ${parts.join(" · ")}`));
  }
  return td;
}

function addResult(r) {
  state.done += 1;
  state.counts[r.state] += 1;
  updateCounters();
  if (r.state !== "open" && !$("all").checked) return;

  const tr = el("tr");
  tr.dataset.port = r.port;
  tr.dataset.state = r.state;
  tr.append(
    el("td", "port mono", `${r.port}/tcp`),
    el("td", `state s-${r.state}`, r.state),
    serviceCell(r),
    el("td", "mono", r.version || ""),
    bannerCell(r),
    el("td", "explain", r.explain || ""),
  );

  // insere na posição certa: abertas primeiro, depois por número da porta
  const host = state.hosts[r.host];
  const tbody = host.querySelector("tbody");
  const key = (row) => [STATE_ORDER[row.dataset.state], Number(row.dataset.port)];
  const mine = key(tr);
  const after = [...tbody.children].find((row) => {
    const k = key(row);
    return k[0] > mine[0] || (k[0] === mine[0] && k[1] > mine[1]);
  });
  tbody.insertBefore(tr, after || null);
  host.querySelector(".empty").hidden = true;
  const opens = tbody.querySelectorAll('tr[data-state="open"]').length;
  host.querySelector(".host-count").textContent = `${opens} aberta(s)`;
}

function running(on) {
  $("start").disabled = on;
  $("stop").disabled = !on;
  $("export").disabled = on || !lastReport;
}

function stop(msg) {
  if (source) source.close();
  source = null;
  running(false);
  if (msg) setStatus(msg);
}

async function start(ev) {
  ev.preventDefault();
  stop();
  lastReport = null;
  state = null;
  const params = new URLSearchParams({
    token,
    targets: $("targets").value,
    ports: $("ports").value,
    concurrency: $("concurrency").value,
    timeout: $("timeout").value,
    sv: $("sv").checked ? "1" : "0",
  });
  const url = `/api/scan?${params}`;

  // Primeiro uma checagem rápida: erros de validação voltam como JSON (400).
  setStatus("Preparando...");
  running(true);
  source = new EventSource(url);

  source.addEventListener("start", (e) => {
    const d = JSON.parse(e.data);
    resetView(d.hosts, d.total, d.version);
    setStatus(`Escaneando ${d.hosts.length} host(s) × ${d.ports} porta(s)${d.version ? " com -sV" : ""}...`);
  });
  source.addEventListener("result", (e) => addResult(JSON.parse(e.data)));
  source.addEventListener("done", (e) => {
    lastReport = JSON.parse(e.data);
    const open = lastReport.results.filter((r) => r.state === "open").length;
    stop(`Pronto: ${open} porta(s) aberta(s) em ${lastReport.duration_s.toFixed(2)} s.`);
  });
  source.onerror = async () => {
    if (!source) return;          // já terminou normalmente
    const wasStarted = state && state.done > 0;
    stop();
    if (wasStarted) { setStatus("Conexão com o servidor encerrada.", true); return; }
    // Não chegou nem o "start": provavelmente erro de validação. Busca a mensagem.
    try {
      const resp = await fetch(url, { headers: { Accept: "application/json" } });
      const body = await resp.json();
      setStatus(`Erro: ${body.error || resp.status}`, true);
    } catch {
      setStatus("Erro: o servidor do ByteScan não respondeu. O terminal ainda está aberto?", true);
    }
  };
}

function exportJson() {
  if (!lastReport) return;
  const blob = new Blob([JSON.stringify(lastReport, null, 2)], { type: "application/json" });
  const a = el("a");
  a.href = URL.createObjectURL(blob);
  a.download = `bytescan-${lastReport.started_at.replace(/[:+]/g, "-")}.json`;
  a.click();
  URL.revokeObjectURL(a.href);
}

$("form").addEventListener("submit", start);
$("stop").addEventListener("click", () => stop("Scan interrompido."));
$("export").addEventListener("click", exportJson);
$("explain").addEventListener("change", (e) => document.body.classList.toggle("no-explain", !e.target.checked));
