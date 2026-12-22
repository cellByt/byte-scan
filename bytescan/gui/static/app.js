// ByteScan GUI: conversa com o servidor local por Server-Sent Events (SSE).
// Regra de ouro: tudo que vem do ALVO (banner, versão, certificado) entra na
// página com textContent, NUNCA innerHTML, para que um servidor malicioso não
// consiga injetar HTML/JavaScript aqui (XSS).
"use strict";

const $ = (id) => document.getElementById(id);
const token = new URLSearchParams(location.search).get("token") || "";
const STATE_ORDER = { open: 0, filtered: 1, closed: 2 };
const PRIORITY = { pending: 0, closed: 1, filtered: 2, open: 3 };
const COLORS = {
  pending: "#37434d", closed: "#7a858d", filtered: "#e3900b", open: "#2fa35b",
};
const reducedMotion = matchMedia("(prefers-reduced-motion: reduce)").matches;

let source = null;      // a conexão SSE ativa
let lastReport = null;  // para o botão de baixar JSON
let run = null;         // estado do scan atual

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

// --- o comando equivalente no terminal (para aprender a CLI) -------------------

function cliCommand() {
  const parts = ["bytescan", ...($("targets").value.trim().split(/[\s,]+/).filter(Boolean))];
  const mode = $("discovery").value;
  if (mode === "only") return [...parts, "-sn", ...speedFlags()].join(" ");
  if (mode === "off") parts.push("-Pn");
  if ($("ports").value.trim()) parts.push("-p", $("ports").value.trim());
  if ($("sv").checked) parts.push("-sV");
  if ($("explain").checked) parts.push("--explain");
  if ($("all").checked) parts.push("--all");
  return [...parts, ...speedFlags()].join(" ");
}

function speedFlags() {
  const flags = [];
  if ($("concurrency").value !== "300") flags.push("-c", $("concurrency").value);
  if ($("timeout").value !== "1.0" && $("timeout").value !== "1") flags.push("-t", $("timeout").value);
  return flags;
}

function updateCli() {
  $("cli-preview").textContent = cliCommand();
}

// --- o painel de LEDs ---------------------------------------------------------

// Cada host ganha um "painel de switch": um quadrado por porta. Com muitas
// portas (ex.: todas as 65535), cada quadrado representa um grupo de portas
// e mostra o estado mais interessante do grupo (aberta > filtrada > fechada).
class PortPanel {
  constructor(canvas, ports) {
    this.canvas = canvas;
    this.ports = ports;
    this.cells = ports.length <= 1024 ? ports.length : 512;
    this.bin = Math.ceil(ports.length / this.cells);
    this.cells = Math.ceil(ports.length / this.bin);
    this.state = new Array(this.cells).fill("pending");
    this.counts = Array.from({ length: this.cells }, () => ({ open: 0, filtered: 0, closed: 0 }));
    this.index = new Map(ports.map((p, i) => [p, Math.floor(i / this.bin)]));
    this.layout();
    new ResizeObserver(() => { this.layout(); this.draw(); }).observe(canvas);
    canvas.addEventListener("mousemove", (e) => this.hover(e));
    this.draw();
  }

  layout() {
    const width = this.canvas.clientWidth || 600;
    this.size = this.cells > 300 ? 10 : 14;
    this.gap = this.cells > 300 ? 3 : 5;
    const step = this.size + this.gap;
    this.cols = Math.max(1, Math.floor((width + this.gap) / step));
    this.rows = Math.ceil(this.cells / this.cols);
    const dpr = window.devicePixelRatio || 1;
    const height = this.rows * step - this.gap;
    this.canvas.style.height = `${height}px`;
    this.canvas.width = Math.round(width * dpr);
    this.canvas.height = Math.round(height * dpr);
    this.ctx = this.canvas.getContext("2d");
    this.ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  }

  set(port, state) {
    const i = this.index.get(port);
    if (i === undefined) return;
    this.counts[i][state] += 1;
    if (PRIORITY[state] > PRIORITY[this.state[i]]) {
      this.state[i] = state;
      this.drawCell(i);
    }
  }

  drawCell(i) {
    const { ctx, size, gap } = this;
    const x = (i % this.cols) * (size + gap);
    const y = Math.floor(i / this.cols) * (size + gap);
    const s = this.state[i];
    ctx.clearRect(x - 1, y - 1, size + 2, size + 2);
    ctx.save();
    if (s === "open" && !reducedMotion) { ctx.shadowColor = "#5ee08e"; ctx.shadowBlur = 6; }
    ctx.fillStyle = COLORS[s];
    ctx.beginPath();
    ctx.roundRect(x, y, size, size, 2);
    ctx.fill();
    ctx.restore();
  }

  draw() {
    this.ctx.clearRect(0, 0, this.canvas.width, this.canvas.height);
    for (let i = 0; i < this.cells; i++) this.drawCell(i);
  }

  hover(e) {
    const r = this.canvas.getBoundingClientRect();
    const step = this.size + this.gap;
    const col = Math.floor((e.clientX - r.left) / step);
    const row = Math.floor((e.clientY - r.top) / step);
    const i = row * this.cols + col;
    if (col >= this.cols || i < 0 || i >= this.cells) { this.canvas.title = ""; return; }
    const first = this.ports[i * this.bin];
    const last = this.ports[Math.min(this.ports.length, (i + 1) * this.bin) - 1];
    if (this.bin === 1) {
      const names = { pending: "aguardando", open: "aberta", filtered: "filtrada", closed: "fechada" };
      this.canvas.title = `Porta ${first}: ${names[this.state[i]]}`;
    } else {
      const c = this.counts[i];
      this.canvas.title = `Portas ${first} a ${last}: ${c.open} aberta(s), ${c.filtered} filtrada(s), ${c.closed} fechada(s)`;
    }
  }
}

// Painel de exemplo no estado vazio: só desenho, sem animação.
function drawDemo() {
  const canvas = $("demo-panel");
  const ports = Array.from({ length: 60 }, (_, i) => i + 1);
  const panel = new PortPanel(canvas, ports);
  const pattern = { 3: "open", 9: "open", 22: "open", 14: "filtered", 15: "filtered", 41: "open" };
  for (const p of ports) panel.set(p, pattern[p] || (p > 50 ? "pending" : "closed"));
}

// --- descoberta: quem está ligado ---------------------------------------------

function showDiscovery(statuses) {
  const alive = statuses.filter((s) => s.alive);
  const silent = statuses.length - alive.length;
  $("discovery-count").textContent = `${alive.length} de ${statuses.length}`;
  $("alive-list").replaceChildren(...alive.map((s) => {
    const li = el("li");
    const latency = s.latency_ms === null ? "" : ` em ${s.latency_ms.toFixed(2).replace(".", ",")} ms`;
    li.append(el("strong", "", s.host), el("span", "", s.reason + latency));
    return li;
  }));
  const note = silent === 1 ? "1 endereço não respondeu" : `${silent} endereços não responderam`;
  $("silent-note").textContent = `${note}. Se você sabe que existe, escolha "Pular a descoberta".`;
  $("silent-note").hidden = silent === 0;
  $("discovery-card").hidden = false;
  $("empty-state").hidden = true;
}

// --- resultados ------------------------------------------------------------------

function resetView(hosts, portList, total, version) {
  run = { total, done: 0, counts: { open: 0, closed: 0, filtered: 0 }, hosts: {}, version };
  $("results").replaceChildren();
  $("empty-state").hidden = true;
  for (const h of hosts) {
    const node = $("host-tpl").content.firstElementChild.cloneNode(true);
    node.querySelector(".host-name").textContent = h;
    $("results").append(node);
    const canvas = node.querySelector("canvas");
    canvas.setAttribute("aria-label", `Painel de portas de ${h}`);
    run.hosts[h] = { node, panel: new PortPanel(canvas, portList), open: 0 };
  }
  updateTally();
}

function updateTally() {
  const c = run.counts;
  $("n-open").textContent = c.open;
  $("n-closed").textContent = c.closed;
  $("n-filtered").textContent = c.filtered;
  $("n-left").textContent = run.total - run.done;
}

function serviceCell(r) {
  const td = el("td", "service");
  const guess = run.version && r.state === "open" && r.method === "port";
  if (guess) {
    const span = el("span", "guess");
    const abbr = el("abbr", "", `${r.service}?`);
    abbr.title = "Palpite pelo número da porta: o serviço não se identificou.";
    span.append(abbr);
    td.append(span);
  } else {
    td.textContent = r.service;
  }
  return td;
}

function formatDate(iso) {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso.slice(0, 10) : d.toLocaleDateString("pt-BR");
}

function bannerCell(r) {
  const td = el("td", "banner-cell");
  if (r.banner) td.append(el("div", "banner", r.banner));
  if (r.tls) {
    const t = r.tls;
    const cert = el("div", "cert");
    if (t.version) cert.append(el("span", "", t.version));
    if (t.subject) {
      const cn = el("span", "", "emitido para ");
      cn.append(el("span", "cn", t.subject));
      cert.append(cn);
    }
    if (t.not_after) cert.append(el("span", "", `válido até ${formatDate(t.not_after)}`));
    for (const w of r.tls_warnings) cert.append(el("span", "warn", w));
    td.append(cert);
  }
  if (!td.childNodes.length) td.append(el("span", "guess", r.state === "open" ? "ficou em silêncio" : ""));
  return td;
}

function addResult(r) {
  run.done += 1;
  run.counts[r.state] += 1;
  updateTally();
  const host = run.hosts[r.host];
  if (!host) return;
  host.panel.set(r.port, r.state);
  if (r.state !== "open" && !$("all").checked) return;

  const tr = el("tr");
  tr.dataset.port = r.port;
  tr.dataset.state = r.state;
  if (r.state === "open") tr.className = "flash";
  const portCell = el("td", "port", r.port);
  portCell.title = r.state === "open" ? "aberta" : r.state === "closed" ? "fechada" : "filtrada";
  tr.append(
    portCell,
    serviceCell(r),
    el("td", "version", r.version || ""),
    bannerCell(r),
    el("td", "explain", r.explain || ""),
  );

  // insere na posição certa: abertas primeiro, depois por número da porta
  const tbody = host.node.querySelector("tbody");
  const key = (row) => [STATE_ORDER[row.dataset.state], Number(row.dataset.port)];
  const mine = key(tr);
  const after = [...tbody.children].find((row) => {
    const k = key(row);
    return k[0] > mine[0] || (k[0] === mine[0] && k[1] > mine[1]);
  });
  tbody.insertBefore(tr, after || null);
  host.node.querySelector(".host-empty").hidden = true;
  if (r.state === "open") host.open += 1;
  host.node.querySelector(".host-count").textContent =
    host.open === 1 ? "1 porta aberta" : `${host.open} portas abertas`;
}

// --- ciclo do scan ------------------------------------------------------------------

function running(on) {
  $("start").disabled = on;
  $("stop").disabled = !on;
  $("export").disabled = on || !lastReport;
  $("start").textContent = on ? "Escaneando..." : "Escanear";
}

function stop(msg) {
  if (source) source.close();
  source = null;
  running(false);
  if (msg) setStatus(msg);
}

function start(ev) {
  ev.preventDefault();
  stop();
  lastReport = null;
  run = null;
  $("discovery-card").hidden = true;
  $("results").replaceChildren();
  for (const id of ["n-open", "n-closed", "n-filtered", "n-left"]) $(id).textContent = 0;
  const targets = $("targets");
  if (!targets.value.trim()) {
    targets.setAttribute("aria-invalid", "true");
    targets.focus();
    setStatus("Digite pelo menos um alvo, por exemplo 127.0.0.1.", true);
    return;
  }
  targets.removeAttribute("aria-invalid");

  const params = new URLSearchParams({
    token,
    targets: targets.value,
    ports: $("ports").value,
    concurrency: $("concurrency").value,
    timeout: $("timeout").value,
    discovery: $("discovery").value,
    sv: $("sv").checked ? "1" : "0",
  });
  const url = `/api/scan?${params}`;

  setStatus("Preparando o scan...");
  running(true);
  source = new EventSource(url);

  source.addEventListener("discovering", (e) => {
    setStatus(`Procurando quem está ligado em ${JSON.parse(e.data).total} endereço(s)...`);
  });
  source.addEventListener("discovery", (e) => showDiscovery(JSON.parse(e.data).hosts));
  source.addEventListener("start", (e) => {
    const d = JSON.parse(e.data);
    if (!d.total) return;  // só descoberta, ou ninguém respondeu
    resetView(d.hosts, d.port_list, d.total, d.version);
    const hosts = d.hosts.length === 1 ? d.hosts[0] : `${d.hosts.length} hosts`;
    setStatus(`Escaneando ${hosts}, ${d.ports} porta(s)${d.version ? " com detecção de versão" : ""}.`);
  });
  source.addEventListener("result", (e) => addResult(JSON.parse(e.data)));
  source.addEventListener("done", (e) => {
    lastReport = JSON.parse(e.data);
    if (!lastReport.results.length) {
      const alive = lastReport.discovery.filter((s) => s.alive).length;
      stop(alive ? `Descoberta concluída: ${alive} de ${lastReport.discovery.length} ligado(s).`
        : "Ninguém respondeu à descoberta.");
      return;
    }
    const open = lastReport.results.filter((r) => r.state === "open").length;
    const word = open === 1 ? "1 porta aberta" : `${open} portas abertas`;
    stop(`Scan concluído: ${word} em ${lastReport.duration_s.toFixed(2).replace(".", ",")} s.`);
  });
  source.onerror = async () => {
    if (!source) return;          // já terminou normalmente
    const wasStarted = run && run.done > 0;
    stop();
    if (wasStarted) {
      setStatus("O servidor do ByteScan encerrou a conexão. Veja se o terminal ainda está aberto.", true);
      return;
    }
    // Não chegou nem o "start": provavelmente erro de validação. Busca a mensagem.
    try {
      const resp = await fetch(url, { headers: { Accept: "application/json" } });
      const body = await resp.json();
      const msg = body.error || `código ${resp.status}`;
      setStatus(`Não deu para escanear: ${msg}.`, true);
    } catch {
      setStatus("O servidor do ByteScan não respondeu. Rode bytescan --gui de novo no terminal.", true);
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

async function copyCli() {
  try {
    await navigator.clipboard.writeText(cliCommand());
    $("copy-cli").textContent = "Copiado";
  } catch {
    $("copy-cli").textContent = "Selecione e copie";
  }
  setTimeout(() => { $("copy-cli").textContent = "Copiar"; }, 1800);
}

$("form").addEventListener("submit", start);
$("form").addEventListener("input", updateCli);
$("stop").addEventListener("click", () => stop("Scan parado. O que já tinha chegado continua na tela."));
$("export").addEventListener("click", exportJson);
$("copy-cli").addEventListener("click", copyCli);
$("explain").addEventListener("change", (e) => document.body.classList.toggle("no-explain", !e.target.checked));
updateCli();
drawDemo();
