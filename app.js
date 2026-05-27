/* ── app.js — Segurança de Redes ── */

/* ─── COUNTER ANIMATION ─────────────────────────── */
function animateCounters() {
  document.querySelectorAll('.metric-num').forEach(el => {
    const target = parseInt(el.dataset.target);
    let current = 0;
    const step = Math.max(1, Math.floor(target / 60));
    const timer = setInterval(() => {
      current = Math.min(current + step, target);
      el.textContent = current;
      if (current >= target) clearInterval(timer);
    }, 20);
  });
}

const observer = new IntersectionObserver(entries => {
  entries.forEach(e => { if (e.isIntersecting) { animateCounters(); observer.disconnect(); } });
}, { threshold: 0.5 });
const metricsSection = document.querySelector('.metrics');
if (metricsSection) observer.observe(metricsSection);

/* ─── TOOL MODAL ─────────────────────────────────── */
function openTool(id) {
  const data = toolData[id];
  if (!data) return;

  const colorMap = { fw: '--fw', acl: '--acl', nat: '--nat', ids: '--ids' };
  const cssVar = colorMap[id];

  let html = `<h2 class="modal-title" style="color: var(${cssVar})">${data.title}</h2>`;
  data.sections.forEach(s => {
    html += `
      <div class="modal-section">
        <div class="modal-section-label">${s.label}</div>
        <div class="modal-section-text">${s.text}</div>
      </div>`;
  });

  document.getElementById('modalContent').innerHTML = html;
  document.getElementById('toolModal').classList.remove('hidden');
  document.body.style.overflow = 'hidden';
}

function closeTool() {
  document.getElementById('toolModal').classList.add('hidden');
  document.body.style.overflow = '';
}

document.getElementById('toolModal').addEventListener('click', function(e) {
  if (e.target === this) closeTool();
});
document.addEventListener('keydown', e => { if (e.key === 'Escape') closeTool(); });

/* ─── ACL BUILDER ─────────────────────────────────── */
let ruleCount = 0;

function addRule() {
  const action = document.getElementById('aclAction').value;
  const proto  = document.getElementById('aclProto').value;
  const src    = document.getElementById('aclSrc').value.trim() || 'any';
  const wild   = document.getElementById('aclWild').value.trim();
  const dst    = document.getElementById('aclDst').value;
  const port   = document.getElementById('aclPort').value;

  ruleCount++;
  const portStr = port ? ` ${port}` : '';
  const wildStr = (src !== 'any' && wild) ? ` ${wild}` : '';
  const line = `access-list 100 ${action} ${proto} ${src}${wildStr} ${dst}${portStr}`;

  const div = document.createElement('div');
  div.className = `acl-line ${action === 'permit' ? 'permit-line' : 'deny-line'}`;
  div.textContent = line;

  const implicit = document.querySelector('.deny-implicit');
  const container = document.getElementById('aclLines');
  container.insertBefore(div, implicit);
}

function clearRules() {
  const lines = document.querySelectorAll('.acl-line:not(.deny-implicit)');
  lines.forEach(l => l.remove());
  ruleCount = 0;
}

/* ─── NAT ANIMATION ──────────────────────────────── */
let natEntryCount = 1;
let animating = false;

function animateNAT() {
  if (animating) return;
  animating = true;
  const pkt = document.getElementById('pkt');
  const box = document.querySelector('.packet-anim');
  const boxWidth = box ? box.offsetWidth : 60;

  pkt.style.left = '0';
  pkt.style.color = 'var(--green)';

  setTimeout(() => {
    pkt.style.left = boxWidth + 'px';
    pkt.style.color = 'var(--amber)';
    setTimeout(() => {
      pkt.style.left = '0';
      pkt.style.color = 'var(--green)';
      setTimeout(() => { animating = false; }, 800);
    }, 1600);
  }, 100);
}

function addNATEntry() {
  natEntryCount++;
  const lastOctet = 10 + natEntryCount;
  const port = 1024 + natEntryCount;
  const extPort = 1024 + natEntryCount;
  const row = document.createElement('tr');
  row.className = 'new-entry';
  row.innerHTML = `<td>192.168.1.${lastOctet}:${port}</td><td>200.100.50.1:${extPort}</td>`;
  document.getElementById('natTableBody').appendChild(row);
  setTimeout(() => row.classList.remove('new-entry'), 1000);
}

/* ─── IDS/IPS SIMULATOR ──────────────────────────── */
const attacks = {
  portscan: {
    label: 'Port Scan detectado',
    events: [
      { t: 0,    type: 'info',    msg: 'Iniciando varredura SYN na sub-rede 192.168.1.0/24...' },
      { t: 400,  type: 'info',    msg: 'Sonda em porta 22 (SSH) — 192.168.99.5' },
      { t: 800,  type: 'info',    msg: 'Sonda em porta 80 (HTTP) — 192.168.99.5' },
      { t: 1200, type: 'info',    msg: 'Sonda em porta 443, 3389, 8080, 21...' },
      { t: 1600, type: 'alert',   msg: '[ALERTA] Padrão de port scan detectado (assinatura #1042)' },
      { t: 2000, type: 'blocked', msg: '[BLOQUEADO] IP 192.168.99.5 adicionado à blacklist' },
      { t: 2400, type: 'ok',      msg: '[OK] Ameaça neutralizada' },
    ]
  },
  ddos: {
    label: 'DDoS',
    events: [
      { t: 0,    type: 'info',    msg: 'Pico de tráfego detectado — 12.400 pps na interface eth0' },
      { t: 400,  type: 'alert',   msg: '[ALERTA] Volume anômalo: 8x acima da baseline' },
      { t: 800,  type: 'alert',   msg: '[ALERTA] SYN flood em progresso — 9.200 half-open connections' },
      { t: 1200, type: 'alert',   msg: '[ALERTA] Fontes distribuídas: 47 IPs distintos' },
      { t: 1600, type: 'blocked', msg: '[BLOQUEADO] Rate limiting aplicado — 500 pps por IP externo' },
      { t: 2000, type: 'blocked', msg: '[BLOQUEADO] SYN cookies ativados no roteador borda' },
      { t: 2400, type: 'ok',      msg: '[MITIGADO] Tráfego normalizado em 84%' },
    ]
  },
  sqli: {
    label: 'SQL Injection',
    events: [
      { t: 0,    type: 'info',    msg: 'Requisição POST /login — 203.45.12.88' },
      { t: 400,  type: 'info',    msg: 'Payload: username=admin\'-- &password=...' },
      { t: 800,  type: 'alert',   msg: '[ALERTA] Assinatura SQL Injection #2311 detectada' },
      { t: 1200, type: 'alert',   msg: '[ALERTA] Tentativa de bypass de autenticação via comentário SQL' },
      { t: 1600, type: 'blocked', msg: '[BLOQUEADO] Requisição descartada pelo WAF/IPS' },
      { t: 2000, type: 'blocked', msg: '[BLOQUEADO] IP 203.45.12.88 bloqueado por 3600s' },
      { t: 2400, type: 'ok',      msg: '[OK] Aplicação protegida. Alerta enviado ao SIEM.' },
    ]
  },
  brute: {
    label: 'Brute Force SSH',
    events: [
      { t: 0,    type: 'info',    msg: 'Tentativa de login SSH — 172.16.8.200 → 10.0.0.5:22' },
      { t: 400,  type: 'info',    msg: 'Falha #1 — credenciais inválidas' },
      { t: 700,  type: 'info',    msg: 'Falha #2 — credenciais inválidas' },
      { t: 1000, type: 'info',    msg: 'Falha #3 — credenciais inválidas' },
      { t: 1300, type: 'alert',   msg: '[ALERTA] 3+ falhas em <5s — padrão de brute force (#0801)' },
      { t: 1700, type: 'blocked', msg: '[BLOQUEADO] ACL dinâmica aplicada: deny tcp 172.16.8.200 any eq 22' },
      { t: 2100, type: 'ok',      msg: '[OK] Conta protegida. Administrador notificado.' },
    ]
  }
};

function simulate(type) {
  const atk = attacks[type];
  if (!atk) return;

  const isIPS = document.getElementById('ipsMode').checked;
  const log = document.getElementById('simLog');
  const mode = isIPS ? 'IPS' : 'IDS';

  log.innerHTML = `
    <div class="log-header">
      <span class="log-dot ${isIPS ? 'red' : 'amber'}"></span>
      ${mode} — Simulando: ${atk.label}
    </div>`;

  atk.events.forEach(ev => {
    setTimeout(() => {
      let type = ev.type;
      let msg = ev.msg;

      if (!isIPS && (ev.type === 'blocked')) {
        type = 'alert';
        msg = msg.replace('[BLOQUEADO]', '[DETECTADO — sem ação]').replace('[MITIGADO]', '[DETECTADO]');
      }

      const entry = document.createElement('div');
      entry.className = `log-entry ${type}`;
      const ts = new Date().toTimeString().split(' ')[0];
      entry.innerHTML = `<span class="log-ts">${ts}</span>${msg}`;
      log.appendChild(entry);
      log.scrollTop = log.scrollHeight;
    }, ev.t);
  });
}

document.getElementById('ipsMode').addEventListener('change', function() {
  document.getElementById('modeLabel').textContent = this.checked
    ? 'IPS (bloquear)'
    : 'IDS (detectar)';
});

/* ─── BOAS PRÁTICAS TOGGLE ───────────────────────── */
function toggleCheck(el) {
  el.classList.toggle('done');
}

/* ─── SMOOTH SCROLL ──────────────────────────────── */
document.querySelectorAll('a[href^="#"]').forEach(a => {
  a.addEventListener('click', e => {
    e.preventDefault();
    const target = document.querySelector(a.getAttribute('href'));
    if (target) target.scrollIntoView({ behavior: 'smooth', block: 'start' });
  });
});
