// WiFi Lens - servidor local sin dependencias.
// Lee la información WiFi de Windows con `netsh wlan` y la sirve a la interfaz web.
// Solo lectura: no se conecta a redes, no captura tráfico y no revela contraseñas.

const http = require('http');
const fs = require('fs');
const path = require('path');
const { exec, spawn } = require('child_process');
const devices = require('./devices');
const wlan = require('./wlan');
const hist = require('./history');
const { reviewRouter } = require('./router');
const speed = require('./speedtest');
const { detectTwins, trustAp } = require('./twins');

// Última revisión del router: sus hallazgos se suman a los de tu conexión para que
// Resumen, Router e informe muestren la MISMA puntuación y nivel de riesgo.
let lastRouter = null, routerRunning = null, lastNetSecurity = null;

// La tarjeta del router en Dispositivos muestra la misma evaluación que Resumen y Router
function patchGateway(data) {
  const gw = data.devices.find(d => d.isGateway);
  if (gw && lastNetSecurity) Object.assign(gw, lastNetSecurity);
  return data;
}

async function routerReview() {
  if (routerRunning) return routerRunning;
  routerRunning = (async () => {
    const [lan, ifc, bss] = await Promise.all([devices.localNetwork(), netsh('show interfaces').then(parseInterface), wlan.bssList()]);
    if (!lan.gateway) throw new Error('No se encontró el router (puerta de enlace).');
    const arp = await devices.arpTable(lan.myIp);
    const gatewayMac = arp.find(r => r.ip === lan.gateway)?.mac || '';
    // Redes del propio router: la conectada + las que comparten los primeros 4 bytes de MAC con el router o con el AP conectado
    const prefixes = [gatewayMac, ifc.bssid].filter(Boolean).map(m => m.slice(0, 11));
    const ssids = [...new Set([ifc.ssid, ...bss.filter(b => prefixes.includes(b.bssid.slice(0, 11))).map(b => b.ssid)].filter(Boolean))];
    const r = await reviewRouter({ gateway: lan.gateway, gatewayMac, vendor: gatewayMac ? devices.vendorOf(gatewayMac) : '', ssids, bss, worst, score });
    lastRouter = { at: Date.now(), findings: r.findings, networks: r.networks };
    // Misma lista de hallazgos que el Resumen
    const s = await scan({ noRouterKick: true });
    if (s.interface.connected) { r.findings = s.interface.findings; r.risk = s.interface.risk; r.score = s.interface.score; }
    return r;
  })();
  try { return await routerRunning; } finally { routerRunning = null; }
}

function mergeFindings(...lists) {
  const seen = new Set(), out = [];
  for (const f of lists.flat()) if (f && !seen.has(f.title)) { seen.add(f.title); out.push(f); }
  const order = { critical: 0, high: 1, medium: 2, low: 3, info: 4, good: 5 };
  return out.sort((a, b) => order[a.level] - order[b.level]);
}

// Hallazgos que salen de lo que anuncia cada punto de acceso (WPS, WPA mixto, WPA3)
function bssFindings(infos, auth) {
  const f = [];
  const wps = infos.find(i => i.wps);
  if (wps) f.push(wps.wps.locked
    ? { level: 'low', title: 'WPS activado (bloqueado)', detail: 'El router bloqueó WPS temporalmente, pero sigue activo. Desactívalo en el panel.' }
    : { level: 'high', title: 'WPS activado', detail: 'El PIN de WPS puede adivinarse por fuerza bruta y da acceso a la red aunque la contraseña sea fuerte. Desactívalo en el router.' });
  if (infos.some(i => i.wpa && i.rsn) && !/wpa3/i.test(auth))
    f.push({ level: 'medium', title: 'Modo mixto WPA/WPA2', detail: 'El router también acepta WPA (primera generación, con TKIP) por compatibilidad. Cambia el modo de seguridad a "Solo WPA2-AES" o "WPA2/WPA3".' });
  if (infos.some(i => i.rsn?.akm.some(a => /SAE/.test(a))) && !/wpa3/i.test(auth))
    f.push({ level: 'good', title: 'Admite WPA3', detail: 'La red ofrece WPA3 (SAE) además de WPA2.' });
  return f;
}

const PORT = Number(process.env.PORT) || 5178;
const PUBLIC_DIR = path.join(__dirname, 'public');
const { DATA_DIR } = require('./config');
const HISTORY_FILE = path.join(DATA_DIR, 'history.json');

// ---------- netsh ----------

function netsh(args) {
  return new Promise((resolve, reject) => {
    // chcp 65001 => salida en UTF-8 (tildes y ñ correctas)
    exec(`chcp 65001 >nul && netsh wlan ${args}`, { encoding: 'utf8', shell: 'cmd.exe', windowsHide: true, timeout: 15000 },
      (err, stdout) => (err && !stdout ? reject(err) : resolve(stdout || '')));
  });
}

const norm = s => s.normalize('NFD').replace(/[̀-ͯ]/g, '').toLowerCase().trim();

// Divide "Clave    : valor" (la clave nunca lleva ':' ; el valor sí puede, p.ej. MACs)
function kv(line) {
  const i = line.indexOf(':');
  if (i < 0) return null;
  return { key: norm(line.slice(0, i)), value: line.slice(i + 1).trim(), indent: line.search(/\S/) };
}

// Reconoce claves en español e inglés
const K = {
  ssid: k => /^ssid \d+$/.test(k),
  bssid: k => /^bssid \d+$/.test(k),
  auth: k => k === 'autenticacion' || k === 'authentication',
  cipher: k => k === 'cifrado' || k === 'encryption' || k === 'cipher',
  signal: k => k === 'senal' || k === 'signal',
  radio: k => k === 'tipo de radio' || k === 'radio type',
  band: k => k === 'banda' || k === 'band',
  channel: k => k === 'canal' || k === 'channel',
  stations: k => k.includes('estaciones conectadas') || k.includes('connected stations'),
  chanUse: k => k.includes('uso del canal') || k.includes('channel utilization'),
  netType: k => k === 'tipo de red' || k === 'network type',
};

function bandFromChannel(ch) {
  if (!ch) return '';
  if (ch <= 14) return '2.4 GHz';
  if (ch >= 32 && ch <= 177) return '5 GHz';
  return '';
}

function parseNetworks(text) {
  const nets = [];
  let net = null, ap = null;
  for (const line of text.split(/\r?\n/)) {
    const p = kv(line);
    if (!p) continue;
    if (K.ssid(p.key)) {
      net = { ssid: p.value, auth: '', cipher: '', bssids: [] };
      nets.push(net); ap = null; continue;
    }
    if (!net) continue;
    if (K.bssid(p.key)) { ap = { bssid: p.value.toLowerCase() }; net.bssids.push(ap); continue; }
    if (!ap) {
      if (K.auth(p.key)) net.auth = p.value;
      else if (K.cipher(p.key)) net.cipher = p.value;
      continue;
    }
    if (K.signal(p.key)) ap.signal = parseInt(p.value, 10);
    else if (K.radio(p.key)) ap.radio = p.value;
    else if (K.band(p.key)) ap.band = p.value;
    else if (K.channel(p.key)) ap.channel = parseInt(p.value, 10);
    else if (K.stations(p.key)) ap.stations = parseInt(p.value, 10);
    else if (K.chanUse(p.key)) { const m = p.value.match(/\((\d+)\s*%\)/); if (m) ap.channelUse = +m[1]; }
  }
  for (const n of nets) for (const a of n.bssids) if (!a.band) a.band = bandFromChannel(a.channel);
  return nets;
}

function parseInterface(text) {
  const ifc = {};
  for (const line of text.split(/\r?\n/)) {
    const p = kv(line);
    if (!p) continue;
    const k = p.key;
    if (k === 'nombre' || k === 'name') ifc.name = p.value;
    else if (k === 'descripcion' || k === 'description') ifc.adapter = p.value;
    else if (k === 'estado' || k === 'state') ifc.state = p.value;
    else if (k === 'ssid') ifc.ssid = p.value;
    else if (k === 'ap bssid') ifc.bssid = p.value.toLowerCase();
    else if (K.band(k)) ifc.band = p.value;
    else if (K.channel(k)) ifc.channel = parseInt(p.value, 10);
    else if (K.radio(k)) ifc.radio = p.value;
    else if (K.auth(k)) ifc.auth = p.value;
    else if (K.cipher(k)) ifc.cipher = p.value;
    else if (K.signal(k)) ifc.signal = parseInt(p.value, 10);
    else if (k === 'rssi') ifc.rssi = parseInt(p.value, 10);
    else if (k.startsWith('velocidad de recepcion') || k.startsWith('receive rate')) ifc.rxMbps = parseFloat(p.value);
    else if (k.startsWith('velocidad de transmision') || k.startsWith('transmit rate')) ifc.txMbps = parseFloat(p.value);
    else if (k === 'perfil' || k === 'profile') ifc.profile = p.value;
  }
  ifc.connected = !!ifc.ssid;
  if (!ifc.band) ifc.band = bandFromChannel(ifc.channel);
  return ifc;
}

function parseProfileList(text) {
  const names = [];
  let inList = false;
  for (const line of text.split(/\r?\n/)) {
    if (/^-{5,}/.test(line.trim())) { inList = true; continue; }
    if (!inList) continue;
    const p = kv(line);
    if (p && p.value && p.indent > 0) names.push(p.value);
  }
  return [...new Set(names)];
}

function parseProfile(name, text) {
  const prof = { name, security: [], connectionMode: '', macRandom: '', keyPresent: false, autoSwitch: '', nonBroadcast: '' };
  let lastAuth = null;
  for (const line of text.split(/\r?\n/)) {
    const p = kv(line);
    if (!p) continue;
    const k = p.key;
    if (K.auth(k)) lastAuth = p.value;
    else if (K.cipher(k) && lastAuth) { prof.security.push({ auth: lastAuth, cipher: p.value }); lastAuth = null; }
    else if (k === 'modo de conexion' || k === 'connection mode') prof.connectionMode = p.value;
    else if (k.includes('direccion mac') || k.includes('mac randomization')) prof.macRandom = p.value;
    else if (k === 'clave de seguridad' || k === 'security key') prof.keyPresent = /presente|present/i.test(p.value) && !/ausente|absent/i.test(p.value);
    else if (k === 'difusion de red' || k === 'network broadcast') prof.nonBroadcast = p.value;
    else if (k === 'tipo de radio' || k === 'radio type') prof.radio = p.value;
  }
  prof.autoConnect = /autom/i.test(prof.connectionMode);
  prof.macRandomOn = /^(habilitad|enabled|activ)/i.test(norm(prof.macRandom));
  prof.connectsHidden = /aunque|even if/i.test(prof.nonBroadcast);
  return prof;
}

// ---------- Evaluación de riesgos ----------
// level: 'critical' | 'high' | 'medium' | 'low' | 'info' | 'good'

function securityFindings(auth = '', cipher = '') {
  const a = auth.toLowerCase(), c = cipher.toLowerCase();
  const f = [];
  if (/abierta|open|owe/.test(a) || /ninguno|none/.test(c)) {
    if (/owe/.test(a)) f.push({ level: 'low', title: 'Red abierta mejorada (OWE)', detail: 'Cifra el tráfico pero no autentica: cualquiera puede unirse.' });
    else f.push({ level: 'critical', title: 'Red abierta sin cifrado', detail: 'Todo lo que no vaya por HTTPS/VPN viaja en claro y puede ser leído por cualquiera cerca.' });
  } else if (/wep/.test(a) || /wep/.test(c)) {
    f.push({ level: 'critical', title: 'Cifrado WEP', detail: 'WEP está roto desde hace años; equivale en la práctica a una red abierta. Cambia el router a WPA2/WPA3.' });
  } else if (/^wpa-|^wpa$|^wpa personal|^wpa-personal|^wpa-enterprise/.test(a) && !/wpa2|wpa3/.test(a)) {
    f.push({ level: 'high', title: 'WPA (primera generación)', detail: 'WPA original es obsoleto. Configura WPA2-AES o WPA3.' });
  }
  if (/tkip/.test(c)) f.push({ level: 'high', title: 'Cifrado TKIP', detail: 'TKIP es obsoleto y vulnerable. Usa AES (CCMP).' });
  if (/wpa3/.test(a)) f.push({ level: 'good', title: 'WPA3', detail: 'El estándar más actual, resistente a ataques de diccionario fuera de línea.' });
  else if (/wpa2/.test(a) && /enterprise|empresa/.test(a)) f.push({ level: 'good', title: 'WPA2-Enterprise', detail: 'Autenticación por usuario (802.1X).' });
  else if (/wpa2/.test(a) && /ccmp|aes|gcmp/.test(c)) f.push({ level: 'low', title: 'WPA2-AES', detail: 'Seguro con una contraseña larga y única. Si el router lo permite, activa WPA3 (o modo mixto WPA2/WPA3).' });
  return f;
}

const LEVEL_SCORE = { critical: 60, high: 35, medium: 15, low: 5, info: 0, good: 0 };
function score(findings) {
  return Math.max(0, 100 - findings.reduce((s, f) => s + (LEVEL_SCORE[f.level] || 0), 0));
}
function worst(findings) {
  for (const l of ['critical', 'high', 'medium', 'low']) if (findings.some(f => f.level === l)) return l;
  return 'good';
}

function analyzeNetworks(nets) {
  // Ocupación por canal (cuántos APs hay en cada canal)
  const perChannel = {};
  for (const n of nets) for (const a of n.bssids) if (a.channel) perChannel[a.channel] = (perChannel[a.channel] || 0) + 1;

  for (const n of nets) {
    const f = securityFindings(n.auth, n.cipher);
    if (!n.ssid) f.push({ level: 'info', title: 'SSID oculto', detail: 'Ocultar el nombre no aporta seguridad real y obliga a los dispositivos a "buscarla" activamente.' });
    const best = n.bssids.reduce((m, a) => (a.signal > (m?.signal ?? -1) ? a : m), null);
    if (best) {
      n.signal = best.signal; n.channel = best.channel; n.band = best.band; n.radio = best.radio;
      if (best.band === '2.4 GHz' && best.channel && ![1, 6, 11].includes(best.channel))
        f.push({ level: 'info', title: `Canal ${best.channel} solapado`, detail: 'En 2.4 GHz solo 1, 6 y 11 no se solapan entre sí.' });
      const crowd = perChannel[best.channel] || 0;
      if (crowd >= 4) f.push({ level: 'info', title: 'Canal congestionado', detail: `${crowd} puntos de acceso comparten el canal ${best.channel}.` });
    }
    n.findings = f;
    n.risk = worst(f);
    n.score = score(f);
  }
  nets.sort((a, b) => (b.signal || 0) - (a.signal || 0));
  return { networks: nets, perChannel };
}

function analyzeProfile(prof) {
  const f = [];
  // La opción más débil que el perfil acepta es la que cuenta
  const all = prof.security.length ? prof.security : [{ auth: '', cipher: '' }];
  const weakest = all.map(s => securityFindings(s.auth, s.cipher)).reduce((acc, list) => {
    const lv = worst(list); return LEVEL_SCORE[lv] > LEVEL_SCORE[acc.lv] ? { lv, list } : acc;
  }, { lv: 'good', list: [] });
  const bestList = all.map(s => securityFindings(s.auth, s.cipher)).find(l => l.some(x => x.level === 'good'));
  f.push(...(weakest.lv !== 'good' ? weakest.list : (bestList || weakest.list)));
  const isOpen = f.some(x => x.level === 'critical');
  if (isOpen && prof.autoConnect)
    f.push({ level: 'high', title: 'Conexión automática a red insegura', detail: 'Tu equipo se conectará solo a cualquier red con este nombre, incluida una falsa. Desactiva la conexión automática u olvida la red.' });
  if (prof.connectsHidden)
    f.push({ level: 'medium', title: 'Se conecta aunque la red esté oculta', detail: 'El equipo anuncia el nombre de la red al buscarla, lo que facilita suplantarla.' });
  if (prof.macRandom && !prof.macRandomOn)
    f.push({ level: 'info', title: 'MAC aleatoria desactivada', detail: 'Tu dispositivo usa siempre la misma MAC en esta red (rastreable). Actívala en Configuración > Wi-Fi si es una red pública.' });
  prof.authSummary = [...new Set(prof.security.map(s => s.auth))].join(' / ') || 'Desconocida';
  prof.findings = f;
  prof.risk = worst(f);
  prof.score = score(f);
  return prof;
}

// ---------- Historial local de redes vistas ----------

function loadHistory() {
  try { return JSON.parse(fs.readFileSync(HISTORY_FILE, 'utf8')); } catch { return { networks: {}, connections: {} }; }
}
function saveHistory(h) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  fs.writeFileSync(HISTORY_FILE, JSON.stringify(h, null, 2));
}
function updateHistory(networks, ifc) {
  const h = loadHistory();
  const now = new Date().toISOString();
  for (const n of networks) {
    const key = n.ssid || '(oculta)';
    const e = h.networks[key] || { firstSeen: now, timesSeen: 0 };
    e.lastSeen = now; e.timesSeen++; e.auth = n.auth; e.maxSignal = Math.max(e.maxSignal || 0, n.signal || 0);
    h.networks[key] = e;
  }
  if (ifc.connected) {
    const e = h.connections[ifc.ssid] || { firstSeen: now };
    e.lastSeen = now; e.bssid = ifc.bssid; e.band = ifc.band;
    h.connections[ifc.ssid] = e;
  }
  saveHistory(h);
  return h;
}

// ---------- Escaneo completo ----------

// Última conexión de cada perfil según el registro de eventos de Windows (cacheado 5 min)
let lastConnCache = { at: 0, map: {} };
async function lastConnections() {
  if (Date.now() - lastConnCache.at < 5 * 60000) return lastConnCache.map;
  const map = {};
  for (const e of await wlan.connectionEvents(1500)) if (e.id === 8001 && e.profile && (!map[e.profile] || e.t > map[e.profile])) map[e.profile] = e.t;
  lastConnCache = { at: Date.now(), map };
  return map;
}

async function scan({ fresh = false, noRouterKick = false } = {}) {
  if (fresh) await wlan.forceScan(); // pide a Windows un escaneo nuevo (~4 s)
  const bssPromise = wlan.bssList();
  const [ifText, netText, profText] = await Promise.all([
    netsh('show interfaces'), netsh('show networks mode=bssid'), netsh('show profiles'),
  ]);
  const ifc = parseInterface(ifText);
  const { networks, perChannel } = analyzeNetworks(parseNetworks(netText));
  // Detalles que netsh no da (WPS, WPA mixto, WPA3 real, PMF) a partir de la API nativa
  const bssByMac = new Map((await bssPromise).map(b => [b.bssid, b]));
  for (const n of networks) {
    const infos = n.bssids.map(a => (a.ie = bssByMac.get(a.bssid))).filter(Boolean);
    if (!infos.length) continue;
    n.findings = mergeFindings(n.findings, bssFindings(infos, n.auth));
    n.wps = infos.some(i => i.wps); n.pmf = infos.some(i => i.rsn?.pmfRequired) ? 'obligatorio' : infos.some(i => i.rsn?.pmfCapable) ? 'opcional' : 'no';
    n.risk = worst(n.findings); n.score = score(n.findings);
  }
  hist.recordSample(ifc);
  const names = parseProfileList(profText);
  const profiles = await Promise.all(names.map(async n => analyzeProfile(parseProfile(n, await netsh(`show profile name="${n.replace(/"/g, '')}"`)))));

  const history = updateHistory(networks, ifc);
  const lastByProfile = await lastConnections();
  for (const p of profiles) {
    p.lastConnected = lastByProfile[p.name] || history.connections[p.name]?.lastSeen || null;
    p.inRange = networks.some(n => n.ssid === p.name);
    p.current = ifc.ssid === p.name;
  }
  const locationBlocked = /ubicaci|location/i.test(netText) && networks.length === 0;
  // Redes falsas que copian el nombre de tus redes guardadas
  const twinAlerts = detectTwins({ bss: await bssPromise, ifc, profiles });
  for (const a of twinAlerts) {
    const n = networks.find(x => x.ssid === a.ssid);
    if (n) { n.findings.unshift({ level: a.level, title: a.title, detail: `${a.detail} (MAC ${a.bssid})` }); n.risk = worst(n.findings); n.score = score(n.findings); }
  }

  // Seguridad de tu red = conexión actual + lo que anuncia tu router + revisión del router.
  // Es la puntuación única que muestran Resumen, Router e informe.
  if (ifc.connected) {
    const mine = networks.find(n => n.ssid === ifc.ssid);
    const sec = securityFindings(ifc.auth, ifc.cipher);
    const air = mine ? mine.findings.filter(f => !sec.some(s => s.title === f.title) && !/canal|oculto/i.test(f.title)) : [];
    const signal = ifc.signal != null && ifc.signal < 40 ? [{ level: 'info', title: 'Señal débil', detail: 'Acércate al router o considera un repetidor/mesh.' }] : [];
    ifc.findings = mergeFindings(sec, air, lastRouter?.findings || [], signal);
    ifc.risk = worst(ifc.findings);
    ifc.score = score(ifc.findings);
    ifc.routerChecked = !!lastRouter;
    lastNetSecurity = { findings: ifc.findings, risk: ifc.risk, score: ifc.score };
    if (!noRouterKick && (!lastRouter || Date.now() - lastRouter.at > 15 * 60000)) routerReview().catch(() => {});
  }
  // Las redes guardadas heredan los problemas que tiene hoy esa red en el aire (WPA mixto, WPS, redes falsas)
  for (const p of profiles) {
    const n = networks.find(x => x.ssid === p.name);
    // Si ahora no está en el aire pero es una red de tu router, usa lo que vio la última revisión del router
    const rn = lastRouter?.networks?.filter(x => x.ssid === p.name) || [];
    const fromRouter = rn.length ? bssFindings(rn.map(x => ({ wpa: x.wpa1, rsn: { akm: x.akm }, wps: x.wps ? {} : null })), '') : [];
    const extra = [...(n?.findings || []), ...fromRouter].filter(f => ['critical', 'high', 'medium'].includes(f.level) && !/canal/i.test(f.title));
    if (extra.length) { p.findings = mergeFindings(p.findings, extra); p.risk = worst(p.findings); p.score = score(p.findings); }
  }
  return { scannedAt: new Date().toISOString(), interface: ifc, networks, perChannel, profiles, history: history.networks, locationBlocked, twinAlerts };
}

// ---------- Servidor HTTP ----------

let lastDevices = null;
const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml' };

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://localhost');
  if (url.pathname === '/api/scan') {
    try {
      const data = await scan({ fresh: url.searchParams.get('fresh') === '1' });
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
      res.end(JSON.stringify(data));
    } catch (e) {
      res.writeHead(500, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({ error: String(e.message || e) }));
    }
    return;
  }
  if (url.pathname.startsWith('/api/')) {
    const send = (code, obj) => { res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' }); res.end(JSON.stringify(obj)); };
    const body = () => new Promise(r => { let b = ''; req.on('data', c => (b += c)); req.on('end', () => { try { r(JSON.parse(b || '{}')); } catch { r({}); } }); });
    try {
      if (url.pathname === '/api/devices') {
        if (url.searchParams.get('cached') === '1' && lastDevices && Date.now() - lastDevices.at < 10 * 60000) return send(200, patchGateway(lastDevices.data));
        const data = patchGateway(await devices.scanDevices({ worst, score })); lastDevices = { at: Date.now(), data }; return send(200, data);
      }
      if (url.pathname === '/api/history') return send(200, await hist.connectionHistory(parseInterface(await netsh('show interfaces'))));
      if (url.pathname === '/api/router') return send(200, await routerReview());
      if (url.pathname === '/api/speed' && req.method === 'POST') {
        const [lan, ifc] = await Promise.all([devices.localNetwork().catch(() => ({})), netsh('show interfaces').then(parseInterface)]);
        return send(200, await speed.runSpeedTest({ gateway: lan.gateway, ssid: ifc.ssid, linkMbps: ifc.rxMbps }));
      }
      if (url.pathname === '/api/speed') return send(200, { previous: speed.loadResults().slice(-10).reverse() });
      if (url.pathname === '/api/twins/trust' && req.method === 'POST') { const b = await body(); trustAp(b.ssid, b.bssid); return send(200, { ok: true }); }
      if (url.pathname === '/api/oui' && req.method === 'POST') return send(200, await devices.downloadOui());
      if (url.pathname === '/api/devices/meta' && req.method === 'POST') {
        const b = await body();
        const meta = devices.setMeta(b.key, b);
        // Actualiza también el último escaneo guardado para que la lista y el informe lo reflejen
        if (lastDevices) {
          const d = lastDevices.data;
          if (meta.forgotten) { d.devices = d.devices.filter(x => x.key !== b.key); d.offline = d.offline.filter(x => x.key !== b.key); }
          else for (const x of [...d.devices, ...d.offline]) if (x.key === b.key) { Object.assign(x, meta); devices.reevaluate(x, { worst, score }); }
          patchGateway(d);
        }
        return send(200, lastDevices ? patchGateway(lastDevices.data) : { meta });
      }
      return send(404, { error: 'No encontrado' });
    } catch (e) { return send(500, { error: String(e.message || e) }); }
  }
  const file = path.normalize(path.join(PUBLIC_DIR, url.pathname === '/' ? 'index.html' : url.pathname));
  if (!file.startsWith(PUBLIC_DIR)) { res.writeHead(403); return res.end(); }
  fs.readFile(file, (err, buf) => {
    if (err) { res.writeHead(404); return res.end('No encontrado'); }
    res.writeHead(200, { 'Content-Type': MIME[path.extname(file)] || 'application/octet-stream' });
    res.end(buf);
  });
});

// Solo escucha en el propio equipo (127.0.0.1), nunca en la red.
if (require.main === module) server.listen(PORT, '127.0.0.1', () => {
  const url = `http://127.0.0.1:${PORT}`;
  console.log(`WiFi Lens en ${url}  (Ctrl+C para cerrar)`);
  if (process.argv.includes('--no-open')) return;
  // Abre como ventana de app (sin barra del navegador) usando Edge; si falla, navegador por defecto.
  const edge = spawn('cmd.exe', ['/c', 'start', '', 'msedge', `--app=${url}`, '--window-size=1280,860'], { windowsHide: true, detached: true, stdio: 'ignore' });
  edge.on('error', () => spawn('cmd.exe', ['/c', 'start', '', url], { detached: true, stdio: 'ignore' }));
  edge.unref();
});

// Para la app de escritorio (Electron): arranca el servidor en un puerto libre y devuelve la URL.
function start(port = 0) {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, '127.0.0.1', () => resolve(`http://127.0.0.1:${server.address().port}`));
  });
}

module.exports = { start, scan, scanDevices: async () => { const data = patchGateway(await devices.scanDevices({ worst, score })); lastDevices = { at: Date.now(), data }; return data; }, parseNetworks, parseInterface, parseProfileList, parseProfile, securityFindings };
