// Escaneo de dispositivos de la red local propia (solo la subred a la que estás conectado).
// Pasos: ping a cada IP de la subred -> tabla ARP (IP + MAC) -> nombre de equipo -> fabricante (OUI)
// -> comprobación rápida de unos pocos puertos comunes para dar recomendaciones.

const os = require('os');
const fs = require('fs');
const path = require('path');
const net = require('net');
const dns = require('dns');
const { exec } = require('child_process');

const { DATA_DIR } = require('./config');
const OUI_FILE = path.join(DATA_DIR, 'oui.txt');
const DEVICES_FILE = path.join(DATA_DIR, 'devices.json');

const sh = cmd => new Promise(res => exec(`chcp 65001 >nul & ${cmd}`, { shell: 'cmd.exe', encoding: 'utf8', windowsHide: true, timeout: 20000 }, (e, out) => res(out || '')));

// ---------- Red local ----------

const ip2n = ip => ip.split('.').reduce((a, b) => (a << 8) + +b, 0) >>> 0;
const n2ip = n => [24, 16, 8, 0].map(s => (n >>> s) & 255).join('.');

async function localNetwork() {
  // Ruta por defecto => IP del router y de este equipo
  const route = await sh('route print -4 0.0.0.0');
  const m = route.match(/^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)/m);
  const gateway = m?.[1], myIp = m?.[2];
  let iface = null, ifName = null;
  for (const [name, addrs] of Object.entries(os.networkInterfaces()))
    for (const a of addrs) if (a.family === 'IPv4' && !a.internal && (a.address === myIp || (!myIp && !iface))) { iface = a; ifName = name; }
  if (!iface) throw new Error('No se encontró una red local activa.');
  // Si la subred es más grande que /24 solo barremos la /24 en la que estás (rápido y suficiente en casa)
  let mask = ip2n(iface.netmask);
  if (mask < ip2n('255.255.255.0')) mask = ip2n('255.255.255.0');
  const base = (ip2n(iface.address) & mask) >>> 0;
  const size = (~mask >>> 0) + 1;
  return { ifName, myIp: iface.address, myMac: iface.mac.toLowerCase(), gateway, base, size, cidr: `${n2ip(base)}/${32 - Math.log2(size)}` };
}

function ping(ip) {
  return new Promise(res => exec(`ping -n 1 -w 700 ${ip}`, { windowsHide: true, timeout: 4000 }, (e, out) => res(/TTL=/i.test(out || ''))));
}

async function sweep(lan) {
  const ips = [];
  for (let i = 1; i < lan.size - 1; i++) ips.push(n2ip(lan.base + i));
  const alive = new Set();
  const queue = ips.filter(ip => ip !== lan.myIp);
  const workers = Array.from({ length: 48 }, async () => {
    while (queue.length) { const ip = queue.shift(); if (await ping(ip)) alive.add(ip); }
  });
  await Promise.all(workers);
  return alive;
}

async function arpTable(myIp) {
  const out = await sh(`arp -a -N ${myIp}`);
  const rows = [];
  for (const line of out.split(/\r?\n/)) {
    const m = line.match(/^\s*(\d+\.\d+\.\d+\.\d+)\s+([0-9a-f]{2}(?:-[0-9a-f]{2}){5})\s/i);
    if (!m) continue;
    const mac = m[2].toLowerCase().replace(/-/g, ':');
    if (mac === 'ff:ff:ff:ff:ff:ff' || mac.startsWith('01:00:5e') || mac.startsWith('33:33')) continue;
    rows.push({ ip: m[1], mac });
  }
  return rows;
}

// ---------- Nombre de equipo ----------

function systemName(ip) {
  return new Promise(res => {
    const t = setTimeout(() => res(''), 2500);
    dns.lookupService(ip, 0, (err, host) => { clearTimeout(t); res(!err && host && host !== ip ? host : ''); });
  });
}

// mDNS (Bonjour): móviles, Macs, Chromecast, impresoras... suelen responder a una consulta
// PTR inversa enviada directamente a su puerto 5353.
function readName(buf, off) {
  const labels = []; let jumped = false, end = off, guard = 0;
  while (off < buf.length && guard++ < 64) {
    const len = buf[off];
    if (len === 0) { if (!jumped) end = off + 1; break; }
    if ((len & 0xc0) === 0xc0) { if (!jumped) end = off + 2; off = ((len & 0x3f) << 8) | buf[off + 1]; jumped = true; continue; }
    labels.push(buf.toString('utf8', off + 1, off + 1 + len)); off += len + 1;
  }
  return { name: labels.join('.'), end };
}
function mdnsName(ip) {
  return new Promise(res => {
    const dgram = require('dgram');
    const s = dgram.createSocket('udp4');
    const q = ip.split('.').reverse().join('.') + '.in-addr.arpa';
    const parts = [Buffer.from([0x12, 0x34, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0])];
    for (const l of q.split('.')) parts.push(Buffer.from([l.length]), Buffer.from(l));
    parts.push(Buffer.from([0, 0, 12, 0x80, 1])); // PTR, IN + bit de respuesta unicast
    const finish = name => { clearTimeout(t); try { s.close(); } catch {} res(name); };
    const t = setTimeout(() => finish(''), 1500);
    s.on('error', () => finish(''));
    s.on('message', msg => {
      try {
        const an = msg.readUInt16BE(6);
        let off = 12;
        for (let i = 0; i < msg.readUInt16BE(4); i++) off = readName(msg, off).end + 4;
        for (let i = 0; i < an; i++) {
          const r = readName(msg, off); off = r.end;
          const type = msg.readUInt16BE(off), len = msg.readUInt16BE(off + 8); off += 10;
          if (type === 12) return finish(readName(msg, off).name.replace(/\.local\.?$/i, ''));
          off += len;
        }
      } catch {}
    });
    s.send(Buffer.concat(parts), 5353, ip);
  });
}

async function hostname(ip) {
  const [sys, mdns] = await Promise.all([systemName(ip), mdnsName(ip)]);
  return mdns || sys;
}

// ---------- Fabricante (OUI) ----------

let ouiMap = null;
function loadOui() {
  if (ouiMap) return ouiMap;
  ouiMap = new Map();
  if (!fs.existsSync(OUI_FILE)) return ouiMap;
  const text = fs.readFileSync(OUI_FILE, 'utf8');
  for (const line of text.split(/\r?\n/)) {
    // Formato Wireshark "manuf":  00:00:0C<TAB>Cisco<TAB>Cisco Systems, Inc
    let m = line.match(/^([0-9A-F]{2})[:-]([0-9A-F]{2})[:-]([0-9A-F]{2})\t([^\t]+)(?:\t(.+))?$/i);
    if (m) { ouiMap.set((m[1] + m[2] + m[3]).toLowerCase(), (m[5] || m[4]).trim()); continue; }
    // Formato IEEE CSV:  MA-L,00000C,Cisco Systems, Inc,...
    m = line.match(/^MA-L,([0-9A-F]{6}),("([^"]+)"|[^,]+)/i);
    if (m) ouiMap.set(m[1].toLowerCase(), (m[3] || m[2]).trim());
  }
  return ouiMap;
}
const ouiStatus = () => ({ installed: fs.existsSync(OUI_FILE), entries: loadOui().size });

const OUI_SOURCES = [
  'https://www.wireshark.org/download/automated/data/manuf',
  'https://standards-oui.ieee.org/oui/oui.csv',
];
async function downloadOui() {
  let lastErr;
  for (const url of OUI_SOURCES) {
    try {
      const r = await fetch(url, { headers: { 'User-Agent': 'WiFiLens/0.2' } });
      if (!r.ok) throw new Error(`HTTP ${r.status} en ${url}`);
      const text = await r.text();
      fs.mkdirSync(DATA_DIR, { recursive: true });
      fs.writeFileSync(OUI_FILE, text);
      ouiMap = null;
      const st = ouiStatus();
      if (st.entries < 1000) throw new Error('El archivo descargado no parece una base de fabricantes.');
      return { ...st, source: url };
    } catch (e) { lastErr = e; }
  }
  throw lastErr;
}

// Segundo bit del primer byte => MAC "administrada localmente" (aleatoria/privada, típica de móviles)
const isRandomMac = mac => (parseInt(mac.slice(0, 2), 16) & 2) === 2;
function vendorOf(mac) {
  if (isRandomMac(mac)) return 'MAC privada (aleatoria)';
  return loadOui().get(mac.replace(/:/g, '').slice(0, 6)) || '';
}

// ---------- Puertos comunes ----------

const PORTS = {
  21: 'FTP', 22: 'SSH', 23: 'Telnet', 80: 'Web (HTTP)', 443: 'Web (HTTPS)', 445: 'Archivos compartidos (SMB)',
  554: 'Vídeo (RTSP)', 631: 'Impresión (IPP)', 3389: 'Escritorio remoto', 5000: 'UPnP / NAS', 8008: 'Chromecast',
  8009: 'Chromecast', 8080: 'Web alternativa', 9100: 'Impresora', 62078: 'Apple (sincronización)',
};

function probe(ip, port, timeout = 600) {
  return new Promise(res => {
    const s = net.connect({ host: ip, port });
    const done = ok => { s.destroy(); res(ok); };
    s.setTimeout(timeout, () => done(false));
    s.once('connect', () => done(true));
    s.once('error', () => done(false));
  });
}
async function openPorts(ip) {
  const ports = Object.keys(PORTS).map(Number);
  const res = await Promise.all(ports.map(p => probe(ip, p)));
  return ports.filter((p, i) => res[i]);
}

// ---------- Tipo de dispositivo y hallazgos ----------

function guessType(d) {
  const v = (d.vendor + ' ' + d.hostname).toLowerCase(), p = new Set(d.ports);
  if (d.isGateway) return 'Router';
  if (d.isSelf) return 'Este equipo';
  if (p.has(62078) || /iphone|ipad/.test(v)) return 'iPhone / iPad';
  if (p.has(9100) || p.has(631) || /epson|canon|brother|hewlett|hp inc|lexmark|xerox|printer|impres/.test(v)) return 'Impresora';
  if (p.has(554) || /hikvision|dahua|ezviz|imou|reolink|camera|cam\b/.test(v)) return 'Cámara';
  if (p.has(8008) || p.has(8009) || /chromecast|roku|lg elec|samsung.*tv|tcl|hisense|android-tv|smart-?tv/.test(v)) return 'TV / multimedia';
  if (/apple|macbook|imac/.test(v)) return 'Apple';
  if (p.has(3389) || p.has(445) || /desktop-|laptop-|intel|dell|lenovo|asustek|micro-star|gigabyte/.test(v)) return 'Ordenador';
  if (/espressif|tuya|shelly|sonoff|amazon|google|xiaomi|yeelight|broadlink/.test(v)) return 'Hogar inteligente';
  if (/samsung|motorola|huawei|oppo|vivo|realme|oneplus|honor|android|galaxy|redmi/.test(v)) return 'Móvil / tablet';
  if (d.vendor === 'MAC privada (aleatoria)') return 'Móvil (probable)';
  return 'Desconocido';
}

function deviceFindings(d) {
  const f = [], p = new Set(d.ports);
  if (p.has(23)) f.push({ level: 'high', title: 'Telnet abierto', detail: 'Telnet envía usuario y contraseña sin cifrar. Desactívalo en el dispositivo (usa SSH o la app oficial).' });
  if (p.has(21)) f.push({ level: 'medium', title: 'FTP abierto', detail: 'FTP no cifra. Si no lo usas, desactívalo; si lo usas, cambia a SFTP.' });
  if (p.has(554)) f.push({ level: 'medium', title: 'Flujo de vídeo RTSP', detail: 'Típico de cámaras. Asegúrate de haber cambiado la contraseña de fábrica y de tener el firmware al día.' });
  if (p.has(3389) && !d.isSelf) f.push({ level: 'medium', title: 'Escritorio remoto activo', detail: 'Si no lo usas, desactívalo. Nunca lo abras hacia Internet en el router.' });
  if (p.has(445) && !d.isSelf) f.push({ level: 'info', title: 'Carpetas compartidas (SMB)', detail: 'Revisa que no haya carpetas compartidas con "Todos" sin contraseña.' });
  if (d.isGateway && p.has(80) && !p.has(443)) f.push({ level: 'low', title: 'Panel del router sin HTTPS', detail: 'La contraseña del panel viaja sin cifrar por tu red. Usa una contraseña de administrador fuerte y distinta a la del WiFi.' });
  if (d.isGateway) f.push({ level: 'info', title: 'Router', detail: 'Revisa que tenga el firmware actualizado, WPS desactivado y la contraseña de administrador cambiada.' });
  if (d.trust === 'unknown') f.push({ level: 'high', title: 'No reconoces este dispositivo', detail: 'Si nadie de tu casa lo reconoce, cambia la contraseña del WiFi (y desactiva WPS) para echarlo: todos tus equipos tendrán que volver a conectarse.' });
  else if (d.isNew && !d.trust) f.push({ level: 'info', title: 'Dispositivo nuevo', detail: 'Es la primera vez que WiFi Lens lo ve en tu red. Márcalo como "Lo reconozco" o "No lo reconozco" con clic derecho.' });
  return f;
}

// ---------- Historial de dispositivos ----------

function loadDevices() { try { return JSON.parse(fs.readFileSync(DEVICES_FILE, 'utf8')); } catch { return {}; } }
function saveDevices(db) { fs.mkdirSync(DATA_DIR, { recursive: true }); fs.writeFileSync(DEVICES_FILE, JSON.stringify(db, null, 2)); }

// ---------- Escaneo ----------

let running = null;
async function scanDevices({ worst, score }) {
  if (running) return running; // un único escaneo a la vez
  running = (async () => {
    const t0 = Date.now();
    const lan = await localNetwork();
    const alive = await sweep(lan);
    const arp = await arpTable(lan.myIp);
    const byIp = new Map(arp.map(r => [r.ip, r]));
    for (const ip of alive) if (!byIp.has(ip)) byIp.set(ip, { ip, mac: '' });
    byIp.set(lan.myIp, { ip: lan.myIp, mac: lan.myMac });

    const db = loadDevices();
    const firstRun = Object.keys(db).length === 0;
    const now = new Date().toISOString();

    const list = await Promise.all([...byIp.values()].map(async r => {
      const [host, ports] = await Promise.all([hostname(r.ip), r.ip === lan.myIp ? Promise.resolve([]) : openPorts(r.ip)]);
      const key = r.mac || r.ip;
      const prev = db[key];
      const d = {
        key, ip: r.ip, mac: r.mac, hostname: host || prev?.hostname || '', vendor: r.mac ? vendorOf(r.mac) : '',
        ports, isGateway: r.ip === lan.gateway, isSelf: r.ip === lan.myIp, online: true,
        firstSeen: prev?.firstSeen || now, lastSeen: now, isNew: !prev && !firstRun && r.ip !== lan.myIp,
        alias: prev?.alias || '', favorite: !!prev?.favorite, trust: prev?.trust || '',
      };
      d.type = guessType(d);
      d.portNames = ports.map(p => ({ port: p, name: PORTS[p] }));
      d.findings = deviceFindings(d);
      d.risk = worst(d.findings);
      d.score = score(d.findings);
      db[key] = { ...prev, ip: d.ip, hostname: d.hostname, vendor: d.vendor, type: d.type, firstSeen: d.firstSeen, lastSeen: now };
      return d;
    }));

    // Dispositivos vistos antes que ahora no responden
    const seen = new Set(list.map(d => d.mac || d.ip));
    const offline = Object.entries(db).filter(([k]) => !seen.has(k)).map(([k, v]) => ({
      key: k, ip: v.ip, mac: k.includes(':') ? k : '', hostname: v.hostname || '', vendor: v.vendor || '', type: v.type || 'Desconocido',
      online: false, firstSeen: v.firstSeen, lastSeen: v.lastSeen, ports: [], portNames: [], findings: [], risk: 'good', alias: v.alias || '',
      favorite: !!v.favorite, trust: v.trust || '',
    }));
    saveDevices(db);

    const order = d => (d.isGateway ? 0 : d.isSelf ? 1 : 2);
    list.sort((a, b) => order(a) - order(b) || ip2n(a.ip) - ip2n(b.ip));
    return {
      scannedAt: now, seconds: Math.round((Date.now() - t0) / 100) / 10,
      network: { cidr: lan.cidr, myIp: lan.myIp, gateway: lan.gateway, interface: lan.ifName },
      devices: list, offline, oui: ouiStatus(),
    };
  })();
  try { return await running; } finally { running = null; }
}

// Datos que pone el usuario: nombre, favorito, lo reconozco / no lo reconozco, olvidar
function setMeta(key, meta) {
  const db = loadDevices();
  if (!db[key]) throw new Error('Dispositivo no encontrado.');
  if (meta.forget) { delete db[key]; saveDevices(db); return { forgotten: true }; }
  if ('alias' in meta) db[key].alias = String(meta.alias || '').slice(0, 60);
  if ('favorite' in meta) db[key].favorite = !!meta.favorite;
  if ('trust' in meta) db[key].trust = ['known', 'unknown'].includes(meta.trust) ? meta.trust : '';
  saveDevices(db);
  return { alias: db[key].alias || '', favorite: !!db[key].favorite, trust: db[key].trust || '' };
}

// Vuelve a evaluar un dispositivo tras cambiar sus datos (sin volver a escanear)
function reevaluate(d, { worst, score }) {
  if (!d.online) return d;
  d.findings = deviceFindings(d); d.risk = worst(d.findings); d.score = score(d.findings);
  return d;
}

module.exports = { localNetwork, arpTable, vendorOf, scanDevices, setMeta, reevaluate, downloadOui, ouiStatus, isRandomMac, loadOui, guessType };
