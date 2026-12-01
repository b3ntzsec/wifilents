// Historial de conexiones: sesiones sacadas del registro de eventos de Windows
// (WLAN-AutoConfig: 8001 conectado, 8002 fallo, 8003 desconectado) + muestras de calidad
// de señal que WiFi Lens guarda mientras está abierto.

const fs = require('fs');
const path = require('path');
const { connectionEvents } = require('./wlan');

const QUALITY_FILE = path.join(require('./config').DATA_DIR, 'quality.json');
const MAX_SAMPLES = 20000;

function loadSamples() { try { return JSON.parse(fs.readFileSync(QUALITY_FILE, 'utf8')); } catch { return []; } }

let lastSample = 0;
function recordSample(ifc) {
  if (!ifc?.connected || Date.now() - lastSample < 25000) return; // como mucho una muestra cada ~30 s
  lastSample = Date.now();
  const s = loadSamples();
  s.push({ t: new Date().toISOString(), ssid: ifc.ssid, bssid: ifc.bssid, signal: ifc.signal, rssi: ifc.rssi, rx: ifc.rxMbps, tx: ifc.txMbps, ch: ifc.channel });
  fs.mkdirSync(path.dirname(QUALITY_FILE), { recursive: true });
  fs.writeFileSync(QUALITY_FILE, JSON.stringify(s.slice(-MAX_SAMPLES)));
}

async function connectionHistory(current) {
  const ev = (await connectionEvents()).sort((a, b) => new Date(a.t) - new Date(b.t));
  const sessions = [], failures = [];
  let open = null;
  for (const e of ev) {
    if (e.id === 8001) {
      if (open) { open.endReason = 'Sin registro de cierre (apagado o suspensión)'; sessions.push(open); }
      open = { ssid: e.ssid, profile: e.profile, start: e.t, end: null, phy: e.phy, auth: e.auth, cipher: e.cipher, auto: /autom/i.test(e.mode || '') };
    } else if (e.id === 8003) {
      if (open) { open.end = e.t; open.endReason = e.reason || ''; sessions.push(open); open = null; }
    } else if (e.id === 8002) {
      failures.push({ ssid: e.ssid, t: e.t, reason: e.reason || '' });
    }
  }
  if (open) {
    // Sigue abierta: si es la red actual está en curso; si no, el equipo se apagó sin registrar la desconexión
    if (current?.connected && current.ssid === open.ssid) open.ongoing = true; else open.endReason = 'Sin registro de cierre (apagado o suspensión)';
    sessions.push(open);
  }
  const now = Date.now();
  for (const s of sessions) s.minutes = s.end || s.ongoing ? Math.round(((s.end ? new Date(s.end) : now) - new Date(s.start)) / 60000) : null;
  sessions.reverse(); failures.reverse();

  // Calidad por red a partir de las muestras
  const samples = loadSamples();
  const quality = {};
  for (const s of samples) {
    const q = (quality[s.ssid] ||= { n: 0, sum: 0, min: 101, max: 0, rxSum: 0 });
    q.n++; q.sum += s.signal || 0; q.min = Math.min(q.min, s.signal ?? 101); q.max = Math.max(q.max, s.signal || 0); q.rxSum += s.rx || 0;
  }

  // Resumen por red
  const byNet = {};
  for (const s of sessions) {
    const n = (byNet[s.ssid] ||= { ssid: s.ssid, connections: 0, minutes: 0, last: null, failures: 0, auth: s.auth });
    n.connections++; n.minutes += s.minutes || 0; if (!n.last || s.start > n.last) n.last = s.start;
  }
  for (const f of failures) if (byNet[f.ssid]) byNet[f.ssid].failures++; else byNet[f.ssid] = { ssid: f.ssid, connections: 0, minutes: 0, last: null, failures: 1 };
  for (const n of Object.values(byNet)) {
    const q = quality[n.ssid];
    if (q) n.quality = { avgSignal: Math.round(q.sum / q.n), minSignal: q.min, maxSignal: q.max, avgRx: Math.round(q.rxSum / q.n), samples: q.n };
  }

  const since = Date.now() - 24 * 3600 * 1000;
  return {
    sessions: sessions.slice(0, 300), failures: failures.slice(0, 100),
    networks: Object.values(byNet).sort((a, b) => (b.last || '').localeCompare(a.last || '')),
    samples24h: samples.filter(s => new Date(s.t) >= since),
    firstEvent: ev[0]?.t || null,
  };
}

module.exports = { recordSample, connectionHistory };
