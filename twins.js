// Detección de redes falsas ("evil twin"): puntos de acceso que usan el nombre de una de tus
// redes guardadas pero no son tu router (otra MAC, otra seguridad o abiertas).
// Aprende qué puntos de acceso son tuyos: los que usas al conectarte y los de tu mismo router.

const fs = require('fs');
const path = require('path');
const { DATA_DIR } = require('./config');

const KNOWN_FILE = path.join(DATA_DIR, 'known_aps.json');
const load = () => { try { return JSON.parse(fs.readFileSync(KNOWN_FILE, 'utf8')); } catch { return {}; } };
const save = k => { fs.mkdirSync(DATA_DIR, { recursive: true }); fs.writeFileSync(KNOWN_FILE, JSON.stringify(k, null, 1)); };

const secOf = b => (!b.rsn && !b.wpa ? 'abierta' : b.rsn ? (b.rsn.akm.some(a => /SAE/.test(a)) ? 'WPA3' : b.rsn.akm.some(a => /802\.1X/.test(a)) ? 'Enterprise' : 'WPA2') : 'WPA');
const prefix4 = mac => mac.slice(0, 11); // mismos 4 primeros bytes => casi seguro el mismo equipo

function trustAp(ssid, bssid) {
  const k = load();
  (k[ssid] ||= { bssids: [], security: '' }).bssids.includes(bssid) || k[ssid].bssids.push(bssid);
  save(k);
}

function detectTwins({ bss, ifc, profiles }) {
  const known = load();
  let changed = false;
  const savedNames = new Set(profiles.map(p => p.name));

  // Aprender: el punto de acceso al que estás conectado y los de su mismo equipo
  if (ifc?.connected && ifc.bssid) {
    const myPrefix = prefix4(ifc.bssid);
    for (const b of bss) {
      if (prefix4(b.bssid) !== myPrefix || !b.ssid) continue;
      const e = (known[b.ssid] ||= { bssids: [], security: '' });
      if (!e.bssids.includes(b.bssid)) { e.bssids.push(b.bssid); changed = true; }
      if (!e.security) { e.security = secOf(b); changed = true; }
    }
  }
  if (changed) save(known);

  const alerts = [];
  for (const b of bss) {
    if (!b.ssid || !savedNames.has(b.ssid)) continue;
    const prof = profiles.find(p => p.name === b.ssid);
    const k = known[b.ssid];
    const sec = secOf(b);
    const profSecure = prof && !/abierta|open/i.test(prof.authSummary || '');
    if (k?.bssids.includes(b.bssid)) continue;
    const sameRouter = k?.bssids.some(m => prefix4(m) === prefix4(b.bssid));
    if (sameRouter) { trustAp(b.ssid, b.bssid); continue; } // otra banda/radio de tu mismo router

    if (profSecure && sec === 'abierta')
      alerts.push({ level: 'critical', ssid: b.ssid, bssid: b.bssid, rssi: b.rssi, title: `Red falsa: "${b.ssid}" abierta`, detail: 'Alguien cerca emite el nombre de tu red sin contraseña. Si tu equipo se conecta, podría ver tu tráfico. No te conectes y revisa que la conexión automática no lo haga.' });
    else if (k?.security && sec !== k.security)
      alerts.push({ level: 'high', ssid: b.ssid, bssid: b.bssid, rssi: b.rssi, title: `"${b.ssid}" con seguridad distinta`, detail: `Tu red usa ${k.security}, pero este punto de acceso anuncia ${sec}. Puede ser una red falsa.` });
    else if (k)
      alerts.push({ level: 'medium', ssid: b.ssid, bssid: b.bssid, rssi: b.rssi, title: `Punto de acceso desconocido con el nombre "${b.ssid}"`, detail: 'Tiene el nombre de tu red pero no es tu router. Si tienes un repetidor o un sistema mesh, márcalo como tuyo; si no, podría ser una red falsa.', canTrust: true });
  }
  return alerts;
}

module.exports = { detectTwins, trustAp };
