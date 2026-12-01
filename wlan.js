// Acceso a la API nativa de WiFi (vía wlan.ps1) e interpretación de los "Information Elements"
// que anuncia cada punto de acceso: tipo de seguridad exacto, PMF, WPS y datos del fabricante del router.

const path = require('path');
const { execFile } = require('child_process');

const PS1 = require('./config').unpacked(path.join(__dirname, 'wlan.ps1'));

function runPs(action, extra = []) {
  return new Promise((resolve) => {
    execFile('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', PS1, '-Action', action, ...extra],
      { encoding: 'utf8', windowsHide: true, timeout: 30000, maxBuffer: 20 * 1024 * 1024 },
      (err, out) => {
        try { resolve(JSON.parse((out || '').trim() || 'null')); } catch { resolve(null); }
      });
  });
}

const forceScan = () => runPs('scan');

// ---------- Information Elements ----------

const AKM = { 1: '802.1X', 2: 'PSK', 3: 'FT-802.1X', 4: 'FT-PSK', 5: '802.1X-SHA256', 6: 'PSK-SHA256', 8: 'SAE', 9: 'FT-SAE', 12: '802.1X-Suite-B', 18: 'OWE', 24: 'SAE-EXT' };
const CIPHER = { 1: 'WEP-40', 2: 'TKIP', 4: 'CCMP', 5: 'WEP-104', 8: 'GCMP', 9: 'GCMP-256', 10: 'CCMP-256' };

function parseRsn(b) {
  // version(2) group(4) pairwiseCount(2) pairwise(4n) akmCount(2) akm(4n) caps(2)
  let o = 2; const r = { pairwise: [], akm: [] };
  if (b.length < o + 4) return r;
  r.group = CIPHER[b[o + 3]] || `?${b[o + 3]}`; o += 4;
  if (b.length < o + 2) return r;
  let n = b.readUInt16LE(o); o += 2;
  for (let i = 0; i < n && o + 4 <= b.length; i++, o += 4) r.pairwise.push(CIPHER[b[o + 3]] || `?${b[o + 3]}`);
  if (b.length < o + 2) return r;
  n = b.readUInt16LE(o); o += 2;
  for (let i = 0; i < n && o + 4 <= b.length; i++, o += 4) r.akm.push(AKM[b[o + 3]] || `?${b[o + 3]}`);
  if (b.length >= o + 2) { const caps = b.readUInt16LE(o); r.pmfCapable = !!(caps & 0x80); r.pmfRequired = !!(caps & 0x40); }
  return r;
}

function parseWps(b) {
  // Atributos TLV big-endian después de OUI(3)+tipo(1)
  const w = { enabled: true };
  let o = 4;
  while (o + 4 <= b.length) {
    const t = b.readUInt16BE(o), l = b.readUInt16BE(o + 2), v = b.subarray(o + 4, o + 4 + l); o += 4 + l;
    const str = () => v.toString('utf8').replace(/\0+$/, '').trim();
    if (t === 0x1044) w.state = v[0] === 2 ? 'configurado' : 'sin configurar';
    else if (t === 0x1057) w.locked = v[0] === 1;
    else if (t === 0x1021) w.manufacturer = str();
    else if (t === 0x1023) w.model = str();
    else if (t === 0x1024) w.modelNumber = str();
    else if (t === 0x1011) w.deviceName = str();
    else if (t === 0x1012) w.passwordId = v.readUInt16BE(0); // 0 = PIN, 4 = botón (PBC)
    else if (t === 0x1053) w.methods = v.readUInt16BE(0);
  }
  return w;
}

function parseIes(buf) {
  const info = { wps: null, rsn: null, wpa: false };
  let o = 0;
  while (o + 2 <= buf.length) {
    const id = buf[o], len = buf[o + 1], body = buf.subarray(o + 2, o + 2 + len); o += 2 + len;
    if (body.length < len) break;
    if (id === 48) info.rsn = parseRsn(body);
    else if (id === 221 && len >= 4 && body[0] === 0x00 && body[1] === 0x50 && body[2] === 0xf2) {
      if (body[3] === 1) info.wpa = true;           // WPA (versión 1)
      else if (body[3] === 4) info.wps = parseWps(body);
    }
  }
  return info;
}

async function bssList() {
  const raw = await runPs('bss');
  if (!Array.isArray(raw)) return [];
  return raw.map(r => {
    const ies = parseIes(Buffer.from(r.ies || '', 'base64'));
    return {
      ssid: Buffer.from(r.ssid || '', 'base64').toString('utf8'), bssid: r.bssid, rssi: r.rssi, quality: r.quality,
      freqMHz: Math.round(r.freqKHz / 1000), ...ies,
    };
  });
}

async function connectionEvents(max = 3000) {
  const ev = await runPs('events', ['-Max', String(max)]);
  return Array.isArray(ev) ? ev : ev ? [ev] : [];
}

module.exports = { forceScan, bssList, connectionEvents, parseIes };
