// Test de velocidad: latencia (router e Internet) con ping, y descarga/subida contra
// los servidores públicos de prueba de Cloudflare (speed.cloudflare.com).

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { exec } = require('child_process');
const { DATA_DIR } = require('./config');

const SPEED_FILE = path.join(DATA_DIR, 'speed.json');

function latency(host, count = 10) {
  return new Promise(res => {
    exec(`ping -n ${count} -w 1000 ${host}`, { windowsHide: true, timeout: count * 1500 + 5000 }, (e, out = '') => {
      const times = [...out.matchAll(/(?:tiempo|time)[=<](\d+)\s*ms/gi)].map(m => +m[1]);
      if (!times.length) return res({ host, avg: null, min: null, max: null, jitter: null, loss: 100 });
      const avg = times.reduce((a, b) => a + b, 0) / times.length;
      let jit = 0; for (let i = 1; i < times.length; i++) jit += Math.abs(times[i] - times[i - 1]);
      res({
        host, avg: Math.round(avg * 10) / 10, min: Math.min(...times), max: Math.max(...times),
        jitter: times.length > 1 ? Math.round((jit / (times.length - 1)) * 10) / 10 : 0,
        loss: Math.round(((count - times.length) / count) * 100),
      });
    });
  });
}

// Descarga en paralelo durante ~seconds y mide los bytes recibidos
async function download(seconds = 8, streams = 4) {
  const ctrl = new AbortController();
  let bytes = 0; const t0 = Date.now();
  const timer = setTimeout(() => ctrl.abort(), seconds * 1000);
  const one = async () => {
    while (!ctrl.signal.aborted) {
      try {
        const r = await fetch('https://speed.cloudflare.com/__down?bytes=50000000', { signal: ctrl.signal, cache: 'no-store' });
        for await (const chunk of r.body) bytes += chunk.length;
      } catch { break; }
    }
  };
  await Promise.all(Array.from({ length: streams }, one));
  clearTimeout(timer);
  const secs = (Date.now() - t0) / 1000;
  return { mbps: Math.round(((bytes * 8) / secs / 1e6) * 10) / 10, mb: Math.round(bytes / 1e6) };
}

async function upload(seconds = 6, streams = 3) {
  const chunk = crypto.randomBytes(4 * 1024 * 1024);
  let bytes = 0; const t0 = Date.now(), end = t0 + seconds * 1000;
  const one = async () => {
    while (Date.now() < end) {
      try {
        const r = await fetch('https://speed.cloudflare.com/__up', { method: 'POST', body: chunk, signal: AbortSignal.timeout(Math.max(1000, end - Date.now() + 4000)) });
        await r.arrayBuffer(); bytes += chunk.length;
      } catch { break; }
    }
  };
  await Promise.all(Array.from({ length: streams }, one));
  const secs = (Date.now() - t0) / 1000;
  return { mbps: Math.round(((bytes * 8) / secs / 1e6) * 10) / 10, mb: Math.round(bytes / 1e6) };
}

function loadResults() { try { return JSON.parse(fs.readFileSync(SPEED_FILE, 'utf8')); } catch { return []; } }

let running = null;
async function runSpeedTest({ gateway, ssid, linkMbps }) {
  if (running) return running;
  running = (async () => {
    const [router, internet] = await Promise.all([gateway ? latency(gateway) : null, latency('1.1.1.1')]);
    let down = { mbps: 0 }, up = { mbps: 0 }, error = '';
    if (internet.avg == null) error = 'Sin conexión a Internet.';
    else { down = await download(); up = await upload(); }
    const result = { t: new Date().toISOString(), ssid, linkMbps, router, internet, down, up, error };
    const all = loadResults(); all.push(result);
    fs.mkdirSync(DATA_DIR, { recursive: true });
    fs.writeFileSync(SPEED_FILE, JSON.stringify(all.slice(-200), null, 1));
    return { result, previous: all.slice(-11, -1).reverse() };
  })();
  try { return await running; } finally { running = null; }
}

module.exports = { runSpeedTest, latency, loadResults };
