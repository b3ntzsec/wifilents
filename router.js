// Revisión del router propio. Solo comprueba lo que el router expone a tu red local:
// puertos abiertos, panel web (HTTP/HTTPS), UPnP, WPS y señales de configuración de fábrica.
// NO intenta adivinar contraseñas ni iniciar sesión.

const net = require('net');
const http = require('http');
const https = require('https');
const dgram = require('dgram');

const PORTS = {
  21: ['FTP', 'medium', 'FTP no cifra. Desactívalo si no compartes un disco USB desde el router.'],
  22: ['SSH', 'info', 'Acceso de administración cifrado. Si no lo usas, desactívalo.'],
  23: ['Telnet', 'high', 'Administración sin cifrar, muy usada por malware (Mirai). Desactívala.'],
  53: ['DNS', 'info', 'Normal: el router resuelve nombres para tu red.'],
  80: ['Panel web (HTTP)', 'info', ''],
  139: ['NetBIOS', 'info', 'Compartición de archivos del router (disco USB).'],
  443: ['Panel web (HTTPS)', 'info', ''],
  445: ['Archivos (SMB)', 'low', 'El router comparte archivos. Usa contraseña y desactívalo si no lo usas.'],
  1900: ['UPnP', 'medium', ''],
  5000: ['UPnP / servicio web', 'info', ''],
  7547: ['TR-069 (gestión del proveedor)', 'low', 'Tu proveedor de Internet puede gestionar el router con este servicio. Es habitual en routers de operador.'],
  8080: ['Panel web alternativo', 'info', ''],
  8291: ['Winbox (MikroTik)', 'medium', 'Administración de MikroTik: mantén RouterOS actualizado.'],
  8443: ['Panel web alternativo (HTTPS)', 'info', ''],
  49152: ['UPnP', 'medium', ''],
};

function probe(ip, port, timeout = 900) {
  return new Promise(res => {
    const s = net.connect({ host: ip, port });
    const done = ok => { s.destroy(); res(ok); };
    s.setTimeout(timeout, () => done(false));
    s.once('connect', () => done(true));
    s.once('error', () => done(false));
  });
}

function fetchPage(url) {
  return new Promise(res => {
    const mod = url.startsWith('https') ? https : http;
    const req = mod.get(url, { timeout: 3000, rejectUnauthorized: false, headers: { 'User-Agent': 'WiFiLens' } }, r => {
      let body = '';
      r.setEncoding('utf8');
      r.on('data', c => { if (body.length < 200000) body += c; });
      r.on('end', () => {
        const title = (body.match(/<title[^>]*>([^<]{1,120})<\/title>/i)?.[1] || '').trim();
        res({ ok: true, status: r.statusCode, server: r.headers.server || '', title, redirect: r.headers.location || '' });
      });
    });
    req.on('timeout', () => req.destroy());
    req.on('error', () => res({ ok: false }));
  });
}

// Descubrimiento UPnP (SSDP). Si el router responde, UPnP está activo.
function ssdp(gateway) {
  return new Promise(res => {
    const s = dgram.createSocket('udp4');
    const found = [];
    const msg = Buffer.from('M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: "ssdp:discover"\r\nMX: 2\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n');
    s.on('message', (m, r) => { if (r.address === gateway) found.push(m.toString()); });
    s.on('error', () => {});
    s.bind(0, () => { s.send(msg, 1900, '239.255.255.250'); s.send(msg, 1900, gateway); });
    setTimeout(() => { try { s.close(); } catch {} res(found.length ? { active: true, server: (found[0].match(/^server:\s*(.+)$/im)?.[1] || '').trim() } : { active: false }); }, 2500);
  });
}

// Nombres de red de fábrica habituales (marca + sufijo hexadecimal o numérico)
const DEFAULT_SSID = [
  /^tp-?link_[0-9a-f]{4,6}(_5g)?$/i, /^netgear\d{2}(-5g)?$/i, /^asus(_[0-9a-f]{2})?(_5g)?$/i, /^linksys\d{5}/i, /^dlink-[0-9a-f]{4}/i,
  /^huawei-[0-9a-z]{4,6}/i, /^(movistar|miwifi|vodafone|orange|jazztel|digi|telecentro|personal|claro|totalplay|izzi|infinitum|entel|wom|vtr|tigo|fibertel ?wifi|arnet|speedy|telmex|megacable)[_ -]?[0-9a-z]{3,8}(_5g| 5g| plus)?$/i,
  /^xiaomi_[0-9a-f]{4}/i, /^tenda_[0-9a-f]{6}/i, /^zte[_-][0-9a-z]{4,}/i, /^sagemcom[0-9a-f]{4}/i, /^arris-[0-9a-f]{4}/i, /^(home|wifi)-?[0-9a-f]{4}$/i,
];

async function reviewRouter({ gateway, gatewayMac, vendor, ssids, bss, worst, score }) {
  const f = [];
  const portList = Object.keys(PORTS).map(Number);
  const open = (await Promise.all(portList.map(async p => (await probe(gateway, p)) ? p : null))).filter(Boolean);
  const [httpPage, httpsPage, upnp] = await Promise.all([
    open.includes(80) ? fetchPage(`http://${gateway}/`) : null,
    open.includes(443) ? fetchPage(`https://${gateway}/`) : null,
    ssdp(gateway),
  ]);

  for (const p of open) {
    const [, level, detail] = PORTS[p];
    if (detail && level !== 'info') f.push({ level, title: `${PORTS[p][0]} abierto (puerto ${p})`, detail });
  }
  if (open.includes(80) && !open.includes(443))
    f.push({ level: 'low', title: 'Panel de administración solo por HTTP', detail: 'La contraseña del panel viaja sin cifrar por tu red. Usa una contraseña larga y distinta a la del WiFi.' });
  if (upnp.active || open.includes(1900) || open.includes(49152))
    f.push({ level: 'medium', title: 'UPnP activado', detail: 'Cualquier programa o dispositivo de tu red puede abrir puertos hacia Internet sin preguntarte. Si no juegas online ni usas apps que lo necesiten, desactívalo en el router.' });

  // WPS y modo de seguridad, a partir de lo que anuncian las redes del propio router
  const own = bss.filter(b => ssids.includes(b.ssid));
  const wps = own.find(b => b.wps);
  if (wps) {
    const w = wps.wps;
    if (w.locked) f.push({ level: 'low', title: 'WPS activado (bloqueado)', detail: 'El router bloqueó WPS temporalmente, pero sigue activo. Desactívalo en el panel.' });
    else f.push({ level: 'high', title: 'WPS activado', detail: 'El PIN de WPS se puede adivinar por fuerza bruta en horas y da acceso a tu WiFi aunque tu contraseña sea fuerte. Desactiva WPS en el panel del router.' });
  } else if (own.length) {
    f.push({ level: 'good', title: 'WPS no anunciado', detail: 'Tus redes no anuncian WPS.' });
  }
  if (own.some(b => b.wpa && b.rsn))
    f.push({ level: 'medium', title: 'Modo mixto WPA/WPA2', detail: 'El router también acepta WPA (primera generación, con TKIP) por compatibilidad. Cambia el modo de seguridad a "Solo WPA2-AES" o "WPA2/WPA3".' });
  if (own.length && own.every(b => b.rsn && !b.rsn.pmfCapable))
    f.push({ level: 'info', title: 'Sin protección de tramas de gestión (PMF/802.11w)', detail: 'Sin PMF, alguien cerca puede desconectar tus dispositivos a voluntad. Se activa junto con WPA3.' });

  const defaults = ssids.filter(s => DEFAULT_SSID.some(r => r.test(s)));
  if (defaults.length)
    f.push({ level: 'medium', title: 'Nombre de red de fábrica', detail: `"${defaults.join('", "')}" parece el nombre que trae el router de fábrica. Suele indicar que la contraseña del WiFi o del panel también es la de la etiqueta. Cámbialas.` });

  f.push({ level: 'info', title: 'Contraseña del panel', detail: 'WiFi Lens no prueba contraseñas. Si nunca cambiaste la del panel de administración (la de la etiqueta, "admin", etc.), cámbiala: es lo primero que se prueba.' });
  f.push({ level: 'info', title: 'Firmware y administración remota', detail: 'Revisa en el panel que el firmware esté al día y que la administración remota (desde Internet) esté desactivada.' });

  const ident = wps?.wps || {};
  return {
    gateway, mac: gatewayMac, vendor,
    manufacturer: ident.manufacturer || '', model: [ident.model, ident.modelNumber].filter(Boolean).join(' '), deviceName: ident.deviceName || '',
    web: { http: httpPage, https: httpsPage, url: open.includes(443) ? `https://${gateway}/` : open.includes(80) ? `http://${gateway}/` : '' },
    upnp, openPorts: open.map(p => ({ port: p, name: PORTS[p][0] })),
    networks: own.map(b => ({ ssid: b.ssid, bssid: b.bssid, freqMHz: b.freqMHz, akm: b.rsn?.akm || [], pairwise: b.rsn?.pairwise || [], wpa1: b.wpa, pmf: b.rsn?.pmfRequired ? 'obligatorio' : b.rsn?.pmfCapable ? 'opcional' : 'no', wps: !!b.wps })),
    findings: f, risk: worst(f), score: score(f),
  };
}

module.exports = { reviewRouter };
