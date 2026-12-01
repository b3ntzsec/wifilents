// WiFi Lens - app de escritorio (Electron).
// Ventana principal + icono en la bandeja del sistema + vigilancia en segundo plano:
// avisa cuando aparece un dispositivo nuevo en tu red o una red falsa con el nombre de las tuyas.

const { app, BrowserWindow, Tray, Menu, Notification, nativeImage, ipcMain, dialog, shell } = require('electron');
const path = require('path');
const fs = require('fs');

// Sin instalador (acceso directo WiFi Lens.lnk) usa su propio perfil, separado de la versión instalada,
// para que una no "secuestre" a la otra al abrirse
if (!app.isPackaged) app.setPath('userData', path.join(app.getPath('appData'), 'WiFi Lens (portable)'));
// Datos en la carpeta del usuario (AppData\Roaming\WiFi Lens\data) cuando está instalada
if (app.isPackaged) process.env.WIFILENS_DATA = path.join(app.getPath('userData'), 'data');
const { DATA_DIR } = require('./config');
fs.mkdirSync(DATA_DIR, { recursive: true });
// La base de fabricantes viene incluida en el instalador
const bundledOui = path.join(process.resourcesPath || '', 'oui.txt');
if (app.isPackaged && !fs.existsSync(path.join(DATA_DIR, 'oui.txt')) && fs.existsSync(bundledOui)) fs.copyFileSync(bundledOui, path.join(DATA_DIR, 'oui.txt'));

const server = require('./server');
const SETTINGS_FILE = path.join(DATA_DIR, 'settings.json');
const settings = Object.assign({ alerts: true, deviceMinutes: 5 }, (() => { try { return JSON.parse(fs.readFileSync(SETTINGS_FILE, 'utf8')); } catch { return {}; } })());
const saveSettings = () => fs.writeFileSync(SETTINGS_FILE, JSON.stringify(settings, null, 1));

let win = null, tray = null, baseUrl = '', quitting = false;
const ICON = path.join(__dirname, 'build', 'icon.png');

// Huella del código: si se abre una versión más nueva mientras la vieja sigue en la bandeja,
// la vieja se reinicia sola con el código nuevo en vez de mostrar su ventana antigua.
const BUILD = (() => {
  const files = ['main.js', 'server.js', 'devices.js', 'router.js', 'history.js', 'twins.js', 'speedtest.js', 'wlan.js', 'public/index.html', 'public/report.html', 'public/icons.js'];
  try { return Math.max(...files.map(f => fs.statSync(path.join(__dirname, f)).mtimeMs)); } catch { return 0; }
})();
if (!app.requestSingleInstanceLock({ build: BUILD })) app.exit(0);
app.on('second-instance', (e, argv, cwd, data) => {
  if (data && data.build > BUILD) { quitting = true; app.relaunch(); app.exit(0); return; }
  showWindow();
});
app.setAppUserModelId('local.wifilens.app'); // necesario para notificaciones en Windows

function createWindow(show = true) {
  win = new BrowserWindow({
    width: 1280, height: 860, minWidth: 900, minHeight: 600, show, backgroundColor: '#0b0f17', title: 'WiFi Lens',
    icon: ICON, autoHideMenuBar: true,
    webPreferences: { preload: path.join(__dirname, 'preload.js'), contextIsolation: true, nodeIntegration: false },
  });
  win.loadURL(baseUrl);
  // Enlaces externos (p. ej. panel del router) en el navegador
  win.webContents.setWindowOpenHandler(({ url }) => { shell.openExternal(url); return { action: 'deny' }; });
  // Cerrar = minimizar a la bandeja (la vigilancia sigue funcionando)
  win.on('close', e => {
    if (quitting) return;
    e.preventDefault(); win.hide();
    if (!settings.trayHintShown) {
      settings.trayHintShown = true; saveSettings();
      notify('WiFi Lens sigue funcionando', 'Está en la bandeja del sistema vigilando tu red. Clic derecho en el icono para salir.');
    }
  });
}

function showWindow(view) {
  if (!win) createWindow();
  win.show(); win.focus();
  if (view) win.webContents.executeJavaScript(`window.goTo && window.goTo(${JSON.stringify(view)})`).catch(() => {});
}

function notify(title, body, view) {
  if (!Notification.isSupported()) return;
  const n = new Notification({ title, body, icon: ICON });
  n.on('click', () => showWindow(view));
  n.show();
}

// Sin instalador (ejecutando con electron.exe firmado): hay que indicar la carpeta de la app
const loginArgs = () => (app.isPackaged ? { args: ['--hidden'] } : { path: process.execPath, args: [__dirname, '--hidden'] });

// Sin instalador, crea el acceso directo del menú Inicio (lo necesita Windows para mostrar notificaciones)
function ensureStartMenuShortcut() {
  if (app.isPackaged) return;
  const lnk = path.join(app.getPath('appData'), 'Microsoft', 'Windows', 'Start Menu', 'Programs', 'WiFi Lens.lnk');
  shell.writeShortcutLink(lnk, fs.existsSync(lnk) ? 'update' : 'create', {
    target: process.execPath, args: `"${__dirname}"`, cwd: __dirname, description: 'WiFi Lens',
    icon: path.join(__dirname, 'build', 'icon.ico'), iconIndex: 0, appUserModelId: 'local.wifilens.app',
  });
}

function buildTray() {
  const img = nativeImage.createFromPath(ICON).resize({ width: 16, height: 16 });
  tray = new Tray(img);
  tray.setToolTip('WiFi Lens');
  const menu = () => Menu.buildFromTemplate([
    { label: 'Abrir WiFi Lens', click: () => showWindow() },
    { label: 'Escanear dispositivos ahora', click: () => checkDevices(true) },
    { type: 'separator' },
    { label: 'Alertas de dispositivos nuevos y redes falsas', type: 'checkbox', checked: settings.alerts, click: i => { settings.alerts = i.checked; saveSettings(); } },
    { label: 'Iniciar con Windows', type: 'checkbox', checked: app.getLoginItemSettings(loginArgs()).openAtLogin, click: i => app.setLoginItemSettings({ openAtLogin: i.checked, ...loginArgs() }) },
    { type: 'separator' },
    { label: 'Salir', click: () => { quitting = true; app.quit(); } },
  ]);
  tray.setContextMenu(menu());
  tray.on('right-click', () => tray.setContextMenu(menu()));
  tray.on('click', () => showWindow());
}

// ---------- Vigilancia en segundo plano ----------

let devBusy = false;
async function checkDevices(manual = false) {
  if (devBusy) return; devBusy = true;
  try {
    const r = await server.scanDevices();
    const fresh = r.devices.filter(d => d.isNew);
    if ((settings.alerts || manual) && fresh.length) {
      const names = fresh.map(d => `${d.alias || d.hostname || d.vendor || d.type} (${d.ip})`);
      notify(fresh.length === 1 ? 'Nuevo dispositivo en tu red' : `${fresh.length} dispositivos nuevos en tu red`, names.slice(0, 4).join('\n'), 'devices');
    } else if (manual) notify('Escaneo completado', `${r.devices.length} dispositivos conectados, ninguno nuevo.`, 'devices');
  } catch {} finally { devBusy = false; }
}

const notifiedTwins = new Set();
async function checkTwins() {
  if (!settings.alerts) return;
  try {
    const r = await server.scan();
    for (const a of r.twinAlerts || []) {
      const k = a.ssid + a.bssid;
      if (notifiedTwins.has(k) || !['critical', 'high', 'medium'].includes(a.level)) continue;
      notifiedTwins.add(k);
      notify('⚠ Posible red falsa', `${a.title}. ${a.detail}`, 'nearby');
    }
  } catch {}
}

// ---------- Informe PDF ----------

ipcMain.handle('export-pdf', async () => {
  const w = new BrowserWindow({ show: false, width: 900, height: 1200, webPreferences: { contextIsolation: true } });
  await w.loadURL(baseUrl + '/report.html');
  for (let i = 0; i < 120; i++) { // espera a que el informe termine (máx. 60 s)
    if (await w.webContents.executeJavaScript('window.reportReady === true').catch(() => false)) break;
    await new Promise(r => setTimeout(r, 500));
  }
  const pdf = await w.webContents.printToPDF({ pageSize: 'A4', printBackground: true, margins: { marginType: 'default' } });
  w.destroy();
  const stamp = new Date().toISOString().slice(0, 10);
  const { canceled, filePath } = await dialog.showSaveDialog(win, {
    title: 'Guardar informe', defaultPath: path.join(app.getPath('documents'), `Informe WiFi ${stamp}.pdf`), filters: [{ name: 'PDF', extensions: ['pdf'] }],
  });
  if (canceled || !filePath) return { ok: false };
  fs.writeFileSync(filePath, pdf);
  shell.openPath(filePath);
  return { ok: true, filePath };
});

app.whenReady().then(async () => {
  try { ensureStartMenuShortcut(); } catch {}
  baseUrl = await server.start(0);
  const hidden = process.argv.includes('--hidden');
  createWindow(!hidden);
  buildTray();
  // Primera revisión a los 20 s y luego periódicamente
  setTimeout(() => checkDevices(), 20000);
  setInterval(() => checkDevices(), settings.deviceMinutes * 60000);
  setInterval(checkTwins, 2 * 60000);
  setTimeout(checkTwins, 30000);
});

app.on('window-all-closed', e => e.preventDefault()); // seguir en la bandeja
app.on('before-quit', () => { quitting = true; });
