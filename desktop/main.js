const { app, BrowserWindow, shell, Menu } = require('electron');
const path = require('path');
const SITE = 'https://startdesigner12-commits.github.io/cb-digital/';
const LOCAL = path.join(__dirname, 'app', 'index.html');

if (!app.requestSingleInstanceLock()) { app.quit(); }

let win;
function criar() {
  win = new BrowserWindow({
    width: 1366, height: 860, minWidth: 380, minHeight: 600,
    backgroundColor: '#000000', title: 'CB digital',
    icon: path.join(__dirname, 'app', 'icon.png'),
    autoHideMenuBar: true, show: false,
    webPreferences: { contextIsolation: true, nodeIntegration: false, spellcheck: false }
  });
  Menu.setApplicationMenu(null);
  win.once('ready-to-show', () => { win.maximize(); win.show(); });
  // Abre o site (sempre a versão mais nova). Sem internet, abre a cópia instalada.
  win.loadURL(SITE).catch(() => win.loadFile(LOCAL));
  win.webContents.on('did-fail-load', (e, code, desc, url, principal) => {
    if (principal && !String(url).startsWith('file:')) win.loadFile(LOCAL);
  });
  win.webContents.setWindowOpenHandler(({ url }) => { shell.openExternal(url); return { action: 'deny' }; });
  win.webContents.on('will-navigate', (e, url) => {
    if (!url.startsWith(SITE) && !url.startsWith('file:')) { e.preventDefault(); shell.openExternal(url); }
  });
  win.webContents.on('before-input-event', (e, i) => {
    if (i.type === 'keyDown' && (i.key === 'F5' || (i.control && i.key.toLowerCase() === 'r'))) win.webContents.reloadIgnoringCache();
    if (i.type === 'keyDown' && i.key === 'F11') win.setFullScreen(!win.isFullScreen());
  });
}
app.on('second-instance', () => { if (win) { if (win.isMinimized()) win.restore(); win.focus(); } });
app.whenReady().then(criar);
app.on('window-all-closed', () => app.quit());
