const { app, BrowserWindow, ipcMain, shell } = require('electron');
const path = require('path');

// window A: hardened
const a = new BrowserWindow({
  webPreferences: {
    contextIsolation: true,
    sandbox: true,
    nodeIntegration: false,
    preload: path.join(__dirname, 'preload-a.js')
  }
});

// window B: the known-bad case this fixture exists to detect
const b = new BrowserWindow({
  webPreferences: {
    contextIsolation: false,
    nodeIntegration: true,
    preload: path.join(__dirname, 'preload-b.js')
  }
});

ipcMain.handle('safe:read', (e, p) => { if (!inside(e, p)) throw new Error('no'); return p; });
ipcMain.handle('unsafe:write', (e, p, data) => require('fs').writeFileSync(p, data));
ipcMain.on('unsafe:exec', (e, cmd) => require('child_process').exec(cmd));

b.webContents.on('will-navigate', (e, url) => { if (!url.startsWith('https://app.example/')) e.preventDefault(); });
// no will-redirect handler anywhere - the kChat shape
b.webContents.setWindowOpenHandler(({ url }) => { shell.openExternal(url); return { action: 'deny' }; });
