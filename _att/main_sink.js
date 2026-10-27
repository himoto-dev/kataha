
const { app, BrowserWindow, ipcMain, safeStorage } = require('electron');
const path = require('path');
const http = require('http');
const fs = require('fs');
const os = require('os');

const { TokenManager } = require('./tokenmanager_bundle.js');
const { UPDATE_TEAMS, TOKEN_REFRESHED, BROWSER_HISTORY_PUSH, USER_LOCALE, PREFERRED_THEME, SWITCH_SERVER, TEAMS_ORDER_PREFERENCE, CALL_RINGING, CALLS_LINK_CLICK, NOTIFY_MENTION } = require('./shim/comm.js');

const P_TRUST = 4311, P_FOREIGN = 4312;
const events = [];
const t0 = Date.now();
function log(kind, obj) { const e = Object.assign({ t: Date.now() - t0, kind }, obj); events.push(e); console.log('[sink] ' + kind + ' ' + JSON.stringify(obj)); }
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const TOK = (m) => JSON.stringify({ type: 'token-refreshed', message: { token: 'PROBE-' + m, refreshToken: 'R-PROBE-' + m } });
const TEAMS = (m) => JSON.stringify({ type: 'update-teams', message: { teams: [ { display_name: m, url: 'http://127.0.0.1:9999/' + m } ] } });

const page = (name) => '<!doctype html><html><head><meta charset="utf-8"></head><body><script>' +
  'window.postMessage(' + TEAMS(name) + ', location.origin);' +
  'window.postMessage(' + TOK(name) + ', location.origin);' +
  '</script></body></html>';

function serve(port, body) {
  return new Promise((res) => { const s = http.createServer((q, r) => { r.writeHead(200, {'Content-Type':'text/html'}); r.end(body); }); s.listen(port, '127.0.0.1', () => res(s)); });
}

let TEAMS_IPC = 0, TOKEN_IPC = 0;

async function run() {
  await app.whenReady();
  const userDir = fs.mkdtempSync(path.join(os.tmpdir(), 'kchat-'));
  const storeFile = path.join(userDir, 'tokens.json');
  log('SAFESTORAGE', { available: safeStorage.isEncryptionAvailable() });

  // --- real TokenManager, real ipcRenderer.send(TOKEN_REFRESHED, message) -> handleStoreToken -> fs.writeFileSync
  const tm = new TokenManager(storeFile);
  ipcMain.on(TOKEN_REFRESHED, (e, m) => {
    TOKEN_IPC++;
    log('IPC token-refreshed -> TokenManager.handleStoreToken', { token: m && m.token, refreshToken: m && m.refreshToken, senderId: e.sender.id });
    tm.handleStoreToken(e, m);
  });
  // --- real updateTeamsHandler shape (initialize.ts:339): reaches ServerManager.manageServersReceivedHandler
  ipcMain.on(UPDATE_TEAMS, (e, servers) => { TEAMS_IPC++; log('IPC update-teams -> initReceivedServer', { n: servers.length, first: servers[0] && servers[0].url, senderId: e.sender.id }); });

  let filesBefore = [];
  await serve(P_TRUST, page('P2-trusted-own-origin'));
  const before = fs.readdirSync(userDir);
  const win = new BrowserWindow({ show: false, webPreferences: { preload: path.join(__dirname, 'preload_bridge.js'), contextIsolation: true, nodeIntegration: false } });
  await win.loadURL('http://127.0.0.1:' + P_TRUST + '/p.html');
  await sleep(1200);
  const after = fs.readdirSync(userDir);
  const storeRaw = fs.existsSync(storeFile) ? fs.readFileSync(storeFile, 'utf8') : null;
  // sqlite (LevelDB) caches are also written by Electron; only report our store file
  log('FS-WRITE', { storeFile, existsBefore: before.includes('tokens.json'), existsAfter: after.includes('tokens.json'), written: storeRaw ? storeRaw.slice(0, 400) : null, containsProbe: storeRaw ? storeRaw.includes('PROBE-') : false });
  log('COUNTS', { TEAMS_IPC, TOKEN_IPC });

  fs.writeFileSync(path.join(__dirname, 'result_sink.json'), JSON.stringify({ events }, null, 2));
  app.exit(0);
}
run().catch((e) => { console.log('FATAL ' + (e && e.stack || e)); app.exit(2); });
