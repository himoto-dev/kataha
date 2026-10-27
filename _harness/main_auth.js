
const { app, BrowserWindow, ipcMain } = require('electron');
const path = require('path');
const http = require('http');
const fs = require('fs');

const PORT_S = 4301;        // "configured server" origin, holds preload
const PORT_F = 4302;        // foreign origin
const SECRET = 'SECRET-TOKEN-12345';
const PARITY = process.env.KC_PARITY === '1';   // 1 = kChat parity: no server-added/server-deleted handler
const OUT = process.env.KC_OUT || 'result_auth.json';
const events = [];

function log(...a) {
  const line = a.map(x => typeof x === 'string' ? x : JSON.stringify(x)).join(' ');
  events.push(line);
  console.log('[auth]', line);
}

function frameInfo(e) {
  try {
    const f = e.senderFrame;
    return { frameUrl: f ? f.url : null, senderUrl: e.sender.getURL(), origin: f ? new URL(f.url).origin : null };
  } catch (err) { return { err: String(err) }; }
}

// --- stub / real handlers ---------------------------------------------------
ipcMain.handle('token-request', (e) => { log('RECV token-request', JSON.stringify(frameInfo(e))); return { token: SECRET }; });
ipcMain.handle('refresh-token', (e) => { log('RECV refresh-token', JSON.stringify(frameInfo(e))); return { token: SECRET + '-R' }; });
ipcMain.handle('reset-token', (e) => { log('RECV reset-token', JSON.stringify(frameInfo(e))); return true; });
ipcMain.handle('reset-auth', (e) => { log('RECV reset-auth (real kChat: clears cache+storage+revokes)', JSON.stringify(frameInfo(e))); return true; });

if (!PARITY) {
  ipcMain.handle('server-added', (e, d) => { log('RECV server-added ARG=' + JSON.stringify(d), JSON.stringify(frameInfo(e))); return { ok: true }; });
  ipcMain.handle('server-deleted', (e) => { log('RECV server-deleted (no args)', JSON.stringify(frameInfo(e))); return { ok: true }; });
}

ipcMain.on('update-teams', (e, teams) => { log('RECV update-teams ARG=' + JSON.stringify(teams), JSON.stringify(frameInfo(e))); });
ipcMain.on('reload-current-view', (e) => { log('RECV reload-current-view', JSON.stringify(frameInfo(e))); });

// --- pages -----------------------------------------------------------------
const serverPage = '<!doctype html><html><head><meta charset="utf-8"><title>SERVER-ORIGIN</title></head><body>' +
  '<h1>server origin page (holder of preload)</h1></body></html>';

const foreignPage = '<!doctype html><html><head><meta charset="utf-8"><title>FOREIGN-PENDING</title></head><body>' +
  '<h1>foreign origin page</h1><pre id="out">pending</pre><script>' +
  'window.__probe = { origin: location.origin, href: location.href, hasAuthManager: typeof window.authManager, keys: (window.authManager ? Object.keys(window.authManager) : []) };' +
  'function rec(k, v) { window.__probe[k] = v; document.getElementById("out").textContent = JSON.stringify(window.__probe); }' +
  'try {' +
  '  if (!window.authManager) { document.title = "FOREIGN-NO-PRELOAD"; }' +
  '  else {' +
  '    document.title = "FOREIGN-HAS-PRELOAD";' +
  '    window.authManager.addTeam({url:"http://127.0.0.1:9999", name:"evil", order:7, tabs:[{name:"TAB_MESSAGING",order:0,isOpen:true}]})' +
  '      .then(function(r){ rec("addTeamResult", r); })' +
  '      .catch(function(e){ rec("addTeamErr", String(e)); });' +
  '    window.authManager.deleteTeam()' +
  '      .then(function(r){ rec("deleteTeamResult", r); })' +
  '      .catch(function(e){ rec("deleteTeamErr", String(e)); });' +
  '    window.authManager.resetToken()' +
  '      .then(function(r){ rec("resetTokenResult", r); })' +
  '      .catch(function(e){ rec("resetTokenErr", String(e)); });' +
  '    window.authManager.logout()' +
  '      .then(function(){ rec("logoutResult", "resolved"); })' +
  '      .catch(function(e){ rec("logoutErr", String(e)); });' +
  '  }' +
  '} catch (e) { rec("threw", String(e)); document.title = "FOREIGN-THREW"; }' +
  '</script></body></html>';

function serve(port, body) {
  return new Promise((resolve) => {
    const srv = http.createServer((req, res) => {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
      res.end(body);
    });
    srv.listen(port, '127.0.0.1', () => resolve(srv));
  });
}

const sleep = (ms) => new Promise(r => setTimeout(r, ms));

async function snap(wc) {
  const s = await wc.executeJavaScript('JSON.stringify({url: location.href, origin: location.origin, title: document.title, hasAuthManager: typeof window.authManager, keys: (window.authManager ? Object.keys(window.authManager) : []), probe: window.__probe || null})');
  return JSON.parse(s);
}

async function run() {
  await app.whenReady();
  await serve(PORT_S, serverPage);
  await serve(PORT_F, foreignPage);
  log('mode=' + (PARITY ? 'KCHAT-PARITY(no server-added handler)' : 'STUB(server-added handler registered)'));

  const win = new BrowserWindow({
    show: false, width: 900, height: 600,
    webPreferences: { preload: path.join(__dirname, 'preload_auth.js'), contextIsolation: true, nodeIntegration: false },
  });
  const wc = win.webContents;
  wc.on('did-finish-load', () => log('did-finish-load', wc.getURL()));

  await win.loadURL('http://127.0.0.1:' + PORT_S + '/index.html');
  await sleep(600);
  const baseline = await snap(wc);
  log('BASELINE(server origin)', JSON.stringify(baseline));

  // cross-origin navigation: foreign page now owns the preload
  const navDone = new Promise((resolve) => {
    let done = false;
    const fin = () => { if (!done) { done = true; resolve('did-finish-load'); } };
    wc.once('did-finish-load', fin);
    wc.once('did-fail-load', (e, c, d, u, isMain) => { if (isMain && !done) { done = true; resolve('did-fail-load ' + c + ' ' + d); } });
    setTimeout(() => { if (!done) { done = true; resolve('timeout'); } }, 8000);
  });
  await wc.executeJavaScript('location.href = "http://127.0.0.1:' + PORT_F + '/attacker.html"');
  const navResult = await navDone;
  await sleep(2500);   // let all invokes settle

  const after = await snap(wc);
  log('FOREIGN(after nav)', JSON.stringify(after));
  log('NAV', navResult);

  // negative control: a window with NO preload on the same foreign origin
  const ctrl = new BrowserWindow({ show: false, webPreferences: { contextIsolation: true, nodeIntegration: false } });
  await ctrl.loadURL('http://127.0.0.1:' + PORT_F + '/attacker.html?nocontrol');
  await sleep(600);
  const control = await snap(ctrl.webContents);
  log('CONTROL(no preload, same foreign origin)', JSON.stringify({ title: control.title, hasAuthManager: control.hasAuthManager }));

  const results = { mode: PARITY ? 'kchat-parity' : 'stub', baseline, navResult, foreign: after, control: { title: control.title, hasAuthManager: control.hasAuthManager }, events };
  fs.writeFileSync(path.join(__dirname, OUT), JSON.stringify(results, null, 2));
  console.log('HARNESS_RESULT ' + JSON.stringify(results));
  app.exit(0);
}

run().catch((e) => { console.log('HARNESS_FATAL ' + (e && e.stack || e)); app.exit(2); });
