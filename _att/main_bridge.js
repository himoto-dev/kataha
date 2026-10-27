
const { app, BrowserWindow, ipcMain } = require('electron');
const path = require('path');
const http = require('http');
const fs = require('fs');

const BUILD = process.argv[2] || 'verbatim';
const OUT = process.argv[3] || ('result_bridge_' + BUILD + '.json');
const PRELOAD = BUILD === 'noguard' ? 'preload_noguard.js' : 'preload_bridge.js';

const P_TRUST = 4311, P_FOREIGN = 4312, P_XORIGIN = 4313;
const events = [];
const t0 = Date.now();
function log(kind, obj) { const e = Object.assign({ t: Date.now() - t0, kind }, obj); events.push(e); console.log('[bridge] ' + kind + ' ' + JSON.stringify(obj)); }

const J = (o) => JSON.stringify(o);
const TEAMS = (m) => J({ type: 'update-teams', message: { teams: [ { display_name: m, url: 'http://127.0.0.1:9999/' + m } ] } });
const TOK = (m) => J({ type: 'token-refreshed', message: { token: 'PROBE-' + m, refreshToken: 'R-PROBE' } });

function page(title, body, head) {
  return '<!doctype html><html><head><meta charset="utf-8"><title>' + title + '</title>' + (head || '') +
         '</head><body><pre id="out">-</pre>' + body + '</body></html>';
}

const PAGES = {
  // own-origin post from the page the preload's window is on
  trusted: page('trusted', '<script>window.postMessage(' + TEAMS('P1-trusted') + ', location.origin);' +
                'window.postMessage(' + TOK('P1-trusted') + ', location.origin);</script>'),
  foreign: page('foreign', '<script>window.postMessage(' + TEAMS('P2-foreign') + ', location.origin);' +
                'window.postMessage(' + TOK('P2-foreign') + ', location.origin);</script>'),
  // cross-origin child -> top window (control: guard should block)
  xchild: page('xchild', '<script>parent.postMessage(' + TEAMS('P3-xorigin-iframe') + ', "*");' +
                'parent.postMessage(' + TOK('P3-xorigin-iframe') + ', "*");</script>'),
  sboxchild: page('sboxchild', '<script>parent.postMessage(' + TEAMS('P4-sandbox-iframe') + ', "*");' +
                'parent.postMessage(' + TOK('P4-sandbox-iframe') + ', "*");</script>'),
  samechild: page('samechild', '<script>parent.postMessage(' + TEAMS('P5-sameorigin-iframe') + ', "*");' +
                'parent.postMessage(' + TOK('P5-sameorigin-iframe') + ', "*");</script>'),
  withx: page('withx', '<iframe id="f" src="http://127.0.0.1:' + P_XORIGIN + '/xchild"></iframe>'),
  withsbox: page('withsbox', '<iframe id="f" sandbox="allow-scripts" src="http://127.0.0.1:' + P_XORIGIN + '/sboxchild"></iframe>'),
  withsame: page('withsame', '<iframe id="f" src="/samechild"></iframe>'),
  foreignwithx: page('foreignwithx', '<iframe id="f" src="http://127.0.0.1:' + P_XORIGIN + '/xchild"></iframe>'),
  echo: page('echo', '', ''),
};

function serve(port, routes) {
  return new Promise((res) => {
    const s = http.createServer((q, r) => {
      const p = (q.url || '/').split('?')[0].replace(/^\//, '') || 'echo';
      const body = routes[p] || routes.echo;
      r.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      r.end(body);
    });
    s.listen(port, '127.0.0.1', () => res(s));
  });
}

ipcMain.on('probe-msg', (e, d) => log('PRELOAD-SAW', Object.assign({ senderId: e.sender.id }, d)));
ipcMain.on('update-teams', (e, teams) => {
  const names = Array.isArray(teams) ? teams.map((t) => t && t.name) : null;
  const urls = Array.isArray(teams) ? teams.map((t) => t && t.url) : null;
  log('IPC update-teams', {
    marker: names && names[0], url: urls && urls[0],
    senderId: e.sender.id,
    senderFrameUrl: e.senderFrame && e.senderFrame.url,
    isMainFrame: e.senderFrame === e.sender.mainFrame,
    frameOrigin: (function () { try { return new URL(e.senderFrame.url).origin; } catch (x) { return null; } })(),
  });
});
ipcMain.on('token-refreshed', (e, m) => log('IPC token-refreshed', { token: m && m.token, refreshToken: m && m.refreshToken, senderId: e.sender.id }));

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function run() {
  await app.whenReady();
  await serve(P_TRUST, { trusted: PAGES.trusted, withx: PAGES.withx, withsbox: PAGES.withsbox, withsame: PAGES.withsame, samechild: PAGES.samechild, echo: PAGES.echo });
  await serve(P_FOREIGN, { foreign: PAGES.foreign, foreignwithx: PAGES.foreignwithx, echo: PAGES.echo });
  await serve(P_XORIGIN, { xchild: PAGES.xchild, sboxchild: PAGES.sboxchild, echo: PAGES.echo });

  const win = new BrowserWindow({ show: false, webPreferences: { preload: path.join(__dirname, PRELOAD), contextIsolation: true, nodeIntegration: false } });
  const wc = win.webContents;

  const phases = [
    ['P1-trusted-own-origin', 'http://127.0.0.1:' + P_TRUST + '/trusted'],
    ['P2-foreign-own-origin', 'http://127.0.0.1:' + P_FOREIGN + '/foreign'],
    ['P3-trusted+4313-iframe', 'http://127.0.0.1:' + P_TRUST + '/withx'],
    ['P4-trusted+sandbox-iframe', 'http://127.0.0.1:' + P_TRUST + '/withsbox'],
    ['P5-trusted+same-origin-iframe', 'http://127.0.0.1:' + P_TRUST + '/withsame'],
    ['P6-foreign+4313-iframe', 'http://127.0.0.1:' + P_FOREIGN + '/foreignwithx'],
  ];
  for (const [name, url] of phases) {
    log('PHASE', { name, url });
    await win.loadURL(url);
    await sleep(900);
  }
  await sleep(600);
  const result = { build: BUILD, preload: PRELOAD, events };
  fs.writeFileSync(path.join(__dirname, OUT), JSON.stringify(result, null, 2));
  app.exit(0);
}
run().catch((e) => { console.log('FATAL ' + (e && e.stack || e)); app.exit(2); });
