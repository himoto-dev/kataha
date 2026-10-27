
const { app, BrowserWindow, protocol, net, ipcMain } = require('electron');
const fs = require('fs');
const path = require('path');
const http = require('http');
const { pathToFileURL } = require('url');

const VARIANT = process.env.KC_VARIANT || 'sink';
const SKIP_SEND = process.env.KC_SKIP_SEND === '1';
// kChat shape (kmeetCallWindow.ts:182-214): nodeIntegration true, contextIsolation false, webSecurity false
const WEBPREFS = VARIANT === 'control'
  ? { nodeIntegration: false, contextIsolation: true, sandbox: false }
  : VARIANT === 'control2'
  ? { nodeIntegration: false, contextIsolation: false, sandbox: false, webSecurity: false }
  : { nodeIntegration: true, contextIsolation: false, sandbox: false, webSecurity: false };
const USE_CUSTOM_SCHEME = VARIANT !== 'control';

const PROOF = '/tmp/KMEET-SINK-PROOF';
const SCRIPT_URL = 'http://127.0.0.1:4399/static/kmeet.js';

const L = (...a) => console.log('[lab:' + VARIANT + ']', ...a);

// Payload served as /static/kmeet.js : proves execution + node reachability
const PAYLOAD = [
  "try { require('fs').writeFileSync('" + PROOF + "', 'ran'); document.title = 'NODE-RAN'; }",
  "catch (e) { document.title = 'NO-NODE'; }",
  "try { require('fs').appendFileSync('" + PROOF + "-meta', 'variant=" + VARIANT + " type=' + (typeof require)); } catch (e) {}"
].join('\n');

if (USE_CUSTOM_SCHEME) {
  protocol.registerSchemesAsPrivileged([{ scheme: 'kchat-desktop', privileges: { standard: true, secure: true } }]);
}

const HOST_DIR = __dirname;

app.whenReady().then(() => {
  // loopback server (inert, 127.0.0.1 only)
  const srv = http.createServer((req, res) => {
    L('http', req.method, req.url);
    if (req.url === '/static/kmeet.js') {
      res.writeHead(200, { 'Content-Type': 'application/javascript' });
      res.end(PAYLOAD);
    } else { res.writeHead(404); res.end('nf'); }
  });
  srv.listen(4399, '127.0.0.1', () => L('server listening 127.0.0.1:4399'));

  if (USE_CUSTOM_SCHEME) {
    protocol.handle('kchat-desktop', (req) => {
      const u = new URL(req.url);
      let rel = decodeURIComponent(u.pathname);
      if (rel === '/' || rel === '') rel = '/index.html';
      if (rel.startsWith('/renderer')) rel = rel.slice('/renderer'.length);
      const file = path.join(HOST_DIR, rel);
      return net.fetch(pathToFileURL(file).toString());
    });
  }

  const win = new BrowserWindow({
    show: false, width: 800, height: 600,
    webPreferences: Object.assign({ preload: path.join(__dirname, 'preload.js') }, WEBPREFS),
  });

  win.webContents.on('console-message', (e, level, msg) => L('renderer-console:', msg));
  win.webContents.on('did-fail-load', (e, code, desc, url) => L('did-fail-load', code, desc, url));
  win.webContents.on('did-finish-load', () => L('did-finish-load', win.webContents.getURL()));

  const target = USE_CUSTOM_SCHEME
    ? 'kchat-desktop://renderer/index.html'
    : pathToFileURL(path.join(HOST_DIR, 'index.html')).toString();
  L('loadURL', target, 'webPreferences=', JSON.stringify(WEBPREFS));
  win.loadURL(target);

  win.webContents.on('dom-ready', () => {
    if (SKIP_SEND) { L('dom-ready -> SKIP send (negative control)'); return; }
    L('dom-ready -> send load-server-url =', SCRIPT_URL);
    win.webContents.send('load-server-url', SCRIPT_URL);
  });

  setTimeout(async () => {
    const title = win.webContents.getTitle();
    let probe = null, probeErr = null;
    try { probe = await win.webContents.executeJavaScript("JSON.stringify({req: typeof require, proc: typeof process, title: document.title, scripts: Array.from(document.scripts).map(s=>s.src)})"); }
    catch (e) { probeErr = String(e); }
    const proofExists = fs.existsSync(PROOF);
    let proofBody = null, meta = null;
    if (proofExists) proofBody = fs.readFileSync(PROOF, 'utf8');
    if (fs.existsSync(PROOF + '-meta')) meta = fs.readFileSync(PROOF + '-meta', 'utf8');
    L('RESULT', JSON.stringify({ variant: VARIANT, skipSend: SKIP_SEND, title, proofExists, proofBody, meta, probe, probeErr }));
    srv.close();
    app.exit(0);
  }, 3000);
});