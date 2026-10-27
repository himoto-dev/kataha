
// mirrors src/main/preload/call.ts:133 (only the channel under test).
// In the control (contextIsolation:true) the same API is exposed via contextBridge
// so the page-side call.ts code path still runs; that keeps the comparison to the
// single variable under test (node integration), not to a missing bridge.
const { ipcRenderer, contextBridge } = require('electron');
const api = {
  onLoadServerUrl: (listener) => ipcRenderer.on('load-server-url', (_, url) => listener(url)),
};
try {
  window.jitsiNodeAPI = api;
} catch (e) {}
try {
  contextBridge.exposeInMainWorld('jitsiNodeAPI', api);
} catch (e) {}
