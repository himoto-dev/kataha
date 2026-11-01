const { contextBridge, ipcRenderer } = require('electron');
contextBridge.exposeInMainWorld('api', { write: (p, d) => ipcRenderer.invoke('unsafe:write', p, d), exec: (c) => ipcRenderer.send('unsafe:exec', c) });
