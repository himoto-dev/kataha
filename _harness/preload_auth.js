
const { contextBridge, ipcRenderer } = require('electron');

// mirrors kChat src/main/preload/externalAPI.ts:165-181 (verbatim shape)
contextBridge.exposeInMainWorld('authManager', {
  tokenRequest: () => ipcRenderer.invoke('token-request'),
  refreshToken: () => ipcRenderer.invoke('refresh-token'),
  resetToken: () => ipcRenderer.invoke('reset-token'),
  addTeam: (d) => ipcRenderer.invoke('server-added', d),
  deleteTeam: () => ipcRenderer.invoke('server-deleted'),
  logout: async () => {
    await ipcRenderer.invoke('reset-auth');
    ipcRenderer.send('update-teams', [{
      name: '.',
      url: 'https://kchat.infomaniak.com',
      order: 0,
      tabs: [{ name: 'TAB_MESSAGING', order: 0, isOpen: true }],
    }]);
    ipcRenderer.send('reload-current-view');
  },
});
